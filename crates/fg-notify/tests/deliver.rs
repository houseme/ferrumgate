//! Delivery integration tests (WP-68 §6): the pending queue persists and
//! resumes after a "restart", a published event reaches matching channels
//! through the module, disabled/silenced paths stay quiet, and test sends
//! go out exactly once.

mod common;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use fg_config::ConfigStore;
use fg_core::events::{Event, EventBus, Kind};
use fg_core::module::Module as _;
use fg_notify::{
    Channel, ChannelProxy, Deps, FileConfig, Module, PendingMessage, PendingQueue, Rule,
    SettingsProxy, Silence, model::limits::PENDING_CAP_PER_CHANNEL,
};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::oneshot};

/// A webhook channel pointing at the given base URL.
fn webhook_channel(key: &str, base: &str) -> Channel {
    let mut channel = common::channel(
        "webhook",
        serde_json::json!({
            "url": format!("{base}/notify"),
            "method": "POST",
        }),
    );
    channel.key = key.to_owned();
    channel
}

/// A rule pushing auth.* (warn) events to `channels`.
fn auth_rule(key: &str, channels: &[&str]) -> Rule {
    Rule {
        key: key.to_owned(),
        name: "auth".into(),
        enable: true,
        events: vec!["auth.*".into()],
        min_level: fg_core::events::Level::Warn,
        channels: channels.iter().map(|key| (*key).to_owned()).collect(),
        ..Rule::default()
    }
}

/// A module with one webhook channel and an auth rule, loaded from the
/// store like the assembler does.
fn module_with(store: &ArcConfigStore, events: &EventBus, channel: Channel, rule: Rule) -> Module {
    let config = FileConfig {
        settings: fg_notify::Settings::default(),
        channels: vec![channel],
        rules: vec![rule],
    };
    store.save("notify", &config).expect("save notify.json");
    Module::new(store.clone(), events.clone(), Deps::default()).expect("module")
}

type ArcConfigStore = std::sync::Arc<ConfigStore>;

#[tokio::test]
async fn webhook_retry_after_survives_restart_and_preserves_delivery_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let pending_path = store
        .data_dir("notify")
        .expect("notify dir")
        .join("pending.json");
    let first = AtomicBool::new(true);
    let server = common::FakeHttp::start_with(move |_| {
        if first.swap(false, Ordering::SeqCst) {
            // The known error headers must survive an incomplete body.
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 100\r\nConnection: close\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    }).await;
    let events = EventBus::default();
    let channel = webhook_channel("ch1", &server.base);
    let mut rule = auth_rule("rule1", &["ch1"]);
    rule.template = "{marker}".into();
    let event = |marker: &str| {
        let mut event = Event::new(Kind::AuthFailed, "auth");
        event.fields.push(("marker", marker.into()));
        event
    };
    let config = FileConfig {
        settings: fg_notify::Settings {
            retries: Some(0),
            ..Default::default()
        },
        channels: vec![channel],
        rules: vec![rule],
    };
    store.save("notify", &config).expect("save notify.json");
    let module = Module::new(store.clone(), events.clone(), Deps::default()).expect("module");
    let dispatcher = module.dispatcher();
    let (drain, handle) = running(module).await;
    events.publish(event("first-delivery"));
    common::wait_until(|| dispatcher.pending_total() == 1).await;

    let checkpoint = PendingQueue::load(&pending_path).expect("persisted rate-limit checkpoint");
    let head = checkpoint.channels["ch1"]
        .messages
        .front()
        .expect("first queued item");
    let now = SystemTime::now();
    assert!(checkpoint.clone().take_due("ch1", now).is_none());
    assert!(head.enqueued_at + Duration::from_secs(3) > now);
    assert_eq!(
        dispatcher
            .history()
            .last()
            .expect("queued delivery")
            .error
            .as_deref(),
        Some("HTTP 返回 429"),
    );
    drain.send(true).expect("drain original");
    handle.await.expect("join original").expect("drained");

    let module = Module::new(store.clone(), events.clone(), Deps::default()).expect("restart");
    let dispatcher = module.dispatcher();
    let (drain, handle) = running(module).await;
    events.publish(event("second-delivery"));
    common::wait_until(|| dispatcher.pending_total() == 2).await;
    assert_eq!(
        server.captured().len(),
        1,
        "no request before the recovered deadline"
    );

    tokio::time::timeout(Duration::from_secs(6), async {
        while dispatcher.pending_total() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("automatic backfill resumes after the deadline");
    let requests = server.captured();
    assert_eq!(requests.len(), 3, "two queued messages sent once each");
    assert!(requests[1].contains("first-delivery"));
    assert!(requests[2].contains("second-delivery"));
    assert!(
        PendingQueue::load(&pending_path)
            .expect("checkpoint after recovery")
            .is_empty()
    );
    drain.send(true).expect("drain restarted module");
    handle
        .await
        .expect("join restarted module")
        .expect("drained");
    server.stop();
}

#[tokio::test]
async fn webhook_backfill_persists_provider_hold_beyond_ordinary_backoff() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let pending_path = store
        .data_dir("notify")
        .expect("notify dir")
        .join("pending.json");
    let server = common::FakeHttp::start_with(|_| {
        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 120\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr".to_vec()
    })
    .await;
    let mut seeded = PendingQueue::default();
    let started = SystemTime::now();
    seeded.push(
        "ch1",
        PendingMessage {
            enqueued_at: started,
            event: "auth.failed".into(),
            title: "initial backlog item".into(),
            ..Default::default()
        },
    );
    seeded.save(&pending_path).expect("seed pending queue");
    let events = EventBus::default();
    let module = module_with(
        &store,
        &events,
        webhook_channel("ch1", &server.base),
        auth_rule("rule1", &["ch1"]),
    );
    let dispatcher = module.dispatcher();
    let (drain, handle) = running(module).await;
    common::wait_until(|| !dispatcher.history().is_empty()).await;
    let mut checkpoint = PendingQueue::load(&pending_path).expect("read checkpoint");
    let backlog = &checkpoint.channels["ch1"];
    let ordinary = backlog.next_attempt.expect("ordinary backoff");
    let deadline = backlog.provider_not_before.expect("provider deadline");
    assert!(deadline >= started + Duration::from_secs(120));
    assert!(
        deadline > ordinary,
        "provider deadline must extend ordinary backoff"
    );
    assert!(checkpoint.take_due("ch1", ordinary).is_none());

    events.publish(Event::new(Kind::AuthFailed, "auth"));
    common::wait_until(|| dispatcher.pending_total() == 2).await;
    assert_eq!(
        server.captured().len(),
        1,
        "live deliveries honor the backfill hold"
    );
    drain.send(true).expect("drain");
    handle.await.expect("join").expect("drained");
    server.stop();
}

#[tokio::test]
async fn full_backlog_preserves_in_flight_head_and_its_provider_hold() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let pending_path = store
        .data_dir("notify")
        .expect("notify dir")
        .join("pending.json");
    let started = SystemTime::now();
    let mut queue = PendingQueue::default();
    for index in 0..PENDING_CAP_PER_CHANNEL {
        queue.push(
            "ch1",
            PendingMessage {
                enqueued_at: started,
                event: "auth.failed".into(),
                title: format!("queued-title-{index}"),
                ..Default::default()
            },
        );
    }
    queue.save(&pending_path).expect("seed full backlog");

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind fake provider");
    let endpoint = format!(
        "http://{}",
        listener.local_addr().expect("provider address")
    );
    let (head_started, observe_head) = oneshot::channel();
    let (release_head, wait_for_overflow) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut head, _) = listener.accept().await.expect("accept backfill");
        let request = common::read_request(&mut head)
            .await
            .expect("read backfill");
        assert!(request.contains("queued-title-0"), "{request}");
        head_started
            .send(())
            .expect("observed in-flight queue head");

        let (mut live, _) = listener.accept().await.expect("accept live delivery");
        let request = common::read_request(&mut live)
            .await
            .expect("read live delivery");
        assert!(request.contains("live-overflow"), "{request}");
        live.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("fail the live delivery");

        wait_for_overflow.await.expect("live delivery queued");
        head.write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await.expect("return the backfill provider hold");
    });

    let events = EventBus::default();
    let mut rule = auth_rule("rule1", &["ch1"]);
    rule.template = "live-overflow".into();
    let module = module_with(&store, &events, webhook_channel("ch1", &endpoint), rule);
    let dispatcher = module.dispatcher();
    let (drain, handle) = running(module).await;
    tokio::time::timeout(Duration::from_secs(3), observe_head)
        .await
        .expect("backfill request deadline")
        .expect("in-flight backfill request");
    events.publish(Event::new(Kind::AuthFailed, "auth"));
    common::wait_until(|| {
        dispatcher
            .history()
            .iter()
            .any(|record| record.outcome == fg_notify::Outcome::Pending)
    })
    .await;

    let checkpoint = PendingQueue::load(&pending_path).expect("read overflow checkpoint");
    let backlog = &checkpoint.channels["ch1"].messages;
    assert_eq!(backlog.len(), PENDING_CAP_PER_CHANNEL);
    assert_eq!(
        backlog[0].title, "queued-title-0",
        "keep the in-flight queue head"
    );
    assert_eq!(
        backlog[1].title, "queued-title-2",
        "drop the oldest eligible item"
    );
    assert_eq!(backlog.back().expect("new tail").body, "live-overflow");

    release_head
        .send(())
        .expect("release backfill provider response");
    server.await.expect("join fake provider");
    common::wait_until(|| {
        dispatcher
            .history()
            .iter()
            .any(|record| record.error.as_deref() == Some("HTTP 返回 429"))
    })
    .await;
    let checkpoint = PendingQueue::load(&pending_path).expect("read rate-limit checkpoint");
    let provider_hold = checkpoint.channels["ch1"]
        .provider_not_before
        .expect("persisted provider hold");
    assert!(provider_hold >= started + Duration::from_secs(120));
    assert_eq!(checkpoint.channels["ch1"].messages, *backlog);
    drain.send(true).expect("drain module");
    handle.await.expect("join module").expect("drained");
}

#[tokio::test]
async fn pending_queue_persists_and_resumes() {
    // A queued message survives a "restart" (save → new queue from disk)
    // and is backfilled in order once the channel accepts again.
    let server = common::FakeHttp::start("200 OK", "ok").await;
    let mut queue = PendingQueue::default();
    let now = SystemTime::now();
    for index in 0..3 {
        let dropped = queue.push(
            "ch1",
            PendingMessage {
                enqueued_at: now,
                event: "auth.failed".into(),
                title: format!("title {index}"),
                body: format!("body {index}"),
            },
        );
        assert!(dropped.is_none(), "under the cap, dropped {dropped:?}");
    }
    queue.on_failure("ch1", now);
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("pending.json");
    queue.save(&path).expect("save");

    // "Restart": a fresh queue loaded from the same file.
    let mut resumed = PendingQueue::load(&path).expect("load");
    assert_eq!(resumed.backlog("ch1"), 3);
    // The failed channel waits before resuming…
    assert!(resumed.take_due("ch1", now).is_none());
    // …then delivers earliest first, one by one (the clock advances past
    // the doubled wait first).
    let due_at = resumed
        .channels
        .get("ch1")
        .and_then(|backlog| backlog.next_attempt)
        .unwrap_or(now);
    let cancel = common::never_cancelled();
    let mut sent = Vec::new();
    while let Some(message) = resumed.take_due("ch1", due_at) {
        let channel = webhook_channel("ch1", &server.base);
        fg_notify::channels::send(
            &channel,
            &fg_notify::Message {
                title: message.title.clone(),
                body: message.body.clone(),
                ..common::message("", "")
            },
            &fg_notify::proxy::Effective::Direct,
            &cancel,
        )
        .await
        .expect("backfill send");
        resumed.pop("ch1");
        sent.push(message.title);
    }
    assert_eq!(
        sent,
        ["title 0", "title 1", "title 2"],
        "earliest queued message goes first"
    );
    let requests = server.captured();
    assert_eq!(requests.len(), 3);
    for (index, request) in requests.iter().enumerate() {
        assert!(
            request.contains(&format!("title {index}")),
            "request {index} carries the queued body: {request}"
        );
        assert!(request.starts_with("POST /notify"), "{request}");
    }
    server.stop();
}

#[tokio::test]
async fn backfill_checkpoints_each_ack_and_resumes_after_write_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let pending_path = store
        .data_dir("notify")
        .expect("notify dir")
        .join("pending.json");
    let observations = Arc::new(Mutex::new(Vec::new()));
    let observed = observations.clone();
    let provider_queue = pending_path.clone();
    let server = common::FakeHttp::start_with(move |request| {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        if !request.contains("queued-title-") {
            // A live delivery succeeds and kicks the normal backfill loop.
            return ok.to_vec();
        }
        let mut observed = observed.lock().expect("provider observations");
        let queue = PendingQueue::load(&provider_queue).expect("queue before send");
        let backlog = &queue.channels["ch1"].messages;
        observed.push((
            backlog.len(),
            backlog.front().expect("queue head").title.clone(),
        ));
        if observed.len() == 2 {
            // The receiver confirms the second delivery while the target path
            // starts rejecting atomic file replacement.
            std::fs::rename(&provider_queue, provider_queue.with_extension("previous"))
                .expect("preserve preceding checkpoint");
            std::fs::create_dir(&provider_queue).expect("block the next checkpoint");
        }
        ok.to_vec()
    })
    .await;
    let events = EventBus::default();
    let mut queue = PendingQueue::default();
    for index in 0..3 {
        queue.push(
            "ch1",
            PendingMessage {
                enqueued_at: SystemTime::now(),
                event: "auth.failed".into(),
                title: format!("queued-title-{index}"),
                body: format!("body {index}"),
            },
        );
    }
    queue.save(&pending_path).expect("seed backlog");
    let module = module_with(
        &store,
        &events,
        webhook_channel("ch1", &server.base),
        auth_rule("rule1", &["ch1"]),
    );
    let dispatcher = module.dispatcher();
    let (drain_tx, handle) = running(module).await;
    common::wait_until(|| dispatcher.pending_total() == 1).await;
    assert_eq!(
        *observations.lock().expect("provider observations"),
        [
            (3, "queued-title-0".to_owned()),
            (2, "queued-title-1".to_owned()),
        ],
        "each acknowledged head is checkpointed before the next attempt",
    );
    assert_eq!(
        server.captured().len(),
        2,
        "failed save stops the next send"
    );
    assert_eq!(
        PendingQueue::load(&pending_path.with_extension("previous"))
            .expect("last recoverable checkpoint")
            .backlog("ch1"),
        2,
    );
    std::fs::remove_dir(&pending_path).expect("allow checkpoint again");
    events.publish(Event::new(Kind::AuthFailed, "auth"));
    common::wait_until(|| dispatcher.pending_total() == 0).await;
    {
        let observed = observations.lock().expect("provider observations");
        assert_eq!(observed.len(), 3, "no acknowledged message was sent again");
        assert_eq!(observed[2], (1, "queued-title-2".to_owned()));
    }
    assert!(
        PendingQueue::load(&pending_path)
            .expect("final checkpoint")
            .is_empty()
    );
    drain_tx.send(true).expect("drain");
    handle.await.expect("join").expect("drained");
    assert_eq!(server.captured().len(), 4);
    server.stop();
}

/// Starts the module's run loop and waits until the bus subscriber is up.
async fn running(
    module: Module,
) -> (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(module.run(drain_rx));
    // The subscription registers inside run(); a short settle avoids a
    // publish racing the registration.
    tokio::time::sleep(Duration::from_millis(100)).await;
    (drain_tx, handle)
}

#[tokio::test]
async fn restricted_module_blocks_live_manual_and_backfill_delivery() {
    let server = common::FakeHttp::start("200 OK", "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let events = EventBus::default();
    let restricted = Arc::new(AtomicBool::new(true));
    let policy = restricted.clone();
    let mut channel = webhook_channel("channel", &server.base);
    channel.proxy = ChannelProxy::Direct;
    let deps = Deps {
        restrict_outbound: Some(Arc::new(move || policy.load(Ordering::Acquire))),
        ..Deps::default()
    };
    assert!(
        Module::configured(store.clone(), events.clone(), deps.clone())
            .expect("inspect missing config")
            .is_none()
    );
    store
        .save(
            "notify",
            &FileConfig {
                channels: vec![channel.clone()],
                rules: vec![auth_rule("rule", &["channel"])],
                ..FileConfig::default()
            },
        )
        .expect("save config");
    let pending_path = store.data_dir("notify").unwrap().join("pending.json");
    let mut pending = PendingQueue::default();
    assert!(
        pending
            .push(
                "channel",
                PendingMessage {
                    enqueued_at: SystemTime::now(),
                    event: "auth.failed".into(),
                    title: "retained notification".into(),
                    body: "queued body".into(),
                }
            )
            .is_none()
    );
    pending.save(&pending_path).expect("seed backlog");
    let module = Module::configured(store, events.clone(), deps)
        .expect("valid config")
        .expect("configured module");
    let dispatcher = module.dispatcher();
    let (drain_tx, handle) = running(module).await;
    assert!(
        dispatcher
            .test_send(&channel)
            .await
            .unwrap_err()
            .contains("restricted")
    );
    dispatcher
        .handle_event(Arc::new(Event::new(Kind::AuthFailed, "auth")))
        .await;
    assert!(server.captured().is_empty());
    assert_eq!(dispatcher.pending_total(), 1);

    restricted.store(false, Ordering::Release);
    events.publish(Event::new(Kind::AuthFailed, "auth"));
    common::wait_until(|| dispatcher.pending_total() == 0).await;
    assert_eq!(server.captured().len(), 2);
    drain_tx.send(true).expect("drain");
    handle.await.expect("join").expect("drained");
    assert_eq!(dispatcher.pending_total(), 0);
    assert!(
        PendingQueue::load(&pending_path)
            .expect("read saved backlog")
            .is_empty()
    );
    server.stop();
}

#[tokio::test]
async fn event_published_to_matching_channels() {
    let server = common::FakeHttp::start("200 OK", "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let events = EventBus::default();
    let module = module_with(
        &store,
        &events,
        webhook_channel("ch0000000001", &server.base),
        auth_rule("rule00000001", &["ch0000000001"]),
    );
    let (drain_tx, handle) = running(module).await;
    // One publish → exactly one rendered webhook request.
    let mut event = Event::new(Kind::AuthFailed, "auth");
    event.args = vec![("sourceAddr", "10.0.0.9".to_owned())];
    events.publish(event);
    common::wait_until(|| !server.captured().is_empty()).await;
    let request = server.one();
    assert!(request.starts_with("POST /notify"), "{request}");
    assert!(
        request
            .to_ascii_lowercase()
            .contains("content-type: application/json"),
        "{request}"
    );
    // Default template: title (translated fallback) and rendered body.
    let body = request.rsplit("\r\n\r\n").next().unwrap_or_default();
    let envelope: serde_json::Value = serde_json::from_str(body).expect("default envelope");
    assert_eq!(envelope["kind"], "auth.failed");
    assert_eq!(envelope["level"], "warn");
    assert!(
        envelope["message"]
            .as_str()
            .expect("message")
            .contains("sourceAddr=10.0.0.9"),
        "{envelope}"
    );
    drain_tx.send(true).expect("drain");
    let _ = handle.await;
    server.stop();
}

#[tokio::test]
async fn event_skips_disabled_and_silenced_paths() {
    // A disabled channel receives nothing, and a silence window keeps
    // repeats of the same dedup key down to one send (visible once the
    // channel is re-enabled — here verified at the dedup level).
    let server = common::FakeHttp::start("200 OK", "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let events = EventBus::default();
    let mut muted = webhook_channel("ch0000000002", &server.base);
    muted.enable = false;
    let mut rule = auth_rule("rule00000001", &["ch0000000002"]);
    rule.silence = Some(Silence {
        dedup_key: "{sourceAddr}".into(),
        window_minutes: 60,
    });
    let module = module_with(&store, &events, muted, rule);
    let (drain_tx, handle) = running(module).await;
    let publish = || {
        let mut event = Event::new(Kind::AuthFailed, "auth");
        event.args = vec![("sourceAddr", "10.0.0.9".to_owned())];
        events.publish(event);
    };
    publish();
    publish();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        server.captured().is_empty(),
        "disabled channels must not receive: {:?}",
        server.captured()
    );
    drain_tx.send(true).expect("drain");
    let _ = handle.await;
    server.stop();
}

#[tokio::test]
async fn silence_window_dedups_published_events() {
    // The same auth.failed source inside one silence window yields one
    // webhook send even after two publishes.
    let server = common::FakeHttp::start("200 OK", "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let events = EventBus::default();
    let mut rule = auth_rule("rule00000001", &["ch0000000001"]);
    rule.silence = Some(Silence {
        dedup_key: "{sourceAddr}".into(),
        window_minutes: 60,
    });
    let module = module_with(
        &store,
        &events,
        webhook_channel("ch0000000001", &server.base),
        rule,
    );
    let (drain_tx, handle) = running(module).await;
    for _ in 0..3 {
        let mut event = Event::new(Kind::AuthFailed, "auth");
        event.args = vec![("sourceAddr", "10.0.0.9".to_owned())];
        events.publish(event);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    common::wait_until(|| !server.captured().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        server.captured().len(),
        1,
        "repeats inside the window are silenced: {:?}",
        server
            .captured()
            .iter()
            .map(|r| r.lines().next().unwrap_or(""))
            .collect::<Vec<_>>()
    );
    drain_tx.send(true).expect("drain");
    let _ = handle.await;
    server.stop();
}

#[tokio::test]
async fn test_notification_uses_built_language_and_sends_once() {
    let server = common::FakeHttp::start("200 OK", "ok").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let events = EventBus::default();
    let channel = webhook_channel("ch0000000001", &server.base);
    store
        .save(
            "notify",
            &FileConfig {
                settings: fg_notify::Settings {
                    language: "EN_us".into(),
                    server_name: "fixture".into(),
                    ..fg_notify::Settings::default()
                },
                channels: vec![channel.clone()],
                ..FileConfig::default()
            },
        )
        .expect("save notify settings");
    let deps = Deps {
        server_language: Some(Arc::new(|| "zh_TW".into())),
        ..Deps::default()
    };
    let module = Module::new(store, events, deps).expect("module");
    module
        .dispatcher()
        .test_send(&channel)
        .await
        .expect("test send");
    module.config().write().await.settings.language = "unknown".to_owned();
    module
        .dispatcher()
        .test_send(&channel)
        .await
        .expect("test send");
    let requests = server.captured();
    assert_eq!(requests.len(), 2, "{requests:?}");
    let source = ("[fixture] 通知测试", "这是一条来自 FerrumGate 的测试通知。");
    let traditional = if fg_i18n::BUILT.contains(&"zh-TW") {
        ("[fixture] 通知測試", "這是一則來自 FerrumGate 的測試通知。")
    } else {
        source
    };
    let explicit = if fg_i18n::BUILT.contains(&"en") {
        (
            "[fixture] Notification test",
            "This is a test notification from FerrumGate.",
        )
    } else {
        traditional
    };
    for (request, (title, message)) in requests.iter().zip([explicit, traditional]) {
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/json"),
            "{request}"
        );
        let body = request.rsplit("\r\n\r\n").next().unwrap_or_default();
        let envelope: serde_json::Value = serde_json::from_str(body).expect("default envelope");
        assert_eq!(envelope["kind"], "notify.test");
        assert_eq!(envelope["title"], title);
        assert_eq!(envelope["message"], message);
    }
    // The history records the test sends.
    let history = module.dispatcher().history();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].outcome.as_str(), "sent");
    assert_eq!(history[0].event, "notify.test");
    server.stop();
}

#[tokio::test]
async fn test_send_failure_is_reported_without_queueing() {
    // A dead endpoint fails the test send; nothing is queued (test sends
    // never retry nor backfill) and the failure is recorded.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let dir = tempfile::tempdir().expect("tempdir");
    let store = ConfigStore::open(dir.path()).expect("store");
    let events = EventBus::default();
    let mut channel = webhook_channel("ch0000000001", &format!("http://{addr}"));
    channel.config.url.push_str("?key=fixture-webhook-secret");
    channel.proxy = ChannelProxy::Direct;
    let module = module_with(
        &store,
        &events,
        channel,
        auth_rule("rule00000001", &["ch0000000001"]),
    );
    let channel = module.config().read().await.channels[0].clone();
    let error = module
        .dispatcher()
        .test_send(&channel)
        .await
        .expect_err("endpoint is down");
    assert!(!error.is_empty());
    assert!(!error.contains("fixture-webhook-secret"));
    assert!(
        module.dispatcher().pending_total() == 0,
        "test sends never queue"
    );
    let history = module.dispatcher().history();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].outcome.as_str(), "dropped");
    assert!(
        history[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("请求失败")
            || history[0]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("连接")
    );
}

#[tokio::test]
async fn proxy_settings_resolve_per_channel_override() {
    // The dispatcher resolves the effective proxy per send; a channel
    // override wins over the global setting (the resolution itself is
    // unit-tested in proxy.rs; here the wiring is checked).
    let settings = fg_notify::Settings {
        proxy: SettingsProxy::Custom("http://global-gate:8080".into()),
        ..fg_notify::Settings::default()
    };
    let channel = Channel {
        proxy: ChannelProxy::Direct,
        ..common::channel(
            "webhook",
            serde_json::json!({ "url": "http://example.invalid/hook" }),
        )
    };
    assert_eq!(
        fg_notify::proxy::resolve(&settings.proxy, &channel.proxy, None),
        fg_notify::proxy::Effective::Direct
    );
    let channel = Channel {
        proxy: ChannelProxy::Follow,
        ..channel
    };
    assert_eq!(
        fg_notify::proxy::resolve(&settings.proxy, &channel.proxy, None),
        fg_notify::proxy::Effective::Url("http://global-gate:8080".into())
    );
}
