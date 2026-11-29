//! Docker Engine event stream watcher (`Kind::DockerExited` on abnormal exit / OOM,
//! 30s retry when unavailable) and container log follower helper for WP-52 `fg-guard`.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use fg_core::events::{Event, EventBus, Kind};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::client::{DockerClient, DockerError};
use crate::model::{DockerEvent, limits};

/// Evaluates a raw Docker Engine event and converts abnormal container exits
/// (`die` with non-zero `exitCode`, or `oom`) into a FerrumGate [`Event`] (`Kind::DockerExited`).
/// Normal exits (`exitCode == 0`) return `None`.
pub fn abnormal_exit_event(ev: &DockerEvent) -> Option<Event> {
    if !ev.kind.eq_ignore_ascii_case("container") {
        return None;
    }
    let container_name = ev
        .actor
        .attributes
        .get("name")
        .cloned()
        .unwrap_or_else(|| ev.actor.id.chars().take(12).collect());
    let image = ev
        .actor
        .attributes
        .get("image")
        .cloned()
        .unwrap_or_default();

    if ev.action.eq_ignore_ascii_case("oom") {
        let mut out = Event::new(Kind::DockerExited, "docker");
        out.args.push(("container", container_name.clone()));
        out.args.push(("reason", "oom".to_owned()));
        out.args.push(("exitCode", "137".to_owned()));
        out.fields.push(("container", container_name));
        out.fields.push(("containerId", ev.actor.id.clone()));
        out.fields.push(("image", image));
        out.fields.push(("reason", "oom".to_owned()));
        out.dedup = Some(format!("docker.oom:{}:{}", ev.actor.id, ev.time));
        return Some(out);
    }

    if ev.action.eq_ignore_ascii_case("die") {
        let exit_code_str = ev
            .actor
            .attributes
            .get("exitCode")
            .map(String::as_str)
            .unwrap_or("0");
        let exit_code: i64 = exit_code_str.trim().parse().unwrap_or(0);
        if exit_code == 0 {
            return None;
        }
        let mut out = Event::new(Kind::DockerExited, "docker");
        out.args.push(("container", container_name.clone()));
        out.args.push(("reason", "exited".to_owned()));
        out.args.push(("exitCode", exit_code.to_string()));
        out.fields.push(("container", container_name));
        out.fields.push(("containerId", ev.actor.id.clone()));
        out.fields.push(("image", image));
        out.fields.push(("exitCode", exit_code.to_string()));
        out.fields.push(("reason", "exited".to_owned()));
        out.dedup = Some(format!(
            "docker.die:{}:{}:{}",
            ev.actor.id, exit_code, ev.time
        ));
        return Some(out);
    }

    None
}

/// Continuously subscribes to Docker Engine `/events`, publishing `Kind::DockerExited`
/// on `event_bus` for abnormal exits and OOM kills. Retries every `retry_interval`
/// (default 30s) when Docker is unavailable or the stream disconnects.
pub async fn watch_events_loop(
    client_slot: Arc<ArcSwap<DockerClient>>,
    event_bus: EventBus,
    retry_interval: Duration,
    cancel: CancellationToken,
) {
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let client = (**client_slot.load()).clone();
        match client.events_stream(cancel.clone()).await {
            Ok(mut rx) => {
                while let Some(item) = rx.recv().await {
                    match item {
                        Ok(ev) => {
                            if let Some(fg_ev) = abnormal_exit_event(&ev) {
                                event_bus.publish(fg_ev);
                            }
                        }
                        Err(err) => {
                            tracing::debug!(%err, "docker events stream interrupted; will retry");
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                tracing::debug!(%err, "docker unavailable for events subscription; retrying");
            }
        }

        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(retry_interval) => {}
        }
    }
}

/// Runs the default event watcher using the WP-60 §3.4 30-second retry interval.
pub async fn watch_events(
    client_slot: Arc<ArcSwap<DockerClient>>,
    event_bus: EventBus,
    cancel: CancellationToken,
) {
    watch_events_loop(
        client_slot,
        event_bus,
        limits::EVENTS_RETRY_INTERVAL,
        cancel,
    )
    .await;
}

/// Container log follower helper exposed to WP-52 (`fg-guard` `DockerFollow`):
/// subscribes to `container_id` logs (`follow=true`) and streams lines over an `mpsc::Receiver<String>`.
pub async fn follow_container_logs(
    client: &DockerClient,
    container_id: &str,
    tail: Option<usize>,
    cancel: CancellationToken,
) -> Result<mpsc::Receiver<String>, DockerError> {
    let mut raw_rx = client
        .stream_container_logs(container_id, true, false, tail, cancel.clone())
        .await?;
    let (tx, rx) = mpsc::channel(256);
    tokio::spawn(async move {
        while let Some(item) = raw_rx.recv().await {
            match item {
                Ok(line) => {
                    if tx.send(line).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    Ok(rx)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::model::DockerActor;

    #[test]
    fn events_exited_nonzero_or_oom_publishes_and_zero_is_ignored() {
        let make_ev = |action: &str, exit_code: Option<&str>| {
            let mut attrs = HashMap::new();
            attrs.insert("name".into(), "web".into());
            attrs.insert("image".into(), "nginx:latest".into());
            if let Some(code) = exit_code {
                attrs.insert("exitCode".into(), code.into());
            }
            DockerEvent {
                kind: "container".into(),
                action: action.into(),
                actor: DockerActor {
                    id: "deadbeef1234567890".into(),
                    attributes: attrs,
                },
                time: 1_700_000_000,
            }
        };

        // Exit code 0 -> must NOT publish.
        assert!(abnormal_exit_event(&make_ev("die", Some("0"))).is_none());

        // Non-zero exit -> Kind::DockerExited.
        let non_zero = abnormal_exit_event(&make_ev("die", Some("137"))).expect("non-zero die");
        assert_eq!(non_zero.kind, Kind::DockerExited);
        assert_eq!(non_zero.module, "docker");
        assert!(
            non_zero
                .fields
                .iter()
                .any(|(k, v)| *k == "exitCode" && v == "137")
        );

        // OOM -> Kind::DockerExited with reason=oom.
        let oom = abnormal_exit_event(&make_ev("oom", None)).expect("oom");
        assert_eq!(oom.kind, Kind::DockerExited);
        assert!(oom.fields.iter().any(|(k, v)| *k == "reason" && v == "oom"));

        // Unrelated event -> None.
        assert!(abnormal_exit_event(&make_ev("start", None)).is_none());
    }
}
