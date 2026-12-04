#![cfg(any(target_os = "linux", target_os = "macos"))]

use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_perf::{FileConfig, Module, runtime::ProcessSampleStatus};
use fg_proc::{LogHandle, Owner, Spec, Supervisor};

#[tokio::test]
async fn configured_sampler_reads_supervised_children() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("perf", &FileConfig::default())?;
    let module = Module::configured(store, EventBus::default())?.expect("configured perf");
    let service = module.service();
    let before = service.processes(Some("perf-test"));
    assert!(before.processes.is_empty());
    assert_eq!(before.sampled_at, None);
    assert_eq!(before.sample_age_ms, None);
    let owner = Owner::new("perf-test", "child");
    let mut spec = Spec::new(owner.clone(), "/bin/sleep");
    spec.args.push("45".into());
    let child = Supervisor::new(spec, LogHandle::new(|_, _| {}));
    child.start().await?;

    service.sample_once().await;
    let first = service.processes(Some("perf-test"));
    assert_eq!(first.processes.len(), 1);
    assert_eq!(first.processes[0].key, owner.to_string());
    assert_eq!(first.processes[0].name, "sleep");
    assert_eq!(first.processes[0].pid, child.state().pid);
    assert_eq!(
        first.processes[0].started_at,
        child.state().since.map(fg_perf::rfc3339)
    );
    assert_eq!(first.processes[0].restarts, Some(0));
    assert!(first.processes[0].rss.is_some());
    assert!(first.processes[0].cpu.is_none());
    assert_eq!(
        first.processes[0].sample_status,
        ProcessSampleStatus::Available
    );
    assert!(first.sampled_at.is_some());
    assert!(first.sample_age_ms.is_some());
    assert_eq!(first.processes[0].sampled_at, first.sampled_at);

    service.sample_once().await;
    let second = service.processes(Some("perf-test"));
    assert!(second.processes[0].cpu.is_some_and(|value| value >= 0.0));
    assert!(!second.processes[0].gone);

    child.stop().await?;
    service.sample_once().await;
    let after = service.processes(Some("perf-test"));
    assert!(after.processes[0].gone);
    assert_eq!(after.processes[0].sample_status, ProcessSampleStatus::Gone);
    assert_eq!(after.processes[0].sampled_at, second.sampled_at);
    assert_eq!(after.processes[0].started_at, first.processes[0].started_at);
    assert_eq!(after.processes[0].history, second.processes[0].history);
    let history = service.overview(fg_perf::Window::Min);
    assert!(
        history.series["managedRss"]
            .points
            .last()
            .unwrap()
            .value
            .is_none()
    );

    child.start().await?;
    service.sample_once().await;
    let restarted = service.processes(Some("perf-test"));
    child.stop().await?;
    assert_eq!(restarted.processes.len(), 1);
    let row = &restarted.processes[0];
    assert!(!row.gone);
    assert_ne!(row.started_at, first.processes[0].started_at);
    assert_eq!(row.history.len(), 1);
    assert!(row.history[0].cpu.is_none());
    assert!(row.history[0].rss.is_some());
    Ok(())
}
