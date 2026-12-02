#![cfg(any(target_os = "linux", target_os = "macos"))]

use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_perf::{FileConfig, Module};
use fg_proc::{LogHandle, Owner, Spec, Supervisor};

#[tokio::test]
async fn configured_sampler_reads_supervised_children() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let store = ConfigStore::open(directory.path())?;
    store.save("perf", &FileConfig::default())?;
    let module = Module::configured(store, EventBus::default())?.expect("configured perf");
    let service = module.service();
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
    assert!(first.processes[0].rss.is_some());
    assert!(first.processes[0].cpu.is_none());

    service.sample_once().await;
    let second = service.processes(Some("perf-test"));
    assert!(second.processes[0].cpu.is_some_and(|value| value >= 0.0));
    assert!(!second.processes[0].gone);

    child.stop().await?;
    service.sample_once().await;
    assert!(service.processes(Some("perf-test")).processes[0].gone);
    Ok(())
}
