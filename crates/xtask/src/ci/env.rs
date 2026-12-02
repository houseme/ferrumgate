//! Detection of the external setups the WP-91 jobs and tests can require:
//! Pebble (ACME end to end), Docker (Alpine smoke tests), the real-network
//! opt-in and the real Lucky sample (WP-91 §3.2 `Env`). Tests and jobs read
//! this and skip with an explicit reason instead of vanishing quietly
//! (WP-91 §3.3「需要外部环境的测试」).

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use crate::ci::jobs::Job;

const PEBBLE_SETUP: &str = "needs executable Pebble and pebble-challtestsrv: set FGATE_PEBBLE and FGATE_PEBBLE_DNS, \
     use GATELY_PEBBLE_BIN with a sibling pebble-challtestsrv, \
     set GATELY_PEBBLE_SRC to a checkout with both built binaries, or add both to PATH";

/// The environment variables mirror the upstream `CONTRIBUTING.md` contract
/// (WP-91 §2): `GATELY_PEBBLE_BIN`, `GATELY_PEBBLE_SRC`, `GATELY_NET_TEST=1`
/// and `GATELY_LUCKY_SAMPLE`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Env {
    pub has_pebble: bool,
    pub has_docker: bool,
    pub has_ui_tools: bool,
    pub net_test: bool,
    pub lucky_sample: Option<PathBuf>,
}

impl Env {
    /// `Err(reason)` when the job's external setup is missing; the reason
    /// names the variable that provides it. Jobs without external needs are
    /// always ready.
    pub fn ready_for(&self, job: Job) -> Result<(), String> {
        match job {
            Job::Pebble if !cfg!(unix) => Err("Pebble ACME fixtures require Unix".to_string()),
            Job::Pebble if !self.has_pebble => Err(PEBBLE_SETUP.to_string()),
            Job::Ui if !self.has_ui_tools => Err(
                "needs pinned Trunk, wasm-bindgen and gzip on PATH, plus the wasm32-unknown-unknown Rust target"
                    .to_string(),
            ),
            Job::OpenwrtSmoke if !self.has_docker => {
                Err("needs Docker for the pinned-Alpine smoke-test container".to_string())
            }
            _ => Ok(()),
        }
    }

    /// Real public-network tests (real DNS providers, real notification
    /// channels) are never run in CI; locally they stay behind this opt-in.
    pub fn real_network_hint(&self) -> Option<String> {
        (!self.net_test).then(|| {
            "real-network tests stay skipped; set GATELY_NET_TEST=1 to enable them".to_string()
        })
    }
}

/// Probes the process environment; pure input for the skip decisions above.
pub fn detect() -> Env {
    Env {
        has_pebble: pebble_binaries().is_ok(),
        has_docker: has_binary("docker"),
        has_ui_tools: ["trunk", "wasm-bindgen", "gzip"]
            .into_iter()
            .all(has_binary),
        net_test: std::env::var_os("GATELY_NET_TEST").is_some_and(|value| value == "1"),
        lucky_sample: std::env::var_os("GATELY_LUCKY_SAMPLE")
            .map(PathBuf::from)
            .filter(|path| path.exists()),
    }
}

#[derive(Debug)]
pub(super) struct PebbleBinaries {
    pub pebble: PathBuf,
    pub dns: PathBuf,
}

pub(super) fn pebble_binaries() -> Result<PebbleBinaries, String> {
    if !cfg!(unix) {
        return Err("Pebble ACME fixtures require Unix".to_string());
    }
    resolve_pebble(|key| std::env::var_os(key))
}

fn resolve_pebble(var: impl Fn(&str) -> Option<OsString>) -> Result<PebbleBinaries, String> {
    let paths = var("PATH");
    let search_path = || paths.as_deref().into_iter().flat_map(std::env::split_paths);
    let source = var("GATELY_PEBBLE_SRC").map(PathBuf::from);
    let source_bin = source.as_ref().map(|root| root.join("bin"));
    let resolve = |keys: &[&str], name: &str, sibling: Option<&Path>| {
        if let Some((key, path)) = keys
            .iter()
            .find_map(|&key| var(key).map(|path| (key, path)))
        {
            let path = Path::new(&path);
            return executable_path(path)
                .or_else(|| {
                    if path.components().count() != 1 {
                        return None;
                    }
                    search_path().find_map(|dir| executable_path(&dir.join(path)))
                })
                .ok_or_else(|| format!("{key} must name an executable; {PEBBLE_SETUP}"));
        }
        let binary = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        sibling
            .into_iter()
            .chain(source.as_deref())
            .chain(source_bin.as_deref())
            .map(|dir| dir.join(&binary))
            .chain(search_path().map(|dir| dir.join(&binary)))
            .find_map(|path| executable_path(&path))
            .ok_or_else(|| PEBBLE_SETUP.to_string())
    };
    let pebble = resolve(&["FGATE_PEBBLE", "GATELY_PEBBLE_BIN"], "pebble", None)?;
    let dns = resolve(
        &["FGATE_PEBBLE_DNS"],
        "pebble-challtestsrv",
        pebble.parent(),
    )?;
    Ok(PebbleBinaries { pebble, dns })
}

fn executable_path(path: &Path) -> Option<PathBuf> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    std::fs::canonicalize(path).ok()
}

pub(super) fn chrome_binary() -> anyhow::Result<PathBuf> {
    use anyhow::{Context, ensure};
    ensure!(
        cfg!(unix),
        "the management UI browser smoke test requires Unix"
    );
    let executable = std::env::var_os("FGATE_CHROME")
        .context("set FGATE_CHROME to an installed Chrome or Chromium executable")?;
    let path = Path::new(&executable);
    executable_path(path)
        .or_else(|| {
            if path.components().count() != 1 {
                return None;
            }
            std::env::var_os("PATH").and_then(|paths| {
                std::env::split_paths(&paths).find_map(|dir| executable_path(&dir.join(path)))
            })
        })
        .context("FGATE_CHROME must name an executable Chrome or Chromium binary")
}

/// PATH lookup without shelling out (works the same in CI and locally).
pub fn has_binary(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    let executable = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    std::env::split_paths(&paths).any(|dir| dir.join(&executable).is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci::jobs::Job;

    fn empty() -> Env {
        Env {
            has_pebble: false,
            has_docker: false,
            has_ui_tools: false,
            net_test: false,
            lucky_sample: None,
        }
    }

    #[test]
    fn env_detect_skips_with_reason() {
        // WP-91 §6: without Pebble / Docker the skip reasons must name the
        // setup, never fail silently or crash.
        let env = empty();
        let pebble = env.ready_for(Job::Pebble).unwrap_err();
        assert!(
            pebble.contains(if cfg!(unix) {
                "GATELY_PEBBLE_BIN"
            } else {
                "Unix"
            }),
            "{pebble}"
        );
        let docker = env.ready_for(Job::OpenwrtSmoke).unwrap_err();
        assert!(docker.contains("Docker"), "{docker}");
        let ui = env.ready_for(Job::Ui).unwrap_err();
        assert!(ui.contains("Trunk") && ui.contains("wasm-bindgen"), "{ui}");
        // Jobs without external needs are never blocked by the environment.
        for job in [Job::Clippy, Job::Matrix, Job::Docs] {
            assert!(
                env.ready_for(job).is_ok(),
                "{:?} needs no external setup",
                job
            );
        }
    }

    #[test]
    fn env_ready_when_setups_present() {
        let env = Env {
            has_pebble: true,
            has_docker: true,
            has_ui_tools: true,
            net_test: true,
            lucky_sample: None,
        };
        assert_eq!(env.ready_for(Job::Pebble).is_ok(), cfg!(unix));
        assert!(env.ready_for(Job::OpenwrtSmoke).is_ok());
        assert!(env.ready_for(Job::Ui).is_ok());
        assert!(env.real_network_hint().is_none());
    }

    #[test]
    fn real_network_tests_report_the_opt_in() {
        let hint = empty().real_network_hint().expect("hint when net_test off");
        assert!(hint.contains("GATELY_NET_TEST"), "{hint}");
        let mut enabled = empty();
        enabled.net_test = true;
        assert!(enabled.real_network_hint().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn resolves_prebuilt_checkout_local_install_and_explicit_paths() -> anyhow::Result<()> {
        use std::{collections::HashMap, fs, os::unix::fs::PermissionsExt};

        let tmp = tempfile::tempdir()?;
        let bin = tmp.path().join("bin");
        fs::create_dir(&bin)?;
        let mut vars = HashMap::from([("GATELY_PEBBLE_SRC", tmp.path().as_os_str().to_owned())]);
        assert!(resolve_pebble(|key| vars.get(key).cloned()).is_err());

        let pebble = bin.join("pebble");
        let dns = bin.join("pebble-challtestsrv");
        for path in [&pebble, &dns] {
            fs::write(path, b"fixture")?;
        }
        fs::set_permissions(&pebble, fs::Permissions::from_mode(0o700))?;
        assert!(
            resolve_pebble(|key| vars.get(key).cloned())
                .unwrap_err()
                .contains("pebble-challtestsrv")
        );
        fs::set_permissions(&dns, fs::Permissions::from_mode(0o700))?;
        let prebuilt = resolve_pebble(|key| vars.get(key).cloned()).unwrap();
        assert_eq!(prebuilt.pebble, pebble.canonicalize()?);
        assert_eq!(prebuilt.dns, dns.canonicalize()?);

        vars.clear();
        vars.insert("PATH", std::env::join_paths([&bin])?);
        let local = resolve_pebble(|key| vars.get(key).cloned()).unwrap();
        assert_eq!(local.pebble, prebuilt.pebble);
        assert_eq!(local.dns, prebuilt.dns);

        vars.clear();
        vars.insert("GATELY_PEBBLE_BIN", pebble.into_os_string());
        assert_eq!(
            resolve_pebble(|key| vars.get(key).cloned()).unwrap().dns,
            prebuilt.dns
        );
        vars.insert("FGATE_PEBBLE", "missing".into());
        assert!(
            resolve_pebble(|key| vars.get(key).cloned())
                .unwrap_err()
                .starts_with("FGATE_PEBBLE must")
        );
        vars.insert("FGATE_PEBBLE", prebuilt.pebble.as_os_str().to_owned());
        vars.insert("FGATE_PEBBLE_DNS", prebuilt.dns.as_os_str().to_owned());
        let explicit = resolve_pebble(|key| vars.get(key).cloned()).unwrap();
        assert_eq!(explicit.pebble, prebuilt.pebble);
        assert_eq!(explicit.dns, prebuilt.dns);
        Ok(())
    }
}
