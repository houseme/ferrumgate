//! Embedded FerrumGate Wake-on-LAN agent scripts and SHA-256 checksums.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::model::encode_hex;

/// Static metadata and source for an embedded platform agent script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentScript {
    pub name: &'static str,
    pub platform: &'static str,
    pub content: &'static str,
    pub sha256: String,
}

const WINDOWS_PS1: &str = include_str!("../../assets/agents/windows.ps1");
const LINUX_SH: &str = include_str!("../../assets/agents/linux.sh");
const MACOS_SH: &str = include_str!("../../assets/agents/macos.sh");
const OPENWRT_SH: &str = include_str!("../../assets/agents/openwrt.sh");

fn compute_sha256(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    let digest = hasher.finalize();
    encode_hex(&digest)
}

/// Return all embedded agent scripts with precomputed SHA-256 digests.
pub fn agent_scripts() -> &'static [AgentScript] {
    static SCRIPTS: OnceLock<Vec<AgentScript>> = OnceLock::new();
    SCRIPTS.get_or_init(|| {
        vec![
            AgentScript {
                name: "windows.ps1",
                platform: "windows",
                content: WINDOWS_PS1,
                sha256: compute_sha256(WINDOWS_PS1),
            },
            AgentScript {
                name: "linux.sh",
                platform: "linux",
                content: LINUX_SH,
                sha256: compute_sha256(LINUX_SH),
            },
            AgentScript {
                name: "macos.sh",
                platform: "macos",
                content: MACOS_SH,
                sha256: compute_sha256(MACOS_SH),
            },
            AgentScript {
                name: "openwrt.sh",
                platform: "openwrt",
                content: OPENWRT_SH,
                sha256: compute_sha256(OPENWRT_SH),
            },
        ]
    })
}

/// Return a map of `filename -> sha256` for `GET /api/wol/agent-scripts`.
pub fn script_checksums() -> BTreeMap<String, String> {
    agent_scripts()
        .iter()
        .map(|s| (s.name.to_string(), s.sha256.clone()))
        .collect()
}

/// Look up an embedded agent script by exact filename (e.g. `linux.sh`).
pub fn get_script(name: &str) -> Option<&'static AgentScript> {
    agent_scripts().iter().find(|s| s.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_scripts_sha256() {
        let scripts = agent_scripts();
        assert_eq!(scripts.len(), 4);

        let checksums = script_checksums();
        for name in ["windows.ps1", "linux.sh", "macos.sh", "openwrt.sh"] {
            let script = get_script(name).expect("script must exist");
            assert_eq!(script.sha256.len(), 64);
            assert!(
                script
                    .sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
            assert_eq!(checksums.get(name), Some(&script.sha256));
            // Verify recomputation matches stored digest.
            assert_eq!(script.sha256, compute_sha256(script.content));
            // Verify FerrumGate branding & restricted action contract.
            assert!(script.content.contains("FerrumGate"));
            assert!(script.content.contains("shutdown"));
            assert!(script.content.contains("reboot"));
            assert!(script.content.contains("sleep"));
            assert!(!script.content.contains("eval "));
        }
        assert!(get_script("../etc/passwd").is_none());
    }
}
