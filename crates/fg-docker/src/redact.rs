//! Read-only redaction and caller authorization context for WP-60.
//!
//! Read-only accounts and tokens with only `docker:read` must never see:
//! - Container `Env` values (variable names are kept; values become `********`)
//! - Container `Cmd`, `Entrypoint`, `Args`, and list `Command`
//! - Process `top` command arguments
//! - Image `Config.Env` values, `Config.Cmd`, `Config.Entrypoint`, and build history `CreatedBy`
//! - Registry passwords in `Settings`

use crate::model::{
    ContainerInspect, ContainerProcessList, ContainerSummary, ImageHistoryItem, ImageInspect,
    Settings, limits,
};
use crate::validate::mask_settings;

/// Authorization role of the caller invoking Docker routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerRole {
    /// Read-only account or `docker:read` token.
    ReadOnly,
    /// API token with `docker:write`.
    ApiWrite,
    /// Full authenticated admin session.
    Session,
}

/// Caller context propagated by middleware or standalone test headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerContext {
    pub role: CallerRole,
    pub actor_id: String,
}

impl Default for CallerContext {
    fn default() -> Self {
        Self {
            role: CallerRole::Session,
            actor_id: "default-session".to_owned(),
        }
    }
}

impl CallerContext {
    pub fn can_write(&self) -> bool {
        matches!(self.role, CallerRole::ApiWrite | CallerRole::Session)
    }
}

/// Masks `KEY=VALUE` environment variable strings to `KEY=********`, preserving keys.
pub fn redact_env_vars(env: &mut [String]) {
    for entry in env.iter_mut() {
        if let Some((key, _)) = entry.split_once('=') {
            *entry = format!("{key}={}", limits::MASKED_SECRET);
        }
    }
}

/// Masks a command/argument vector so secret flags/values are hidden while indicating presence.
fn redact_vec(vec: &mut Vec<String>) {
    if !vec.is_empty() {
        *vec = vec![limits::MASKED_SECRET.to_owned()];
    }
}

/// Redacts sensitive fields in a [`ContainerSummary`] for read-only callers.
pub fn redact_container_summary(summary: &mut ContainerSummary) {
    if !summary.command.is_empty() {
        summary.command = limits::MASKED_SECRET.to_owned();
    }
}

/// Redacts sensitive fields in a [`ContainerInspect`] for read-only callers.
pub fn redact_container_inspect(inspect: &mut ContainerInspect) {
    redact_env_vars(&mut inspect.config.env);
    if let Some(cmd) = &mut inspect.config.cmd {
        redact_vec(cmd);
    }
    if let Some(entrypoint) = &mut inspect.config.entrypoint {
        redact_vec(entrypoint);
    }
    redact_vec(&mut inspect.args);
}

/// Redacts process command arguments in a [`ContainerProcessList`] (`docker top`).
///
/// Looks for `CMD` or `COMMAND` column (case-insensitive); if the engine output
/// omits a recognized command column name, falls back to masking the last column
/// of every process row so secret arguments can never leak.
pub fn redact_process_list(top: &mut ContainerProcessList) {
    let cmd_col = top.titles.iter().position(|title| {
        let upper = title.trim().to_ascii_uppercase();
        upper == "CMD" || upper == "COMMAND" || upper == "ARGS"
    });
    for row in &mut top.processes {
        if row.is_empty() {
            continue;
        }
        let idx = cmd_col.unwrap_or(row.len() - 1);
        if let Some(cell) = row.get_mut(idx)
            && !cell.is_empty()
        {
            *cell = limits::MASKED_SECRET.to_owned();
        }
    }
}

/// Redacts sensitive fields in an [`ImageInspect`] (Env values, Cmd, Entrypoint, history).
pub fn redact_image_inspect(inspect: &mut ImageInspect) {
    redact_env_vars(&mut inspect.config.env);
    if let Some(cmd) = &mut inspect.config.cmd {
        redact_vec(cmd);
    }
    if let Some(entrypoint) = &mut inspect.config.entrypoint {
        redact_vec(entrypoint);
    }
    redact_image_history(&mut inspect.history);
}

/// Redacts build history `CreatedBy` instructions for read-only callers.
pub fn redact_image_history(history: &mut [ImageHistoryItem]) {
    for item in history.iter_mut() {
        if !item.created_by.is_empty() {
            item.created_by = limits::MASKED_SECRET.to_owned();
        }
    }
}

/// Redacts registry passwords in [`Settings`].
pub fn redact_settings(settings: &Settings) -> Settings {
    mask_settings(settings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ContainerConfig, RegistryLogin};

    #[test]
    fn readonly_sees_names_not_values() {
        let mut inspect = ContainerInspect {
            id: "abc".into(),
            args: vec!["--token=secret123".into(), "--port=8080".into()],
            config: ContainerConfig {
                env: vec![
                    "DB_PASSWORD=s3cr3t".into(),
                    "API_KEY=top-secret".into(),
                    "EMPTY_FLAG".into(),
                ],
                cmd: Some(vec!["serve".into(), "--secret=xyz".into()]),
                entrypoint: Some(vec!["/entrypoint.sh".into(), "--pass=123".into()]),
                ..ContainerConfig::default()
            },
            ..ContainerInspect::default()
        };

        redact_container_inspect(&mut inspect);

        assert_eq!(
            inspect.config.env,
            vec!["DB_PASSWORD=********", "API_KEY=********", "EMPTY_FLAG"]
        );
        assert_eq!(inspect.config.cmd, Some(vec!["********".into()]));
        assert_eq!(inspect.config.entrypoint, Some(vec!["********".into()]));
        assert_eq!(inspect.args, vec!["********"]);

        let mut summary = ContainerSummary {
            command: "/app --db-pass=secret".into(),
            ..ContainerSummary::default()
        };
        redact_container_summary(&mut summary);
        assert_eq!(summary.command, "********");

        // Process list with CMD column.
        let mut top = ContainerProcessList {
            titles: vec!["UID".into(), "PID".into(), "CMD".into()],
            processes: vec![vec![
                "root".into(),
                "1".into(),
                "nginx -g daemon off; --secret=abc".into(),
            ]],
        };
        redact_process_list(&mut top);
        assert_eq!(top.processes[0], vec!["root", "1", "********"]);

        // Process list without recognized CMD column falls back to last column.
        let mut top_no_cmd = ContainerProcessList {
            titles: vec!["PID".into(), "EXEC".into()],
            processes: vec![vec!["42".into(), "/bin/app --key=secret".into()]],
        };
        redact_process_list(&mut top_no_cmd);
        assert_eq!(top_no_cmd.processes[0], vec!["42", "********"]);

        // Image inspect & history redaction.
        let mut img = ImageInspect {
            config: ContainerConfig {
                env: vec!["BUILD_TOKEN=leaked".into()],
                cmd: Some(vec!["/run".into(), "--secret".into()]),
                entrypoint: Some(vec!["/init".into()]),
                ..ContainerConfig::default()
            },
            history: vec![ImageHistoryItem {
                created_by: "RUN curl -H 'Auth: secret' ...".into(),
                ..ImageHistoryItem::default()
            }],
            ..ImageInspect::default()
        };
        redact_image_inspect(&mut img);
        assert_eq!(img.config.env, vec!["BUILD_TOKEN=********"]);
        assert_eq!(img.config.cmd, Some(vec!["********".into()]));
        assert_eq!(img.config.entrypoint, Some(vec!["********".into()]));
        assert_eq!(img.history[0].created_by, "********");

        // Settings registry password redaction.
        let settings = Settings {
            registries: vec![RegistryLogin {
                server: "docker.io".into(),
                username: "bob".into(),
                password: "my-password".into(),
            }],
            ..Settings::default()
        };
        let redacted = redact_settings(&settings);
        assert_eq!(redacted.registries[0].password, "********");
    }
}
