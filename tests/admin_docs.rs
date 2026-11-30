use std::process::Command;

use anyhow::Result;
use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::HEXLOWER;
use serde_json::Value;

#[test]
fn api_docs_exports_core_management_routes_without_opening_config() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let repeat = tempfile::tempdir()?;
    let config = tempfile::tempdir()?;
    let unrelated = config.path().join("webservice.json");
    std::fs::write(&unrelated, b"this is deliberately invalid config")?;
    for target in [&directory, &repeat] {
        let output = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("api-docs")
            .arg(target.path())
            .env("FERRUMGATE_CONFIG_DIR", config.path())
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for file in ["openapi.json", "API.md"] {
        assert!(
            std::fs::read(directory.path().join(file))? == std::fs::read(repeat.path().join(file))?,
            "{file} differs between independent exports"
        );
    }
    let spec: Value =
        serde_json::from_slice(&std::fs::read(directory.path().join("openapi.json"))?)?;
    assert_eq!(spec["openapi"], "3.0.3");
    assert_eq!(
        spec["paths"]["/api/openapi.json"]["get"]["x-token-allowed"],
        true
    );
    let markdown = std::fs::read_to_string(directory.path().join("API.md"))?;
    for (path, method, scope) in [
        ("/api/webservice/listeners", "get", "webservice:read"),
        ("/api/webservice/settings", "put", "webservice:write"),
        ("/api/webservice/sites/batch", "post", "webservice:write"),
        ("/api/webservice/import/npm", "post", "webservice:write"),
        ("/api/portforward/rules", "get", "portforward:read"),
        ("/api/ssl/certs/{key}", "put", "ssl:write"),
        ("/api/status", "get", "status:read"),
        ("/api/system/info", "get", "status:read"),
        ("/api/logs", "get", "logs:read"),
    ] {
        assert_eq!(spec["paths"][path][method]["x-required-scope"], scope);
        assert!(markdown.contains(path));
    }
    for (path, method) in [
        ("/api/tokens", "get"),
        ("/api/history", "get"),
        ("/api/history/versions", "get"),
        ("/api/history/compare", "get"),
        ("/api/system/settings", "put"),
        ("/api/system/restart", "post"),
        ("/api/system/confirm", "get"),
        ("/api/system/confirm/connect", "get"),
        ("/api/system/confirm/rollback", "post"),
        ("/api/audit", "get"),
    ] {
        assert_eq!(
            spec["paths"][path][method]["x-token-allowed"], false,
            "missing or incorrect session-only metadata for {method} {path}"
        );
        assert!(markdown.contains(path));
    }
    assert_eq!(
        std::fs::read(unrelated)?,
        b"this is deliberately invalid config"
    );
    assert_eq!(std::fs::read_dir(config.path())?.count(), 1);
    check_snapshots(spec, &markdown)?;
    Ok(())
}

fn check_snapshots(mut spec: Value, markdown: &str) -> Result<()> {
    // Canonicalize object keys across serde_json feature combinations.
    // Keep array order and all schema and operation metadata in the digest.
    spec.sort_all_objects();
    let fingerprint = HEXLOWER.encode(digest(&SHA256, &serde_json::to_vec(&spec)?).as_ref());
    if std::env::var_os("FERRUMGATE_UPDATE_API_SNAPSHOT").is_some_and(|value| value == "1") {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        std::fs::write(fixtures.join("admin-api.md"), markdown)?;
        std::fs::write(
            fixtures.join("admin-api.openapi.sha256"),
            format!("{fingerprint}\n"),
        )?;
    } else {
        const REFRESH: &str = "Review the generated API changes before refreshing snapshots with \
            FERRUMGATE_UPDATE_API_SNAPSHOT=1 cargo test --workspace --locked --test admin_docs";
        assert_eq!(
            markdown,
            include_str!("fixtures/admin-api.md").replace("\r\n", "\n"),
            "{REFRESH}"
        );
        assert_eq!(
            fingerprint,
            include_str!("fixtures/admin-api.openapi.sha256").trim_end(),
            "OpenAPI fingerprint mismatch. {REFRESH}"
        );
    }
    Ok(())
}
