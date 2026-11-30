use std::process::Command;

use anyhow::Result;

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
    let spec: serde_json::Value =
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
        ("/api/system/settings", "put"),
        ("/api/system/restart", "post"),
        ("/api/system/confirm", "get"),
        ("/api/system/confirm/connect", "get"),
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
    Ok(())
}
