use std::{path::Path, process::Command};

use anyhow::{Context, Result};
use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::HEXLOWER;
use serde_json::Value;

fn export(config: &Path, output: &Path, modules: &[&str]) -> Result<()> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fgate"));
    command
        .arg("api-docs")
        .arg(output)
        .env("FERRUMGATE_CONFIG_DIR", config);
    for module in modules {
        command.args(["--module", module]);
    }
    let result = command.output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
fn api_docs_exports_core_management_routes_without_opening_config() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let repeat = tempfile::tempdir()?;
    let config = tempfile::tempdir()?;
    let unrelated = config.path().join("webservice.json");
    std::fs::write(&unrelated, b"this is deliberately invalid config")?;
    for target in [&directory, &repeat] {
        export(config.path(), target.path(), &[])?;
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
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-ca",
            "get",
            "webservice:read",
        ),
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-ca",
            "put",
            "webservice:write",
        ),
        ("/api/portforward/rules", "get", "portforward:read"),
        ("/api/ssl/certs/{key}", "put", "ssl:write"),
        ("/api/ssl/certs/{key}/rotation", "get", "ssl:read"),
        ("/api/ssl/certs/{key}/rotation", "put", "ssl:write"),
        ("/api/ssl/certs/{key}/rotation/preview", "post", "ssl:write"),
        ("/api/ssl/certs-delete", "post", "ssl:write"),
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle",
            "get",
            "webservice:read",
        ),
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle",
            "put",
            "webservice:write",
        ),
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-response-headers",
            "get",
            "webservice:read",
        ),
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-response-headers",
            "put",
            "webservice:write",
        ),
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-balancing",
            "get",
            "webservice:read",
        ),
        (
            "/api/webservice/listeners/{listener}/sites/{site}/upstream-balancing",
            "put",
            "webservice:write",
        ),
        ("/api/status", "get", "status:read"),
        ("/api/system/info", "get", "status:read"),
        ("/api/logs", "get", "logs:read"),
        ("/api/logs/window", "get", "logs:read"),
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
        ("/api/system/upgrade/checksums/preflight", "post"),
        ("/api/system/upgrade/artifact/verify", "post"),
        ("/api/system/upgrade/artifact/stage", "get"),
        ("/api/system/upgrade/artifact/stage", "post"),
        ("/api/system/upgrade/artifact/stage", "delete"),
        ("/api/system/upgrade/artifact/stage/inspect", "post"),
        ("/api/audit", "get"),
        ("/api/ssl/certs/{key}/deploy-local", "post"),
        ("/api/webservice/panels/{key}/links", "get"),
        ("/api/webservice/listeners/{key}/port/preview", "post"),
        ("/api/webservice/listeners/{key}/port", "put"),
        (
            "/api/webservice/listeners/{key}/secondary-port/preview",
            "post",
        ),
        ("/api/webservice/listeners/{key}/secondary-port", "put"),
    ] {
        assert_eq!(
            spec["paths"][path][method]["x-token-allowed"], false,
            "missing or incorrect session-only metadata for {method} {path}"
        );
        assert!(markdown.contains(path));
    }
    let audit = &spec["paths"]["/api/audit"]["get"];
    assert!(audit["responses"]["409"].is_object());
    let anchor = audit["parameters"]
        .as_array()
        .and_then(|parameters| {
            parameters
                .iter()
                .find(|parameter| parameter["name"] == "anchor")
        })
        .context("missing audit paging anchor parameter")?;
    assert_eq!(anchor["required"], false);
    let logs = &spec["paths"]["/api/logs"]["get"];
    assert_eq!(
        logs["responses"]["200"]["headers"]["x-ferrumgate-logs-has-more"]["schema"]["type"],
        "string"
    );
    let module = audit["parameters"]
        .as_array()
        .and_then(|parameters| {
            parameters
                .iter()
                .find(|parameter| parameter["name"] == "module")
        })
        .context("missing audit module filter parameter")?;
    assert_eq!(module["required"], false);
    let token_delete = &spec["paths"]["/api/tokens/{id}"]["delete"];
    assert_eq!(token_delete["x-token-allowed"], false);
    let revocation = token_delete["parameters"]
        .as_array()
        .and_then(|parameters| {
            parameters
                .iter()
                .find(|parameter| parameter["name"] == "If-Match")
        })
        .context("missing token revocation revision header")?;
    assert_eq!(revocation["in"], "header");
    assert_eq!(revocation["required"], false);
    assert!(token_delete["responses"]["412"].is_object());
    let forwarding = &spec["paths"]["/api/portforward/settings"]["get"];
    assert_eq!(forwarding["x-required-scope"], "portforward:read");
    assert_eq!(
        forwarding["responses"]["200"]["headers"]["x-ferrumgate-udp-session-usage"]["schema"]["type"],
        "string"
    );
    assert_eq!(
        forwarding["responses"]["200"]["headers"]["x-ferrumgate-tcp-active-connections"]["schema"]
            ["type"],
        "string"
    );
    for header in [
        "x-ferrumgate-tcp-startup-listeners",
        "x-ferrumgate-udp-startup-listeners",
    ] {
        assert_eq!(
            forwarding["responses"]["200"]["headers"][header]["schema"]["type"],
            "string"
        );
    }
    let artifact = &spec["paths"]["/api/system/upgrade/artifact/verify"]["post"];
    assert_eq!(artifact["x-upload-max-bytes"], 128 * 1024 * 1024);
    assert_eq!(
        spec["paths"]["/api/system/upgrade/artifact/stage"]["post"]["x-upload-max-bytes"],
        128 * 1024 * 1024
    );
    assert_eq!(
        spec["paths"]["/api/system/upgrade/artifact/stage/inspect"]["post"]["x-upload-max-bytes"],
        1024
    );
    assert_eq!(
        spec["paths"]["/api/webservice/listeners/{listener}/sites/{site}/upstream-ca"]["put"]["x-upload-max-bytes"],
        1024
    );
    let read_idle = &spec["paths"]["/api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle"]
        ["put"];
    assert_eq!(read_idle["x-upload-max-bytes"], 1024);
    let policy = &read_idle["requestBody"]["content"]["application/json"]["schema"]["properties"];
    assert_eq!(policy["seconds"]["maximum"], 3600);
    assert!(read_idle["responses"]["409"].is_object());
    let response_headers = &spec["paths"]["/api/webservice/listeners/{listener}/sites/{site}/upstream-response-headers"]
        ["put"];
    assert_eq!(response_headers["x-upload-max-bytes"], 1024);
    let policy =
        &response_headers["requestBody"]["content"]["application/json"]["schema"]["properties"];
    assert_eq!(policy["seconds"]["maximum"], 86_400);
    assert!(response_headers["responses"]["409"].is_object());
    let balancing = &spec["paths"]["/api/webservice/listeners/{listener}/sites/{site}/upstream-balancing"]
        ["put"];
    assert_eq!(balancing["x-upload-max-bytes"], 4096);
    assert_eq!(
        spec["paths"]["/api/ssl/certs/{key}/rotation"]["put"]["x-upload-max-bytes"],
        4 * 1024 * 1024
    );
    assert_eq!(
        spec["paths"]["/api/ssl/certs/{key}/rotation/preview"]["post"]["x-upload-max-bytes"],
        4 * 1024 * 1024
    );
    let deploy = &spec["paths"]["/api/ssl/certs/{key}/deploy-local"]["post"];
    assert_eq!(deploy["x-upload-max-bytes"], 1024);
    for status in ["202", "409", "412"] {
        assert!(deploy["responses"][status].is_object(), "{status}");
    }
    assert_eq!(
        artifact["requestBody"]["content"]["application/octet-stream"]["schema"]["format"],
        "binary"
    );
    assert_eq!(
        spec["paths"]["/api/system/upgrade/checksums/preflight"]["post"]["responses"]["200"]["headers"]
            ["x-ferrumgate-artifact-proof"]["schema"]["type"],
        "string"
    );
    assert_eq!(
        std::fs::read(unrelated)?,
        b"this is deliberately invalid config"
    );
    assert_eq!(std::fs::read_dir(config.path())?.count(), 1);
    let header_name = "x-ferrumgate-web-listener-preview";
    let port_preview = &spec["paths"]["/api/webservice/listeners/{key}/port/preview"]["post"];
    let port_save = &spec["paths"]["/api/webservice/listeners/{key}/port"]["put"];
    let secondary_preview =
        &spec["paths"]["/api/webservice/listeners/{key}/secondary-port/preview"]["post"];
    let secondary_save = &spec["paths"]["/api/webservice/listeners/{key}/secondary-port"]["put"];
    for operation in [port_preview, port_save, secondary_preview, secondary_save] {
        assert_eq!(operation["x-required-scope"], "!denied");
        assert_eq!(operation["x-upload-max-bytes"], 1024);
    }
    let response_header = &spec["paths"]["/api/system/access-path/check"]["post"]["responses"]["200"]
        ["headers"][header_name];
    assert_eq!(response_header["schema"]["type"], "string");
    let preflight = &spec["paths"]["/api/system/changeset/listeners/preflight"]["post"];
    assert_eq!(preflight["x-required-scope"], "!denied");
    assert_eq!(preflight["x-token-allowed"], false);
    assert_eq!(preflight["x-upload-max-bytes"], 32 * 1024);
    let schema = &preflight["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(
        schema["properties"]["scope"]["default"],
        "individualCandidates"
    );
    assert_eq!(
        schema["properties"]["scope"]["enum"],
        serde_json::json!(["individualCandidates", "combinedCandidates"])
    );
    assert!(preflight["responses"]["409"].is_object());
    let save = &spec["paths"]["/api/webservice/listeners-enable"]["put"];
    let parameters = save["parameters"]
        .as_array()
        .context("Web listener batch parameters")?;
    assert!(parameters.iter().any(|parameter| {
        parameter["name"] == header_name
            && parameter["in"] == "header"
            && parameter["required"] == false
            && parameter["schema"]["type"] == "string"
    }));
    assert!(parameters.iter().any(|parameter| {
        parameter["name"] == "x-gately-confirm"
            && parameter["in"] == "header"
            && parameter["required"] == false
    }));
    let responses = &save["responses"];
    assert_eq!(
        responses["200"]["headers"]["x-ferrumgate-activation"]["schema"]["type"],
        "string"
    );
    for status in ["409", "428", "503"] {
        let error = &responses[status]["content"]["application/json"]["schema"];
        assert_eq!(error["properties"]["error"]["type"], "string");
        assert_eq!(error["required"], serde_json::json!(["error"]));
    }
    let forward_header = "x-ferrumgate-portforward-preview";
    let forward_preview = &spec["paths"]["/api/system/access-path/check"]["post"]["responses"]["200"]
        ["headers"][forward_header];
    assert_eq!(forward_preview["schema"]["type"], "string");
    assert!(
        forward_preview["description"]
            .as_str()
            .is_some_and(|description| description.contains("TCP or UDP listener append"))
    );
    let forward = &spec["paths"]["/api/portforward/rules-enable"]["put"];
    let parameters = forward["parameters"]
        .as_array()
        .context("forwarding parameters")?;
    for name in [forward_header, "x-gately-confirm"] {
        assert!(parameters.iter().any(|parameter| {
            parameter["name"] == name
                && parameter["in"] == "header"
                && parameter["required"] == false
        }));
    }
    assert_eq!(forward["x-required-scope"], "portforward:write");
    for status in ["409", "428", "503"] {
        assert_eq!(
            forward["responses"][status]["content"]["application/json"]["schema"]["required"],
            serde_json::json!(["error"])
        );
    }
    let replacement = &spec["paths"]["/api/portforward/rules/{key}"]["put"];
    let parameters = replacement["parameters"]
        .as_array()
        .context("forwarding replacement parameters")?;
    for name in [forward_header, "x-gately-confirm"] {
        assert!(parameters.iter().any(|parameter| {
            parameter["name"] == name
                && parameter["in"] == "header"
                && parameter["required"] == false
        }));
    }
    assert_eq!(replacement["x-required-scope"], "portforward:write");
    assert_eq!(
        replacement["responses"]["200"]["headers"]["x-ferrumgate-activation"]["schema"]["type"],
        "string"
    );
    for status in ["409", "428"] {
        assert_eq!(
            replacement["responses"][status]["content"]["application/json"]["schema"]["required"],
            serde_json::json!(["error"])
        );
    }
    check_snapshots(spec, &markdown)?;
    Ok(())
}

#[cfg(all(
    unix,
    feature = "mod-ddns",
    feature = "mod-docker",
    feature = "mod-storage"
))]
#[test]
fn api_docs_exports_only_selected_optional_module_routes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    let invalid_config = config.path().join("ddns.json");
    std::fs::write(&invalid_config, b"not valid deployment config")?;
    let catalog = |name: &str, modules: &[&str]| -> Result<(Value, String)> {
        let path = output.path().join(name);
        export(config.path(), &path, modules)?;
        Ok((
            serde_json::from_slice(&std::fs::read(path.join("openapi.json"))?)?,
            std::fs::read_to_string(path.join("API.md"))?,
        ))
    };

    let (storage, _) = catalog("storage", &["storage"])?;
    assert!(storage["paths"]["/api/storage/mounts"].is_object());
    for absent in [
        "/api/ddns/tasks-saved",
        "/api/docker/images",
        "/api/backup/retention-preview",
    ] {
        assert!(storage["paths"][absent].is_null(), "unexpected {absent}");
    }

    let (mut spec, markdown) = catalog("first", &["ddns", "docker", "storage"])?;
    assert_eq!(
        (spec.clone(), markdown.clone()),
        catalog("repeat", &["storage", "ddns", "docker", "ddns"])?
    );
    assert_eq!(
        std::fs::read(invalid_config)?,
        b"not valid deployment config"
    );
    assert_eq!(std::fs::read_dir(config.path())?.count(), 1);
    for (path, method, scope) in [
        ("/api/ddns/tasks-saved", "get", "ddns:read"),
        (
            "/api/ddns/tasks/{key}/records/{record}/ttl",
            "put",
            "ddns:write",
        ),
        (
            "/api/ddns/tasks/{key}/records/{record}/enable",
            "put",
            "ddns:write",
        ),
        (
            "/api/ddns/tasks/{key}/records/{record}/enable-conditional",
            "put",
            "ddns:write",
        ),
        (
            "/api/ddns/tasks/{key}/records/{record}/group",
            "put",
            "ddns:write",
        ),
        ("/api/docker/images", "get", "docker:read"),
        (
            "/api/ddns/tasks/{key}/enable-conditional",
            "get",
            "ddns:read",
        ),
        (
            "/api/ddns/tasks/{key}/enable-conditional",
            "put",
            "ddns:write",
        ),
        ("/api/docker/compose/projects", "get", "docker:read"),
        (
            "/api/docker/compose/projects/{name}/volumes",
            "get",
            "docker:read",
        ),
        (
            "/api/docker/compose/projects/{name}/networks",
            "get",
            "docker:read",
        ),
        (
            "/api/docker/compose/projects/{name}/topology",
            "get",
            "docker:read",
        ),
        (
            "/api/ddns/tasks/{key}/credentials/conditional",
            "get",
            "ddns:read",
        ),
        (
            "/api/ddns/tasks/{key}/credentials/conditional",
            "put",
            "ddns:write",
        ),
        ("/api/docker/containers/{id}/events", "get", "docker:read"),
        (
            "/api/docker/compose/projects/{name}/services/{service}/containers/{id}/stats",
            "get",
            "docker:read",
        ),
        (
            "/api/docker/containers/{id}/processes",
            "get",
            "docker:read",
        ),
        ("/api/storage/mounts", "get", "storage:read"),
        ("/api/storage/mounts/{key}/remark", "put", "storage:write"),
        (
            "/api/storage/mounts/{key}/webdav-check",
            "post",
            "storage:write",
        ),
        (
            "/api/storage/mounts/{key}/webdav-list",
            "post",
            "storage:write",
        ),
    ] {
        assert_eq!(spec["paths"][path][method]["x-required-scope"], scope);
        assert_eq!(spec["paths"][path][method]["x-token-allowed"], true);
        assert!(markdown.contains(path));
    }
    assert_eq!(
        spec["paths"]["/api/status"]["get"]["x-required-scope"],
        "status:read"
    );
    for path in [
        "/api/storage/mounts/{key}/webdav-check",
        "/api/storage/mounts/{key}/webdav-list",
    ] {
        assert_eq!(spec["paths"][path]["post"]["x-upload-max-bytes"], 1);
    }
    for path in [
        "/api/storage/mounts/{key}/webdav-list-child",
        "/api/storage/mounts/{key}/webdav-file-stat",
        "/api/storage/mounts/{key}/webdav-file-download",
        "/api/storage/mounts/{key}/webdav-file-range",
        "/api/storage/mounts/{key}/webdav-file-sha256",
    ] {
        let operation = &spec["paths"][path]["post"];
        assert!(markdown.contains(path));
        assert_eq!(operation["x-token-allowed"], false, "{path}");
        assert_eq!(operation["x-required-scope"], "!denied", "{path}");
        assert_eq!(operation["x-upload-max-bytes"], 8192, "{path}");
        let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
        let ancestors = &schema["properties"]["ancestors"];
        assert_eq!(ancestors["items"]["type"], "string", "{path}");
        let max_depth = if path.ends_with("webdav-list-child") {
            7
        } else {
            8
        };
        assert_eq!(ancestors["maxItems"], max_depth, "{path}");
    }
    let file_stat = &spec["paths"]["/api/storage/mounts/{key}/webdav-file-stat"]["post"]["requestBody"]
        ["content"]["application/json"]["schema"];
    assert_eq!(file_stat["required"], serde_json::json!(["name"]));
    assert!(file_stat["properties"]["parent"].is_object());
    assert!(file_stat["properties"]["grandparent"].is_object());
    let child_list = &spec["paths"]["/api/storage/mounts/{key}/webdav-list-child"]["post"]["requestBody"]
        ["content"]["application/json"]["schema"];
    assert_eq!(child_list["required"], serde_json::json!(["name"]));
    assert!(child_list["properties"]["parent"].is_object());
    let file_download = &spec["paths"]["/api/storage/mounts/{key}/webdav-file-download"]["post"];
    assert_eq!(file_download["x-stream"], false);
    assert_eq!(
        file_download["responses"]["200"]["content"]["application/octet-stream"]["schema"]["format"],
        "binary"
    );
    assert!(file_download["responses"]["413"].is_object());
    let file_range = &spec["paths"]["/api/storage/mounts/{key}/webdav-file-range"]["post"];
    assert_eq!(file_range["x-stream"], false);
    assert_eq!(
        file_range["responses"]["200"]["content"]["application/octet-stream"]["schema"]["format"],
        "binary"
    );
    assert_eq!(
        file_range["responses"]["200"]["headers"]["x-ferrumgate-file-range"]["schema"]["type"],
        "string"
    );
    assert_eq!(
        file_range["responses"]["200"]["headers"]["x-ferrumgate-file-revision"]["schema"]["type"],
        "string"
    );
    assert!(
        file_range["requestBody"]["content"]["application/json"]["schema"]["properties"]
            ["expectedRevision"]
            .is_object()
    );
    for status in ["409", "413", "416", "501"] {
        assert!(file_range["responses"][status].is_object(), "{status}");
    }
    let file_hash = &spec["paths"]["/api/storage/mounts/{key}/webdav-file-sha256"]["post"];
    assert_eq!(file_hash["x-stream"], false);
    assert_eq!(
        file_hash["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["sha256"]
            ["type"],
        "string"
    );
    assert!(file_hash["responses"]["413"].is_object());
    let events = &spec["paths"]["/api/docker/containers/{id}/events"]["get"]["responses"];
    let volumes = &spec["paths"]["/api/docker/compose/projects/{name}/volumes"]["get"]["responses"];
    assert_eq!(
        volumes["200"]["content"]["application/json"]["schema"]["properties"]["volumes"]["maxItems"],
        128
    );
    let networks =
        &spec["paths"]["/api/docker/compose/projects/{name}/networks"]["get"]["responses"];
    assert_eq!(
        networks["200"]["content"]["application/json"]["schema"]["properties"]["networks"]["maxItems"],
        128
    );
    let topology =
        &spec["paths"]["/api/docker/compose/projects/{name}/topology"]["get"]["responses"];
    assert_eq!(
        topology["200"]["content"]["application/json"]["schema"]["properties"]["networks"]["maxItems"],
        128
    );
    let activation = &spec["paths"]["/api/ddns/tasks/{key}/enable-conditional"]["put"];
    assert_eq!(activation["x-upload-max-bytes"], 1024);
    assert!(activation["responses"]["412"].is_object());
    let credentials = &spec["paths"]["/api/ddns/tasks/{key}/credentials/conditional"]["put"];
    assert_eq!(credentials["x-upload-max-bytes"], 16 * 1024);
    for status in ["409", "412"] {
        assert!(credentials["responses"][status].is_object(), "{status}");
    }
    let event_schema = &events["200"]["content"]["application/json"]["schema"];
    assert_eq!(event_schema["properties"]["containerId"]["type"], "string");
    assert_eq!(event_schema["properties"]["events"]["type"], "array");
    for status in ["400", "404", "502", "503", "504"] {
        assert!(events[status].is_object(), "{status}");
    }
    let streaming_path = "/api/storage/files/{key}/webdav-stream";
    let streaming = &spec["paths"][streaming_path]["get"];
    assert!(markdown.contains(streaming_path));
    assert_eq!(streaming["x-required-scope"], "!denied");
    assert_eq!(streaming["x-token-allowed"], false);
    assert_eq!(streaming["x-stream"], true);
    let parameters = streaming["parameters"]
        .as_array()
        .context("WebDAV streaming parameters")?;
    for name in ["path", "expectedSize", "expectedRevision"] {
        let parameter = parameters
            .iter()
            .find(|parameter| parameter["name"] == name);
        assert!(
            parameter.is_some_and(
                |parameter| parameter["in"] == "query" && parameter["required"] == true
            ),
            "{name}"
        );
    }
    for name in ["Range", "If-Range"] {
        assert!(parameters.iter().any(|parameter| {
            parameter["in"] == "header"
                && parameter["name"]
                    .as_str()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(name))
        }));
    }
    let partial = &streaming["responses"]["206"];
    assert_eq!(
        partial["content"]["application/octet-stream"]["schema"]["format"],
        "binary"
    );
    for name in ["accept-ranges", "content-range", "etag"] {
        assert!(partial["headers"][name].is_object(), "{name}");
    }
    for status in ["409", "412", "413", "416", "501"] {
        assert!(streaming["responses"][status].is_object(), "{status}");
    }
    for path in [
        "/api/docker/security/container-start/{id}",
        "/api/docker/security/container-stop/{id}",
        "/api/docker/security/container-restart/{id}",
    ] {
        assert_eq!(spec["paths"][path]["post"]["x-required-scope"], "!denied");
        assert_eq!(spec["paths"][path]["post"]["x-token-allowed"], false);
        assert!(spec["paths"][path]["post"]["responses"]["409"].is_object());
        assert!(markdown.contains(path));
    }
    let restart = &spec["paths"]["/api/docker/security/container-restart/{id}"]["post"];
    assert_eq!(
        restart["requestBody"]["content"]["application/json"]["schema"]["required"],
        serde_json::json!(["startedAt"])
    );
    let native_storage_supported = cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple"
    ));
    const NATIVE_STORAGE_PATHS: [&str; 4] = [
        "/api/storage/files/{key}/rename",
        "/api/storage/files/{key}/copy",
        "/api/storage/files/{key}/upload",
        "/api/storage/files/{key}/sha256",
    ];
    for path in NATIVE_STORAGE_PATHS {
        assert_eq!(markdown.contains(path), native_storage_supported);
        if native_storage_supported {
            assert_eq!(
                spec["paths"][path]["post"]["x-required-scope"],
                "storage:write"
            );
            assert_eq!(spec["paths"][path]["post"]["x-token-allowed"], true);
        } else {
            assert!(spec["paths"].get(path).is_none());
        }
    }
    if native_storage_supported {
        assert_eq!(
            spec["paths"]["/api/storage/files/{key}/sha256"]["post"]["x-upload-max-bytes"],
            32 * 1024
        );
        let copy = &spec["paths"]["/api/storage/files/{key}/copy"]["post"];
        let expected = &copy["requestBody"]["content"]["application/json"]["schema"]["properties"]
            ["expectedSha256"];
        assert_eq!(expected["minLength"], 64);
        assert_eq!(expected["maxLength"], 64);
        for status in ["409", "504"] {
            assert!(copy["responses"][status].is_object(), "{status}");
        }
        let upload = &spec["paths"]["/api/storage/files/{key}/upload"]["post"];
        assert!(
            upload["x-upload-max-bytes"]
                .as_u64()
                .is_some_and(|limit| limit > 0)
        );
        assert_eq!(upload["x-stream"], false);
        assert_eq!(upload["requestBody"]["required"], false);
        let checksum = upload["parameters"]
            .as_array()
            .and_then(|parameters| {
                parameters.iter().find(|parameter| {
                    parameter["in"] == "header"
                        && parameter["name"] == "x-ferrumgate-content-sha256"
                })
            })
            .expect("local upload checksum header");
        assert_eq!(checksum["required"], false);
        assert!(upload["responses"]["422"].is_object());
        assert_eq!(
            upload["requestBody"]["content"]["application/octet-stream"]["schema"]["format"],
            "binary"
        );
        assert!(upload["responses"].get("200").is_none());
        let receipt = &upload["responses"]["201"]["content"]["application/json"]["schema"];
        assert_eq!(receipt["properties"]["ok"]["type"], "boolean");
        assert_eq!(receipt["properties"]["path"]["type"], "string");
        assert_eq!(receipt["properties"]["size"]["type"], "integer");
    }
    let query = spec["paths"]["/api/ddns/tasks-saved"]["get"]["parameters"]
        .as_array()
        .expect("saved DDNS tasks query parameters");
    for name in ["offset", "limit", "q"] {
        assert!(
            query
                .iter()
                .any(|param| param["name"] == name && param["in"] == "query"),
            "missing {name}"
        );
    }
    assert!(
        !spec
            .to_string()
            .contains("nonexistent-catalog-fixture.sock")
    );
    let paths = spec["paths"].as_object_mut().expect("OpenAPI paths");
    paths.retain(|path, _| {
        ["/api/ddns/", "/api/docker/", "/api/storage/"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
    });
    let check_snapshot = |file: &str, expected: &str, paths: &serde_json::Map<String, Value>| {
        let mut optional_paths = Value::Object(paths.clone());
        optional_paths.sort_all_objects();
        let fingerprint =
            HEXLOWER.encode(digest(&SHA256, &serde_json::to_vec(&optional_paths)?).as_ref());
        if std::env::var_os("FERRUMGATE_UPDATE_API_SNAPSHOT").is_some_and(|value| value == "1") {
            let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
            std::fs::write(fixtures.join(file), format!("{fingerprint}\n"))?;
        } else {
            assert_eq!(
                fingerprint,
                expected.trim_end(),
                "Optional OpenAPI fingerprint mismatch for {file}"
            );
        }
        Ok::<_, anyhow::Error>(())
    };
    if native_storage_supported {
        check_snapshot(
            "admin-api.optional.openapi.sha256",
            include_str!("fixtures/admin-api.optional.openapi.sha256"),
            paths,
        )?;
        // Portable Unix mounts the same catalog without these native storage operations.
        for path in NATIVE_STORAGE_PATHS {
            paths.remove(path);
        }
    }
    check_snapshot(
        "admin-api.optional-portable.openapi.sha256",
        include_str!("fixtures/admin-api.optional-portable.openapi.sha256"),
        paths,
    )
}

#[cfg(all(feature = "mod-frp", feature = "mod-cloudflared"))]
#[test]
fn api_docs_exports_selected_tunnel_inventory_routes_without_loading_deployment() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    for file in ["frp.json", "cloudflared.json"] {
        std::fs::write(config.path().join(file), b"invalid deployment config")?;
    }

    for (modules, expected) in [
        (&["cloudflared"][..], [false, true]),
        (&["frp"][..], [true, false]),
        (&["frp", "cloudflared"][..], [true, true]),
    ] {
        let directory = output.path().join(modules.join("-"));
        export(config.path(), &directory, modules)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        assert_eq!(
            spec["paths"]["/api/status"]["get"]["x-required-scope"],
            "status:read"
        );
        assert!(spec["paths"]["/api/ddns/tasks-saved"].is_null());
        for (present, domain, paths) in [
            (
                expected[0],
                "frp",
                &[
                    "clients", "servers", "proxies", "settings", "status", "import",
                ][..],
            ),
            (
                expected[1],
                "cloudflared",
                &["status", "tunnels", "tunnels/{key}/ingress-summary"][..],
            ),
        ] {
            for name in paths {
                let path = format!("/api/{domain}/{name}");
                assert_eq!(markdown.contains(&path), present, "{path}");
                if present {
                    let upload = *name == "import";
                    let method = if upload { "post" } else { "get" };
                    let scope = if upload { "write" } else { "read" };
                    let operation = &spec["paths"][&path][method];
                    assert_eq!(
                        operation["x-required-scope"],
                        format!("{domain}:{scope}"),
                        "{path}"
                    );
                    assert_eq!(operation["x-token-allowed"], true, "{path}");
                    if upload {
                        assert_eq!(operation["x-upload-max-bytes"], 1 << 20);
                    }
                } else {
                    assert!(spec["paths"][&path].is_null(), "{path}");
                }
            }
        }
        let preflight = "/api/cloudflared/tunnels/{key}/ingress-preflight";
        assert_eq!(markdown.contains(preflight), expected[1]);
        if expected[1] {
            let operation = &spec["paths"][preflight]["post"];
            assert_eq!(operation["x-required-scope"], "cloudflared:write");
            assert_eq!(operation["x-upload-max-bytes"], 128 * 1024);
        } else {
            assert!(spec["paths"][preflight].is_null());
        }
        let activation = "/api/cloudflared/settings/activation";
        assert_eq!(markdown.contains(activation), expected[1]);
        if expected[1] {
            let operations = &spec["paths"][activation];
            assert_eq!(operations["get"]["x-required-scope"], "cloudflared:read");
            assert_eq!(operations["get"]["x-token-allowed"], true);
            assert_eq!(operations["put"]["x-required-scope"], "!denied");
            assert_eq!(operations["put"]["x-token-allowed"], false);
        } else {
            assert!(spec["paths"][activation].is_null());
        }
        let restart = "/api/cloudflared/restart";
        assert_eq!(markdown.contains(restart), expected[1]);
        if expected[1] {
            let operation = &spec["paths"][restart]["post"];
            assert_eq!(operation["x-required-scope"], "!denied");
            assert_eq!(operation["x-token-allowed"], false);
            assert_eq!(operation["x-upload-max-bytes"], 1024);
            let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
            assert_eq!(schema["properties"]["expectedPid"]["minimum"], 1);
            assert_eq!(schema["properties"]["expectedSince"]["format"], "date-time");
            assert!(operation["responses"]["409"].is_object());
            assert!(operation["responses"]["503"].is_object());
        } else {
            assert!(spec["paths"][restart].is_null());
        }
        let enabled = "/api/frp/clients/{key}/enabled";
        assert_eq!(markdown.contains(enabled), expected[0]);
        if expected[0] {
            assert_eq!(
                spec["paths"][enabled]["get"]["x-required-scope"],
                "frp:read"
            );
            assert_eq!(
                spec["paths"][enabled]["put"]["x-required-scope"],
                "frp:write"
            );
        } else {
            assert!(spec["paths"][enabled].is_null());
        }
        for path in [
            "/api/frp/clients/{key}/restart",
            "/api/frp/servers/{key}/restart",
        ] {
            assert_eq!(markdown.contains(path), expected[0]);
            let operation = &spec["paths"][path]["post"];
            if expected[0] {
                assert_eq!(operation["x-required-scope"], "!denied");
                assert_eq!(operation["x-token-allowed"], false);
                assert_eq!(operation["x-upload-max-bytes"], 1024);
                for status in ["409", "503"] {
                    assert!(operation["responses"][status].is_object(), "{status}");
                }
            } else {
                assert!(operation.is_null());
            }
        }
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), 2);
    for file in ["frp.json", "cloudflared.json"] {
        assert_eq!(
            std::fs::read(config.path().join(file))?,
            b"invalid deployment config"
        );
    }
    Ok(())
}

#[cfg(all(feature = "mod-cron", feature = "mod-perf"))]
#[test]
fn api_docs_exports_selected_cron_and_performance_routes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const INVALID: &[u8] = b"invalid deployment config";
    for file in ["cron.json", "perf.json"] {
        std::fs::write(config.path().join(file), INVALID)?;
    }

    for modules in [&["cron"][..], &["perf"][..], &["cron", "perf"][..]] {
        let directory = output.path().join(modules.join("-"));
        export(config.path(), &directory, modules)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        for (module, path, method, scope) in [
            ("cron", "/api/cron/tasks", "get", "cron:read"),
            ("cron", "/api/cron/tasks/{key}/remark", "put", "cron:write"),
            (
                "cron",
                "/api/cron/tasks/{key}/schedule",
                "put",
                "cron:write",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/http-timeout",
                "get",
                "cron:read",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/http-timeout",
                "put",
                "cron:write",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/command-timeout",
                "get",
                "cron:read",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/command-timeout",
                "put",
                "cron:write",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/cleanup/preview",
                "post",
                "cron:write",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/cleanup",
                "post",
                "cron:write",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/http-execution",
                "get",
                "cron:read",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/http-execution/cancel",
                "post",
                "cron:write",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/http-execution/start",
                "post",
                "cron:write",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/command-execution",
                "get",
                "cron:read",
            ),
            (
                "cron",
                "/api/cron/tasks/{key}/command-execution/cancel",
                "post",
                "cron:write",
            ),
            ("cron", "/api/cron/tasks/{key}/history", "get", "cron:read"),
            ("perf", "/api/perf/overview", "get", "perf:read"),
            ("perf", "/api/perf/rules/{key}", "put", "perf:write"),
        ] {
            let present = modules.contains(&module);
            assert_eq!(markdown.contains(path), present, "{path}");
            if present {
                assert_eq!(
                    spec["paths"][path][method]["x-required-scope"], scope,
                    "{path}"
                );
                assert_eq!(
                    spec["paths"][path][method]["x-token-allowed"], true,
                    "{path}"
                );
            } else {
                assert!(spec["paths"][path].is_null(), "unexpected {path}");
            }
        }
        if modules.contains(&"cron") {
            let admission = &spec["paths"]["/api/cron/tasks/{key}/http-execution/start"]["post"];
            assert!(admission.get("requestBody").is_none());
            for status in ["202", "409", "503"] {
                assert!(admission["responses"][status].is_object(), "{status}");
            }
            let parameters = spec["paths"]["/api/cron/tasks/{key}/history"]["get"]["parameters"]
                .as_array()
                .context("missing Cron history query parameters")?;
            let outcome = parameters
                .iter()
                .find(|parameter| parameter["name"] == "outcome")
                .context("missing Cron history outcome filter")?;
            assert_eq!(outcome["required"], false);
            assert_eq!(
                outcome["schema"]["enum"],
                serde_json::json!(["cancelled", "skipped", "succeeded", "failed"])
            );
        }
        assert!(spec["paths"]["/api/frp/status"].is_null());
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), 2);
    for file in ["cron.json", "perf.json"] {
        assert_eq!(std::fs::read(config.path().join(file))?, INVALID);
    }
    Ok(())
}

#[cfg(all(
    feature = "mod-tailscale",
    feature = "mod-netbird",
    feature = "mod-easytier"
))]
#[test]
fn api_docs_exports_selected_mesh_inventories() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const PROVIDERS: [&str; 3] = ["tailscale", "netbird", "easytier"];
    const INVALID: &[u8] = b"invalid deployment config";
    for provider in PROVIDERS {
        std::fs::write(config.path().join(format!("{provider}.json")), INVALID)?;
    }

    for selected in [&["netbird"][..], &["tailscale", "easytier"][..]] {
        let directory = output.path().join(selected.join("-"));
        export(config.path(), &directory, selected)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        for provider in PROVIDERS {
            let prefix = format!("/api/{provider}/");
            let paths = spec["paths"].as_object().expect("OpenAPI paths");
            let expected_routes = [format!("{prefix}instances"), format!("{prefix}status")];
            let routes: Vec<_> = paths
                .keys()
                .filter(|route| route.starts_with(&prefix))
                .collect();
            if selected.contains(&provider) {
                assert_eq!(routes.len(), expected_routes.len() + 2);
                for route in &expected_routes {
                    assert!(markdown.contains(route.as_str()));
                    assert_eq!(
                        paths[route]["get"]["x-required-scope"],
                        format!("{provider}:read")
                    );
                    assert_eq!(paths[route]["get"]["x-token-allowed"], true);
                }
                let route = format!("{prefix}instance/pause");
                assert!(markdown.contains(&route));
                assert_eq!(
                    paths[&route]["put"]["x-required-scope"],
                    format!("{provider}:write")
                );
                assert_eq!(paths[&route]["put"]["x-token-allowed"], true);
                let restart = &paths[&format!("{prefix}instance/restart")]["post"];
                assert_eq!(restart["x-required-scope"], "!denied");
                assert_eq!(restart["x-token-allowed"], false);
                assert_eq!(restart["x-upload-max-bytes"], 1024);
                for status in ["409", "503"] {
                    assert!(restart["responses"][status].is_object(), "{status}");
                }
            } else {
                assert!(routes.is_empty(), "unexpected routes for {provider}");
            }
        }
        assert!(spec["paths"]["/api/frp/status"].is_null());
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), PROVIDERS.len());
    for provider in PROVIDERS {
        assert_eq!(
            std::fs::read(config.path().join(format!("{provider}.json")))?,
            INVALID
        );
    }
    Ok(())
}

#[cfg(all(feature = "mod-nettools", feature = "mod-wol"))]
#[test]
fn api_docs_exports_selected_nettools_and_wol_routes_without_loading_deployment() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const INVALID: &[u8] = b"invalid deployment config";
    for file in ["nettools.json", "wol.json"] {
        std::fs::write(config.path().join(file), INVALID)?;
    }

    for modules in [&["nettools"][..], &["wol"][..], &["nettools", "wol"][..]] {
        let directory = output.path().join(modules.join("-"));
        export(config.path(), &directory, modules)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        for (module, path, method, scope) in [
            ("nettools", "/api/nettools/run", "post", "nettools:write"),
            (
                "nettools",
                "/api/nettools/ping-loopback",
                "post",
                "nettools:write",
            ),
            ("nettools", "/api/nettools/settings", "get", "nettools:read"),
            (
                "nettools",
                "/api/nettools/interfaces",
                "get",
                "nettools:read",
            ),
            ("nettools", "/api/nettools/tasks", "get", "nettools:read"),
            (
                "nettools",
                "/api/nettools/tasks/{id}",
                "get",
                "nettools:read",
            ),
            (
                "nettools",
                "/api/nettools/tasks/{id}",
                "delete",
                "nettools:write",
            ),
            ("wol", "/api/wol/devices", "get", "wol:read"),
            ("wol", "/api/wol/devices/{key}/readiness", "get", "wol:read"),
            ("wol", "/api/wol/devices/{key}/wake", "post", "wol:write"),
            ("wol", "/api/wol/devices/{key}/status", "post", "wol:write"),
            ("wol", "/api/wol/devices-group", "put", "wol:write"),
            ("wol", "/api/wol/settings", "get", "wol:read"),
        ] {
            let present = modules.contains(&module);
            assert_eq!(markdown.contains(path), present, "{path}");
            if present {
                assert_eq!(
                    spec["paths"][path][method]["x-required-scope"], scope,
                    "{path}"
                );
                assert_eq!(
                    spec["paths"][path][method]["x-token-allowed"], true,
                    "{path}"
                );
            } else {
                assert!(spec["paths"][path].is_null(), "unexpected {path}");
            }
        }
        if modules.contains(&"wol") {
            let status = &spec["paths"]["/api/wol/devices/{key}/status"]["post"];
            assert_eq!(status["x-upload-max-bytes"], 1);
            assert!(status["requestBody"].is_null());
        }
        if modules.contains(&"nettools") {
            let inventory = &spec["paths"]["/api/nettools/interfaces"]["get"]["responses"];
            let schema = &inventory["200"]["content"]["application/json"]["schema"];
            assert_eq!(schema["properties"]["addresses"]["maxItems"], 256);
            assert_eq!(schema["properties"]["truncated"]["type"], "boolean");
            assert!(inventory["429"].is_object());
            assert!(inventory["503"].is_object());
        }
        assert!(spec["paths"]["/api/frp/status"].is_null());
        assert!(!markdown.contains("127.0.0.1:9"));
        assert!(!spec.to_string().contains("127.0.0.1:9"));
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), 2);
    for file in ["nettools.json", "wol.json"] {
        assert_eq!(std::fs::read(config.path().join(file))?, INVALID);
    }
    Ok(())
}

#[cfg(any(not(feature = "mod-nettools"), not(feature = "mod-wol")))]
#[test]
fn api_docs_rejects_uncompiled_network_modules() -> Result<()> {
    let output = tempfile::tempdir()?;
    for (module, built) in [
        ("nettools", cfg!(feature = "mod-nettools")),
        ("wol", cfg!(feature = "mod-wol")),
    ] {
        if built {
            continue;
        }
        let result = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("api-docs")
            .arg(output.path())
            .args(["--module", module])
            .output()?;
        assert!(!result.status.success());
        let error = String::from_utf8(result.stderr)?;
        assert!(
            error.contains(&format!("API documentation module {module} is not built")),
            "{error}"
        );
    }
    assert_eq!(std::fs::read_dir(output.path())?.count(), 0);
    Ok(())
}

#[cfg(all(feature = "mod-filebrowser", feature = "mod-notify"))]
#[test]
fn api_docs_exports_selected_filebrowser_and_notify_routes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const INVALID: &[u8] = b"invalid deployment config";
    for file in ["filebrowser.json", "notify.json"] {
        std::fs::write(config.path().join(file), INVALID)?;
    }

    for module in ["filebrowser", "notify"] {
        let directory = output.path().join(module);
        export(config.path(), &directory, &[module])?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        for (owner, path, method, scope) in [
            (
                "filebrowser",
                "/api/filebrowser/instances",
                "get",
                "filebrowser:read",
            ),
            (
                "filebrowser",
                "/api/filebrowser/instances/{key}/remark",
                "put",
                "filebrowser:write",
            ),
            (
                "filebrowser",
                "/api/filebrowser/instances/{key}/runtime-policy",
                "put",
                "filebrowser:write",
            ),
            (
                "filebrowser",
                "/api/filebrowser/instances/{key}/restart",
                "post",
                "filebrowser:write",
            ),
            ("notify", "/api/notify/history", "get", "notify:read"),
            ("notify", "/api/notify/settings", "put", "notify:write"),
        ] {
            let present = module == owner;
            assert_eq!(markdown.contains(path), present, "{path}");
            if present {
                assert_eq!(
                    spec["paths"][path][method]["x-required-scope"], scope,
                    "{path}"
                );
                assert_eq!(
                    spec["paths"][path][method]["x-token-allowed"], true,
                    "{path}"
                );
            } else {
                assert!(spec["paths"][path].is_null(), "unexpected {path}");
            }
        }
        if module == "filebrowser" {
            let restart = &spec["paths"]["/api/filebrowser/instances/{key}/restart"]["post"];
            assert_eq!(restart["x-upload-max-bytes"], 1024);
            let schema = &restart["requestBody"]["content"]["application/json"]["schema"];
            assert_eq!(schema["properties"]["expectedPid"]["minimum"], 1);
            assert_eq!(schema["properties"]["expectedSince"]["format"], "date-time");
            for status in ["400", "404", "409", "500", "503"] {
                assert!(restart["responses"][status].is_object(), "{status}");
            }
        }
        assert!(spec["paths"]["/api/filebrowser/install"].is_null());
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), 2);
    for file in ["filebrowser.json", "notify.json"] {
        assert_eq!(std::fs::read(config.path().join(file))?, INVALID);
    }
    Ok(())
}

#[cfg(all(
    feature = "mod-backup",
    feature = "mod-storage",
    feature = "mod-notify"
))]
#[test]
fn api_docs_exports_selected_backup_and_notification_routes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const INVALID: &[u8] = b"invalid deployment config";
    for file in ["backup.json", "notify.json"] {
        std::fs::write(config.path().join(file), INVALID)?;
    }

    for modules in [&["backup"][..], &["notify"][..], &["backup", "notify"][..]] {
        let directory = output.path().join(modules.join("-"));
        export(config.path(), &directory, modules)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        for (module, path, method, scope) in [
            ("backup", "/api/backup/status", "get", "backup:read"),
            ("backup", "/api/backup/settings", "put", "backup:write"),
            ("backup", "/api/backup/run", "post", "backup:write"),
            ("backup", "/api/backup/run-async", "post", "backup:write"),
            ("notify", "/api/notify/channels", "get", "notify:read"),
            ("notify", "/api/notify/pending", "delete", "notify:write"),
            (
                "notify",
                "/api/notify/pending/channels/{key}",
                "get",
                "notify:read",
            ),
            (
                "notify",
                "/api/notify/pending/channels/{key}/discard",
                "post",
                "notify:write",
            ),
            (
                "notify",
                "/api/notify/rules/{key}/preview",
                "post",
                "notify:write",
            ),
        ] {
            let present = modules.contains(&module);
            assert_eq!(markdown.contains(path), present, "{path}");
            if present {
                assert_eq!(
                    spec["paths"][path][method]["x-required-scope"], scope,
                    "{path}"
                );
                assert_eq!(
                    spec["paths"][path][method]["x-token-allowed"], true,
                    "{path}"
                );
            } else {
                assert!(spec["paths"][path].is_null(), "unexpected {path}");
            }
        }

        let download = &spec["paths"]["/api/system/backup"]["get"];
        let local_download_path = "/api/backup/local/{name}";
        let local_download = &spec["paths"][local_download_path]["get"];
        if modules.contains(&"backup") {
            let admission = &spec["paths"]["/api/backup/run-async"]["post"];
            assert!(admission["requestBody"].is_null());
            assert!(admission["responses"]["202"].is_object());
            assert!(admission["responses"]["409"].is_object());
        }
        let preflight = &spec["paths"]["/api/system/restore/preflight"]["post"];
        let upload_recheck = &spec["paths"]["/api/system/restore/preflight/recheck"]["post"];
        let recheck = &spec["paths"]["/api/backup/local/{name}/preflight/recheck"]["post"];
        let candidate_path = "/api/system/restore/candidate";
        if modules.contains(&"notify") {
            let discard_all = &spec["paths"]["/api/notify/pending"]["delete"];
            for status in ["200", "409", "503"] {
                assert!(discard_all["responses"][status].is_object(), "{status}");
            }
            let operation = &spec["paths"]["/api/notify/pending/channels/{key}/discard"]["post"];
            assert_eq!(operation["x-upload-max-bytes"], 1024);
            for status in ["409", "412", "503"] {
                assert!(operation["responses"][status].is_object(), "{status}");
            }
        }
        let local_candidate_path = "/api/system/restore/candidate/local/{name}";
        let candidate_recheck_path = "/api/system/restore/candidate/recheck";
        let apply_retention_path = "/api/system/restore/candidate/apply-backup-retention";
        let apply_schedule_path = "/api/system/restore/candidate/apply-backup-schedule";
        let apply_both_path = "/api/system/restore/candidate/apply-backup-schedule-and-retention";
        let verify_archive_path = "/api/backup/local/{name}/verify";
        let verify_archive = &spec["paths"][verify_archive_path]["post"];
        let preview_paths = [
            "/api/system/restore/candidate/preview-backup-schedule-and-retention",
            "/api/system/restore/candidate/preview-backup-retention",
            "/api/system/restore/candidate/preview-backup-schedule",
        ];
        for path in [
            "/api/system/restore/candidate/preview-backup-local-policy",
            "/api/system/restore/candidate/apply-backup-local-policy",
        ] {
            let operation = &spec["paths"][path]["post"];
            let present = cfg!(unix) && modules.contains(&"backup");
            assert_eq!(markdown.contains(path), present, "{path}");
            if present {
                assert_eq!(operation["x-token-allowed"], false, "{path}");
                assert_eq!(operation["x-required-scope"], "!denied", "{path}");
            } else {
                assert!(operation.is_null(), "unexpected {path}");
            }
        }
        let candidate = &spec["paths"][candidate_path];
        let local_candidate = &spec["paths"][local_candidate_path]["post"];
        let candidate_recheck = &spec["paths"][candidate_recheck_path]["post"];
        let apply_retention = &spec["paths"][apply_retention_path]["post"];
        let apply_schedule = &spec["paths"][apply_schedule_path]["post"];
        let apply_both = &spec["paths"][apply_both_path]["post"];
        if cfg!(unix) && modules.contains(&"backup") {
            assert_eq!(download["x-token-allowed"], false);
            assert_eq!(download["x-stream"], true);
            assert!(markdown.contains(local_download_path));
            assert_eq!(local_download["x-stream"], true);
            assert!(local_download["responses"]["409"].is_object());
            let revision = local_download["parameters"]
                .as_array()
                .and_then(|parameters| {
                    parameters.iter().find(|parameter| {
                        parameter["in"] == "query" && parameter["name"] == "expectedRevision"
                    })
                })
                .context("missing local archive download revision parameter")?;
            assert_eq!(revision["required"], false);
            assert_eq!(preflight["x-token-allowed"], false);
            assert_eq!(
                preflight["x-upload-max-bytes"],
                fg_backup::limits::MAX_UPLOAD_BYTES as u64
            );
            assert!(markdown.contains("/api/system/restore/preflight"));
            assert!(markdown.contains("/api/system/restore/preflight/recheck"));
            assert_eq!(upload_recheck["x-token-allowed"], false);
            assert_eq!(
                upload_recheck["x-upload-max-bytes"],
                fg_backup::limits::MAX_UPLOAD_BYTES as u64
            );
            assert_eq!(recheck["x-token-allowed"], false);
            assert_eq!(recheck["x-upload-max-bytes"], 4 * 1024);
            assert!(markdown.contains(candidate_path));
            assert!(markdown.contains(local_candidate_path));
            assert_eq!(local_candidate["x-token-allowed"], false);
            assert_eq!(local_candidate["x-required-scope"], "!denied");
            assert_eq!(local_candidate["x-upload-max-bytes"], 4 * 1024);
            for status in ["201", "409", "413", "422"] {
                assert!(local_candidate["responses"][status].is_object(), "{status}");
            }
            assert!(markdown.contains(candidate_recheck_path));
            assert!(markdown.contains(apply_retention_path));
            assert!(markdown.contains(apply_schedule_path));
            assert!(markdown.contains(apply_both_path));
            assert!(markdown.contains(verify_archive_path));
            assert_eq!(verify_archive["x-token-allowed"], false);
            assert_eq!(verify_archive["x-upload-max-bytes"], 1024);
            assert!(verify_archive["responses"]["409"].is_object());
            assert!(
                verify_archive["requestBody"]["content"]["application/json"]["schema"]["properties"]
                    ["expectedBytes"]
                    .is_object()
            );
            assert!(
                verify_archive["requestBody"]["content"]["application/json"]["schema"]["properties"]
                    ["expectedRevision"]
                    .is_object()
            );
            let receipt = &verify_archive["responses"]["200"]["content"]["application/json"]["schema"]
                ["properties"];
            assert_eq!(receipt["matches"]["type"], "boolean");
            assert!(receipt["bytes"].is_object());
            assert!(receipt["checkedAt"].is_object());
            assert_eq!(receipt["archiveRevision"]["type"], "string");
            for method in ["get", "post", "delete"] {
                assert_eq!(candidate[method]["x-token-allowed"], false);
            }
            assert_eq!(
                candidate["post"]["x-upload-max-bytes"],
                fg_backup::limits::MAX_RESTORE_CANDIDATE_BYTES as u64
            );
            assert_eq!(candidate_recheck["x-token-allowed"], false);
            assert_eq!(apply_retention["x-token-allowed"], false);
            assert_eq!(apply_retention["x-upload-max-bytes"], 1024);
            assert_eq!(apply_schedule["x-token-allowed"], false);
            assert_eq!(apply_schedule["x-upload-max-bytes"], 1024);
            assert_eq!(apply_both["x-token-allowed"], false);
            assert_eq!(apply_both["x-upload-max-bytes"], 1024);
            for path in preview_paths {
                assert!(markdown.contains(path));
                let preview = &spec["paths"][path]["post"];
                assert_eq!(preview["x-token-allowed"], false, "{path}");
                assert_eq!(preview["x-upload-max-bytes"], 1024, "{path}");
            }
        } else {
            assert!(download.is_null());
            assert!(local_download.is_null());
            assert!(preflight.is_null());
            assert!(upload_recheck.is_null());
            assert!(recheck.is_null());
            assert!(candidate.is_null());
            assert!(local_candidate.is_null());
            assert!(candidate_recheck.is_null());
            assert!(apply_retention.is_null());
            assert!(apply_schedule.is_null());
            assert!(apply_both.is_null());
            assert!(verify_archive.is_null());
            for path in preview_paths {
                assert!(spec["paths"][path].is_null(), "unexpected {path}");
            }
        }
        for path in [
            "/api/notify/channels/{key}/webhook-bearer",
            "/api/notify/channels/{key}/webhook-timeout",
        ] {
            let route = &spec["paths"][path];
            if modules.contains(&"notify") {
                assert_eq!(route["get"]["x-required-scope"], "notify:read");
                assert_eq!(route["put"]["x-token-allowed"], false);
                assert!(markdown.contains(path));
            } else {
                assert!(route.is_null(), "unexpected {path}");
            }
        }
        let delivery_summary = "/api/notify/channels/{key}/delivery-summary";
        if modules.contains(&"notify") {
            assert!(markdown.contains(delivery_summary));
            assert_eq!(
                spec["paths"][delivery_summary]["get"]["x-required-scope"],
                "notify:read"
            );
        } else {
            assert!(spec["paths"][delivery_summary].is_null());
        }
        assert!(spec["paths"]["/api/storage/mounts"].is_null());
        assert!(spec["paths"]["/api/backup/secrets"].is_null());
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), 2);
    for file in ["backup.json", "notify.json"] {
        assert_eq!(std::fs::read(config.path().join(file))?, INVALID);
    }
    Ok(())
}

#[cfg(any(
    not(all(feature = "mod-backup", feature = "mod-storage")),
    not(feature = "mod-notify")
))]
#[test]
fn api_docs_rejects_uncompiled_backup_or_notify() -> Result<()> {
    let output = tempfile::tempdir()?;
    for (module, built) in [
        (
            "backup",
            cfg!(all(feature = "mod-backup", feature = "mod-storage")),
        ),
        ("notify", cfg!(feature = "mod-notify")),
    ] {
        if built {
            continue;
        }
        let result = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("api-docs")
            .arg(output.path())
            .args(["--module", module])
            .output()?;
        assert!(!result.status.success());
        let error = String::from_utf8(result.stderr)?;
        assert!(
            error.contains(&format!("API documentation module {module} is not built")),
            "{error}"
        );
    }
    assert_eq!(std::fs::read_dir(output.path())?.count(), 0);
    Ok(())
}

#[cfg(all(feature = "mod-webdav", feature = "mod-ftp", feature = "mod-smb"))]
#[test]
fn api_docs_exports_selected_file_service_routes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const INVALID: &[u8] = b"invalid deployment config";
    for file in ["webdav.json", "ftp.json", "smb.json"] {
        std::fs::write(config.path().join(file), INVALID)?;
    }

    for selected in [&["webdav"][..], &["ftp", "smb"][..]] {
        let directory = output.path().join(selected.join("-"));
        export(config.path(), &directory, selected)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        for (module, path, method, scope) in [
            ("webdav", "/api/webdav/settings", "get", "webdav:read"),
            ("webdav", "/api/webdav/settings", "put", "webdav:write"),
            (
                "webdav",
                "/api/webdav/shared-user-access/{name}",
                "get",
                "webdav:read",
            ),
            (
                "webdav",
                "/api/webdav/shared-user-access/{name}",
                "put",
                "webdav:write",
            ),
            ("ftp", "/api/ftp/settings", "get", "ftp:read"),
            ("ftp", "/api/ftp/settings/preview", "post", "ftp:write"),
            ("ftp", "/api/ftp/users/{name}/access", "get", "ftp:read"),
            ("ftp", "/api/ftp/users/{name}/access", "put", "ftp:write"),
            ("smb", "/api/smb/status", "get", "smb:read"),
            (
                "smb",
                "/api/smb/users/{name}/shares/{share}/access",
                "get",
                "smb:read",
            ),
            (
                "smb",
                "/api/smb/users/{name}/shares/{share}/access",
                "put",
                "smb:write",
            ),
            ("smb", "/api/smb/restart", "post", "smb:write"),
            ("smb", "/api/smb/settings/encryption", "get", "smb:read"),
            ("smb", "/api/smb/settings/encryption", "put", "smb:write"),
            ("smb", "/api/smb/users/{name}/remark", "put", "smb:write"),
        ] {
            let present = selected.contains(&module);
            assert_eq!(markdown.contains(path), present, "{path}");
            if present {
                let operation = &spec["paths"][path][method];
                assert_eq!(operation["x-required-scope"], scope, "{path}");
                assert_eq!(operation["x-token-allowed"], true, "{path}");
            } else {
                assert!(spec["paths"][path].is_null(), "unexpected {path}");
            }
        }
        assert_eq!(
            spec["paths"]["/api/fileusers/summary"].is_object(),
            selected.contains(&"webdav")
        );
        let staging = "/api/fileusers/staging";
        assert_eq!(markdown.contains(staging), selected.contains(&"webdav"));
        if selected.contains(&"webdav") {
            let operation = &spec["paths"][staging]["get"];
            assert_eq!(operation["x-required-scope"], "fileusers:read");
            assert_eq!(operation["x-token-allowed"], true);
        }
        if selected.contains(&"ftp") {
            assert_eq!(
                spec["paths"]["/api/ftp/settings/preview"]["post"]["x-upload-max-bytes"],
                4096
            );
            let access = &spec["paths"]["/api/ftp/users/{name}/access"]["put"];
            assert_eq!(access["x-upload-max-bytes"], 1024);
            for status in ["409", "412"] {
                assert!(access["responses"][status].is_object(), "{status}");
            }
        }
        if selected.contains(&"smb") {
            let access = &spec["paths"]["/api/smb/users/{name}/shares/{share}/access"]["put"];
            assert_eq!(access["x-upload-max-bytes"], 1024);
            assert!(access["responses"]["412"].is_object());
            let restart = &spec["paths"]["/api/smb/restart"]["post"];
            assert_eq!(restart["x-upload-max-bytes"], 1024);
            let schema = &restart["requestBody"]["content"]["application/json"]["schema"];
            assert_eq!(schema["properties"]["expectedPid"]["minimum"], 1);
            assert_eq!(schema["properties"]["expectedSince"]["format"], "date-time");
            for status in ["400", "409", "413", "500", "503"] {
                assert!(restart["responses"][status].is_object(), "{status}");
            }
        }
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), 3);
    for file in ["webdav.json", "ftp.json", "smb.json"] {
        assert_eq!(std::fs::read(config.path().join(file))?, INVALID);
    }
    Ok(())
}

#[cfg(all(feature = "mod-waf", feature = "mod-webterminal"))]
#[test]
fn api_docs_exports_selected_waf_and_web_terminal_inventories() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const INVALID: &[u8] = b"invalid deployment config";
    for file in ["waf.json", "webterminal.json"] {
        std::fs::write(config.path().join(file), INVALID)?;
    }
    let terminal_checks = [
        "/api/webterminal/security/host-key-check/{key}",
        "/api/webterminal/security/sftp-check/{key}",
        "/api/webterminal/security/sftp-directory-check/{key}",
        "/api/webterminal/security/sftp-directory-list/{key}",
        "/api/webterminal/security/sftp-file-stat/{key}",
    ];

    for modules in [
        &["waf"][..],
        &["webterminal"][..],
        &["waf", "webterminal"][..],
    ] {
        let directory = output.path().join(modules.join("-"));
        export(config.path(), &directory, modules)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        let paths = spec["paths"].as_object().expect("OpenAPI paths");
        for (module, endpoints) in [
            ("waf", &["instances", "status", "crs"][..]),
            (
                "webterminal",
                &["connections", "credentials", "settings", "status"][..],
            ),
        ] {
            let present = modules.contains(&module);
            let prefix = format!("/api/{module}/");
            let registered = paths
                .keys()
                .filter(|path| path.starts_with(&prefix))
                .count();
            let extra_routes = match module {
                "webterminal" => terminal_checks.len(),
                "waf" => 4,
                _ => unreachable!("known optional catalog module"),
            };
            assert_eq!(
                registered,
                if present {
                    endpoints.len() + extra_routes
                } else {
                    0
                },
                "{module}"
            );
            for endpoint in endpoints {
                let path = format!("{prefix}{endpoint}");
                assert_eq!(markdown.contains(&path), present, "{path}");
                if present {
                    let operations = paths[&path].as_object().expect("inventory operations");
                    assert_eq!(operations.len(), 1, "{path}");
                    assert_eq!(
                        operations["get"]["x-required-scope"],
                        format!("{module}:read"),
                        "{path}"
                    );
                    assert_eq!(operations["get"]["x-token-allowed"], true, "{path}");
                }
            }
        }
        let enforcement = "/api/waf/instances/{key}/enforcement";
        let apply_enforcement = "/api/waf/instances/{key}/enforcement/apply";
        let rules = "/api/waf/instances/{key}/rules";
        let apply_rules = "/api/waf/instances/{key}/rules/apply";
        assert_eq!(markdown.contains(enforcement), modules.contains(&"waf"));
        assert_eq!(
            markdown.contains(apply_enforcement),
            modules.contains(&"waf")
        );
        if modules.contains(&"waf") {
            let operations = &paths[enforcement];
            assert_eq!(operations["get"]["x-required-scope"], "waf:read");
            assert_eq!(operations["get"]["x-token-allowed"], true);
            assert_eq!(operations["put"]["x-required-scope"], "!denied");
            assert_eq!(operations["put"]["x-token-allowed"], false);
            assert_eq!(operations["put"]["x-upload-max-bytes"], 1024);
            let apply = &paths[apply_enforcement]["post"];
            assert_eq!(apply["x-required-scope"], "!denied");
            assert_eq!(apply["x-token-allowed"], false);
            assert_eq!(apply["x-upload-max-bytes"], 1024);
            assert_eq!(paths[rules]["get"]["x-required-scope"], "waf:read");
            assert_eq!(paths[rules]["get"]["x-token-allowed"], true);
            let apply = &paths[apply_rules]["post"];
            assert_eq!(apply["x-required-scope"], "!denied");
            assert_eq!(apply["x-token-allowed"], false);
            assert_eq!(apply["x-upload-max-bytes"], 1024);
            for status in ["409", "412", "422"] {
                assert!(apply["responses"][status].is_object(), "{status}");
            }
        } else {
            assert!(!paths.contains_key(enforcement));
            assert!(!paths.contains_key(apply_enforcement));
            assert!(!paths.contains_key(rules));
            assert!(!paths.contains_key(apply_rules));
        }
        for probe in terminal_checks {
            assert_eq!(markdown.contains(probe), modules.contains(&"webterminal"));
            if modules.contains(&"webterminal") {
                let operations = paths[probe].as_object().expect("terminal security check");
                assert_eq!(operations.len(), 1);
                assert_eq!(operations["post"]["x-required-scope"], "!denied");
                assert_eq!(operations["post"]["x-token-allowed"], false);
            }
        }
        if modules.contains(&"webterminal") {
            let listing = &paths["/api/webterminal/security/sftp-directory-list/{key}"]["post"];
            assert_eq!(listing["x-upload-max-bytes"], 1);
            let file = &paths["/api/webterminal/security/sftp-file-stat/{key}"]["post"];
            assert_eq!(file["x-upload-max-bytes"], 1024);
        }
        assert!(spec["paths"]["/api/filebrowser/settings"].is_null());
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), 2);
    for file in ["waf.json", "webterminal.json"] {
        assert_eq!(std::fs::read(config.path().join(file))?, INVALID);
    }
    Ok(())
}

#[cfg(any(not(feature = "mod-waf"), not(feature = "mod-webterminal")))]
#[test]
fn api_docs_rejects_uncompiled_inventory_modules() -> Result<()> {
    let output = tempfile::tempdir()?;
    for (module, built) in [
        ("waf", cfg!(feature = "mod-waf")),
        ("webterminal", cfg!(feature = "mod-webterminal")),
    ] {
        if built {
            continue;
        }
        let result = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("api-docs")
            .arg(output.path())
            .args(["--module", module])
            .output()?;
        assert!(!result.status.success());
        let error = String::from_utf8(result.stderr)?;
        assert!(
            error.contains(&format!("API documentation module {module} is not built")),
            "{error}"
        );
    }
    assert_eq!(std::fs::read_dir(output.path())?.count(), 0);
    Ok(())
}

#[cfg(all(
    feature = "mod-protoroute",
    feature = "mod-stun",
    feature = "mod-guard",
    feature = "mod-knock"
))]
#[test]
fn api_docs_exports_selected_routing_and_policy_routes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    const INVALID: &[u8] = b"invalid deployment configuration";
    let fixtures = ["protoroute.json", "stun.json", "guard.json", "knock.json"];
    for name in fixtures {
        std::fs::write(config.path().join(name), INVALID)?;
    }

    for selected in [&["protoroute", "stun"][..], &["guard", "knock"][..]] {
        let directory = output.path().join(selected.join("-"));
        export(config.path(), &directory, selected)?;
        let spec: Value = serde_json::from_slice(&std::fs::read(directory.join("openapi.json"))?)?;
        let markdown = std::fs::read_to_string(directory.join("API.md"))?;
        for (module, path, method, scope) in [
            (
                "protoroute",
                "/api/protoroute/rules",
                "get",
                "protoroute:read",
            ),
            (
                "protoroute",
                "/api/protoroute/rules/{key}/enable",
                "put",
                "protoroute:write",
            ),
            (
                "protoroute",
                "/api/protoroute/rules/{key}/enable/preview",
                "post",
                "protoroute:write",
            ),
            (
                "protoroute",
                "/api/protoroute/rules/{key}/listeners/preview",
                "post",
                "protoroute:write",
            ),
            (
                "protoroute",
                "/api/protoroute/rules/{key}/fallback",
                "get",
                "protoroute:read",
            ),
            (
                "protoroute",
                "/api/protoroute/rules/{key}/fallback",
                "put",
                "protoroute:write",
            ),
            ("stun", "/api/stun/rules", "get", "stun:read"),
            ("guard", "/api/guard/status", "get", "guard:read"),
            ("knock", "/api/knock/rules", "get", "knock:read"),
        ] {
            let present = selected.contains(&module);
            assert_eq!(markdown.contains(path), present, "{path}");
            if present {
                let operation = &spec["paths"][path][method];
                assert_eq!(operation["x-required-scope"], scope, "{path}");
                assert_eq!(operation["x-token-allowed"], true, "{path}");
            } else {
                assert!(spec["paths"][path].is_null(), "unexpected {path}");
            }
        }
        if selected.contains(&"protoroute") {
            let append_path = "/api/protoroute/rules/{key}/listeners";
            let append = &spec["paths"][append_path]["post"];
            assert!(markdown.contains(append_path));
            assert_eq!(append["x-token-allowed"], false);
            assert_eq!(append["x-required-scope"], "!denied");
            assert_eq!(append["x-upload-max-bytes"], 1024);
            let remove_path = "/api/protoroute/rules/{key}/listeners/{port}";
            let remove = &spec["paths"][remove_path]["delete"];
            assert!(markdown.contains(remove_path));
            assert_eq!(remove["x-token-allowed"], false);
            assert_eq!(remove["x-required-scope"], "!denied");
            for status in ["409", "412", "428"] {
                assert!(remove["responses"][status].is_object(), "{status}");
            }
            for path in [append_path, "/api/protoroute/rules/{key}/listeners/preview"] {
                let request = &spec["paths"][path]["post"]["requestBody"]["content"]["application/json"]
                    ["schema"];
                assert_eq!(request["properties"]["live"]["type"], "boolean");
                assert_eq!(request["required"], serde_json::json!(["port"]));
            }
            let path = "/api/protoroute/rules/{key}/enable";
            let header = "x-ferrumgate-protoroute-preview";
            assert_eq!(
                spec["paths"][format!("{path}/preview")]["post"]["responses"]["200"]["headers"]
                    [header]["schema"]["type"],
                "string"
            );
            let save = &spec["paths"][path]["put"];
            for name in [header, "x-gately-confirm"] {
                assert!(
                    save["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|parameter| {
                            parameter["name"] == name && parameter["in"] == "header"
                        })
                );
            }
            for status in ["409", "428", "503"] {
                assert_eq!(
                    save["responses"][status]["content"]["application/json"]["schema"]["properties"]
                        ["error"]["type"],
                    "string"
                );
            }
        } else {
            assert!(spec["paths"]["/api/protoroute/rules/{key}/listeners"].is_null());
        }
    }
    assert_eq!(std::fs::read_dir(config.path())?.count(), fixtures.len());
    for name in fixtures {
        assert_eq!(std::fs::read(config.path().join(name))?, INVALID);
    }
    Ok(())
}

#[test]
fn api_docs_exports_all_available_modules_in_one_catalog() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    let unrelated = config.path().join("storage.json");
    std::fs::write(&unrelated, b"invalid deployment configuration")?;
    let command = |path: &Path| {
        let mut app = Command::new(env!("CARGO_BIN_EXE_fgate"));
        app.arg("api-docs")
            .arg(path)
            .env("FERRUMGATE_CONFIG_DIR", config.path())
            .arg("--all-modules");
        app
    };
    let result = command(output.path()).output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let spec: Value = serde_json::from_slice(&std::fs::read(output.path().join("openapi.json"))?)?;
    assert!(spec["paths"]["/api/status"].is_object());
    for (path, expected) in [
        ("/api/ddns/tasks", cfg!(feature = "mod-ddns")),
        (
            "/api/docker/images",
            cfg!(all(unix, feature = "mod-docker")),
        ),
        ("/api/guard/status", cfg!(feature = "mod-guard")),
        ("/api/storage/mounts", cfg!(feature = "mod-storage")),
        (
            "/api/backup/list",
            cfg!(all(feature = "mod-storage", feature = "mod-backup")),
        ),
        ("/api/webdav/settings", cfg!(feature = "mod-webdav")),
    ] {
        assert_eq!(spec["paths"][path].is_object(), expected, "{path}");
    }

    let rejected = output.path().join("conflicting-selection");
    let result = command(&rejected).args(["--module", "storage"]).output()?;
    assert_eq!(result.status.code(), Some(2));
    assert!(!rejected.exists());
    assert_eq!(
        std::fs::read(unrelated)?,
        b"invalid deployment configuration"
    );
    assert_eq!(std::fs::read_dir(config.path())?.count(), 1);
    Ok(())
}

#[test]
fn api_docs_lists_optional_module_availability_without_a_directory() -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Availability {
        id: String,
        available: bool,
    }

    let workspace = tempfile::tempdir()?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .current_dir(workspace.path())
            .env("FERRUMGATE_CONFIG_DIR", workspace.path().join("deployment"))
            .arg("api-docs")
            .args(args)
            .output()
    };
    let output = run(&["--list-modules"])?;
    assert!(output.status.success(), "{:?}", output.stderr);
    let modules: Vec<Availability> = serde_json::from_slice(&output.stdout)?;
    let mut expected: Vec<_> = fg_core::registry::CATALOG
        .iter()
        .filter(|module| !module.core)
        .map(|module| module.id)
        .collect();
    expected.sort_unstable();
    assert_eq!(
        modules
            .iter()
            .map(|module| module.id.as_str())
            .collect::<Vec<_>>(),
        expected,
    );
    for (id, available) in [
        (
            "backup",
            cfg!(all(feature = "mod-backup", feature = "mod-storage")),
        ),
        ("cron", cfg!(feature = "mod-cron")),
        ("docker", cfg!(all(unix, feature = "mod-docker"))),
        ("storage", cfg!(feature = "mod-storage")),
        ("waf", cfg!(feature = "mod-waf")),
    ] {
        let found = modules.iter().find(|module| module.id == id);
        assert_eq!(
            found.map(|module| module.available),
            Some(available),
            "{id}"
        );
    }
    assert!(modules.iter().all(|module| module.id != "portforward"));

    for args in [
        &[][..],
        &["--module", "cron"][..],
        &["--list-modules", "unused-output"][..],
        &["--list-modules", "--module", "cron"][..],
        &["--list-modules", "--all-modules"][..],
    ] {
        let result = run(args)?;
        assert!(!result.status.success(), "{args:?}");
        assert!(result.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(std::fs::read_dir(workspace.path())?.count(), 0);
    Ok(())
}

#[test]
fn api_docs_preserves_existing_artifacts_when_a_destination_is_blocked() -> Result<()> {
    for (blocked, previous) in [("API.md", "openapi.json"), ("openapi.json", "API.md")] {
        let directory = tempfile::tempdir()?;
        let blocked = directory.path().join(blocked);
        let previous = directory.path().join(previous);
        std::fs::create_dir(&blocked)?;
        let contents = b"earlier export\n";
        std::fs::write(&previous, contents)?;

        let result = Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("api-docs")
            .arg(directory.path())
            .output()?;
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("API documentation destination must be a file"),
            "{stderr}"
        );
        assert!(blocked.is_dir());
        assert_eq!(std::fs::read(previous)?, contents);
        assert_eq!(std::fs::read_dir(directory.path())?.count(), 2);
    }
    Ok(())
}

#[test]
fn api_docs_check_accepts_current_artifacts_and_does_not_rewrite_drift() -> Result<()> {
    let config = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    export(config.path(), output.path(), &[])?;
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_fgate"))
            .arg("api-docs")
            .arg(output.path())
            .arg("--check")
            .env("FERRUMGATE_CONFIG_DIR", config.path())
            .output()
    };
    let json = output.path().join("openapi.json");
    let markdown = output.path().join("API.md");
    let original_json = std::fs::read(&json)?;
    let mut changed_markdown = std::fs::read(&markdown)?;
    let status = check()?;
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );

    changed_markdown[0] ^= 1;
    std::fs::write(&markdown, &changed_markdown)?;
    let status = check()?;
    assert!(!status.status.success());
    assert!(String::from_utf8_lossy(&status.stderr).contains("artifact is out of date"));
    assert_eq!(std::fs::read(&markdown)?, changed_markdown);
    assert_eq!(std::fs::read(&json)?, original_json);

    std::fs::remove_file(&json)?;
    let status = check()?;
    assert!(!status.status.success());
    assert!(!json.exists());
    assert_eq!(std::fs::read(&markdown)?, changed_markdown);
    assert_eq!(std::fs::read_dir(output.path())?.count(), 1);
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
