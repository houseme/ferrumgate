use std::{
    ffi::OsStr,
    io::{Seek, Write},
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

fn preview(input: &[u8]) -> Output {
    build_plan(input, &[])
}

fn build_plan(input: &[u8], args: &[&OsStr]) -> Output {
    let mut data = tempfile::tempfile().unwrap();
    data.write_all(input).unwrap();
    data.rewind().unwrap();
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("build-plan")
        .args(args)
        .stdin(Stdio::from(data))
        .output()
        .unwrap()
}

#[test]
fn options_match_manifest_catalog_and_preview_without_input() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["build-plan", "--options"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let options: Value = serde_json::from_slice(&output.stdout).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let catalog: Value =
        serde_json::from_slice(&std::fs::read(root.join("modules.json")).unwrap()).unwrap();
    for key in ["schema", "groups", "modules", "languages", "presets"] {
        assert_eq!(options[key], catalog[key], "{key}");
    }

    let plan = preview(br#"{"preset":"minimal"}"#);
    assert!(plan.status.success(), "{plan:?}");
    let plan: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(options["defaultLanguage"], plan["lang"]);
    assert_eq!(options["targets"], plan["targets"]);
    let target_ids: Vec<_> = options["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|target| &target["id"])
        .collect();
    assert_eq!(
        target_ids,
        catalog["targets"]
            .as_array()
            .unwrap()
            .iter()
            .collect::<Vec<_>>()
    );
    let available: Vec<_> = catalog["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|module| module["core"] == false)
        .filter_map(|module| module["id"].as_str())
        .filter(|id| root.join(format!("crates/fg-{id}/Cargo.toml")).is_file())
        .collect();
    assert_eq!(options["implementedOptionalModules"], json!(available));
}

#[test]
fn matches_module_resolution_and_adds_ordered_packaging_metadata() {
    let plan = preview(
        br#"{"modules":["backup"],"lang":"cjk-en","targets":["fnos-arm","linux-arm64","fnos-arm"]}"#,
    );
    assert!(plan.status.success(), "{plan:?}");
    let plan: Value = serde_json::from_slice(&plan.stdout).unwrap();

    let existing = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args([
            "modules",
            "resolve",
            "--modules",
            "backup",
            "--lang",
            "cjk-en",
            "--targets",
            "linux-arm64,fnos-arm",
        ])
        .output()
        .unwrap();
    assert!(existing.status.success(), "{existing:?}");
    let existing: Value = serde_json::from_slice(&existing.stdout).unwrap();
    for (field, value) in existing.as_object().unwrap() {
        assert_eq!(&plan[field], value, "{field}");
    }
    assert_eq!(plan["added"], json!(["storage"]));
    assert_eq!(plan["locales"], json!(["zh-CN", "zh-TW", "en"]));
    assert_eq!(plan["targets"][0]["id"], "linux-arm64");
    assert_eq!(plan["targets"][1]["id"], "fnos-arm");
    assert_eq!(plan["targets"][1]["kind"], "fpk");
    assert_eq!(plan["targets"].as_array().unwrap().len(), 2);
    assert!(plan.get("artifactKey").is_none());
    assert!(plan.get("tarArchives").is_none());
    assert!(plan.get("installers").is_none());
}

#[test]
fn artifact_identity_covers_the_release_and_effective_selection() {
    let resolve = |request| {
        let output = preview(&serde_json::to_vec(&request).unwrap());
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let request = json!({
        "version": "v2.3.4",
        "modules": ["backup"],
        "lang": "cjk-en",
        "targets": ["fnos-arm", "linux-arm64", "fnos-arm"]
    });
    let plan = resolve(request.clone());
    let key = &plan["artifactKey"];
    assert_eq!(
        key,
        "22064949249643e5c59dc40e8dd28cf2c0b259006529a76b52686bd2368441d2"
    );

    let equivalent = resolve(json!({
        "version": "v2.3.4",
        "modules": ["storage", "webservice", "backup"],
        "lang": "cjk-en",
        "targets": ["linux-arm64", "fnos-arm"]
    }));
    assert_eq!(&equivalent["artifactKey"], key);
    assert_eq!(equivalent["profile"], plan["profile"]);

    for (field, value) in [
        ("version", json!("v2.3.5")),
        ("targets", json!(["linux-arm64"])),
        ("lang", json!("zh")),
        ("modules", json!(["storage"])),
    ] {
        let mut different = request.clone();
        different[field] = value;
        let other = resolve(different);
        assert_ne!(&other["artifactKey"], key, "{field}");
        if matches!(field, "version" | "targets") {
            assert_eq!(other["profile"], plan["profile"], "{field}");
        }
    }
}

#[test]
fn versioned_preview_names_only_the_selected_local_artifacts() {
    let plan = preview(
        br#"{"version":"v2.3.4","preset":"minimal","targets":["darwin-arm64","fnos-arm","docker","linux-arm64","openwrt-amd64","linux-arm64"]}"#,
    );
    assert!(plan.status.success(), "{plan:?}");
    let plan: Value = serde_json::from_slice(&plan.stdout).unwrap();
    let profile = plan["profile"].as_str().unwrap();
    assert_eq!(
        plan["tarArchives"],
        json!([
            {"target":"linux-arm64", "filename":format!("fgate_v2.3.4_{profile}_linux-arm64.tar.gz")},
            {"target":"darwin-arm64", "filename":format!("fgate_v2.3.4_{profile}_darwin-arm64.tar.gz")}
        ])
    );
    assert_eq!(
        plan["installers"],
        json!([
            {"target":"fnos-arm", "filename":"fgate_v2.3.4_fnos-arm.fpk"},
            {"target":"openwrt-amd64", "filename":"ferrumgate_2.3.4-r1_amd64.ipk"},
            {"target":"openwrt-amd64", "filename":"ferrumgate-2.3.4-r1-amd64.apk"}
        ])
    );

    let docker = preview(br#"{"version":"v2.3.4","targets":["docker"]}"#);
    assert!(docker.status.success(), "{docker:?}");
    let docker: Value = serde_json::from_slice(&docker.stdout).unwrap();
    assert_eq!(docker["tarArchives"], json!([]));
    assert_eq!(docker["installers"], json!([]));

    let oversized = json!({
        "version": format!("v{}.2", "1".repeat(241)),
        "targets": ["fnos-arm", "openwrt-amd64"]
    });
    let oversized = preview(&serde_json::to_vec(&oversized).unwrap());
    assert!(oversized.status.success(), "{oversized:?}");
    let oversized: Value = serde_json::from_slice(&oversized.stdout).unwrap();
    assert_eq!(oversized["artifactKey"].as_str().unwrap().len(), 64);
    assert_eq!(oversized["installers"], json!([]));
}

#[test]
fn preview_rejects_unknown_values_extra_fields_and_oversized_requests() {
    for request in [
        json!({"cargoArgs": ["--release"]}),
        json!({"modules": ["unknown"]}),
        json!({"modules": ["all"]}),
        json!({"modules": ["backup,storage"]}),
        json!({"modules": null}),
        json!({"targets": ["linux-arm64,fnos-arm"]}),
        json!({"targets": ["unknown-target"]}),
        json!({"targets": []}),
        json!({"modules": [], "preset": "router"}),
        json!({"lang": "unknown"}),
        json!({"preset": "unknown"}),
        json!({"version": null}),
        json!({"version": "v1.2.3-dev"}),
        json!({"version": "v1.2/3"}),
        json!({"version": format!("v1.{}", "2".repeat(240)), "targets": ["linux-arm64"]}),
        json!({"modules": vec!["backup"; 25]}),
        json!({"targets": vec!["linux-arm64"; 20]}),
    ] {
        let denied = preview(&serde_json::to_vec(&request).unwrap());
        assert!(!denied.status.success(), "{request}: {denied:?}");
        assert!(denied.stdout.is_empty(), "{denied:?}");
    }

    let oversize = preview(&vec![b' '; 16 * 1024 + 1]);
    assert!(!oversize.status.success());
    assert!(oversize.stdout.is_empty());
    assert!(String::from_utf8_lossy(&oversize.stderr).contains("16 KiB"));
}

#[test]
fn supports_core_only_and_the_manifest_preset() {
    let core = preview(br#"{"modules":[],"targets":["linux-mips"]}"#);
    assert!(core.status.success(), "{core:?}");
    let core: Value = serde_json::from_slice(&core.stdout).unwrap();
    assert_eq!(core["included"], json!([]));
    assert_eq!(core["features"], json!(["lang-all"]));
    assert_eq!(core["targets"][0]["crypto_supported"], false);

    let preset = preview(br#"{"preset":"minimal","targets":["linux-mips"]}"#);
    assert!(preset.status.success(), "{preset:?}");
    let preset: Value = serde_json::from_slice(&preset.stdout).unwrap();
    assert_eq!(core, preset);
}

#[test]
fn binding_requires_a_complete_versioned_local_artifact_plan() {
    let arguments = &[OsStr::new("--binding")];
    for (request, message) in [
        (
            json!({"targets": ["linux-amd64"]}),
            "requires a release version",
        ),
        (
            json!({"version": "v2.3.4", "targets": ["docker"]}),
            "Docker",
        ),
        (
            json!({"version": format!("v{}.2", "1".repeat(241)), "targets": ["fnos-arm"]}),
            "portable artifact name",
        ),
    ] {
        let output = build_plan(&serde_json::to_vec(&request).unwrap(), arguments);
        assert!(!output.status.success(), "{request}: {output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{output:?}"
        );
    }

    let first = build_plan(
        br#"{"version":"v2.3.4","preset":"minimal","targets":["fnos-arm","linux-amd64","linux-amd64"]}"#,
        arguments,
    );
    let equivalent = build_plan(
        br#"{"version":"v2.3.4","modules":[],"targets":["linux-amd64","fnos-arm"]}"#,
        arguments,
    );
    assert!(first.status.success(), "{first:?}");
    assert!(equivalent.status.success(), "{equivalent:?}");
    assert_eq!(first.stdout, equivalent.stdout);
}

#[cfg(unix)]
#[test]
fn verifies_only_the_exact_signed_build_plan_bundle() -> anyhow::Result<()> {
    use std::{fmt::Write as _, fs};

    use fg_release_sig::{KeyId, SIGNATURE_FILE, SecretKey};
    use xtask::package::tools::sha256_bytes;

    let input = br#"{"version":"v2.3.4","preset":"minimal","targets":["linux-amd64","fnos-arm","openwrt-amd64"]}"#;
    let staging = tempfile::tempdir()?;
    let bundle = staging.path().join("bundle");
    fs::create_dir(&bundle)?;
    let public = staging.path().join("fixture.pub");
    let key = SecretKey::from_seed(KeyId([9; 8]), [15; 32]);
    fs::write(&public, key.public_key().to_pub_file("test key"))?;

    let plan: Value = serde_json::from_slice(&preview(input).stdout)?;
    let binding = build_plan(input, &[OsStr::new("--binding")]);
    assert!(binding.status.success(), "{binding:?}");
    let binding_json: Value = serde_json::from_slice(&binding.stdout)?;
    assert_eq!(binding_json["artifactKey"], plan["artifactKey"]);
    assert_eq!(binding_json["profile"], plan["profile"]);
    assert_eq!(binding_json["schema"], 1);
    let mut names = vec!["build-plan.json"];
    let mut artifacts = Vec::new();
    for collection in ["tarArchives", "installers"] {
        for artifact in plan[collection].as_array().unwrap() {
            artifacts.push(artifact.clone());
            let name = artifact["filename"].as_str().unwrap();
            fs::write(bundle.join(name), name)?;
            names.push(name);
        }
    }
    assert_eq!(binding_json["artifacts"], json!(artifacts));
    fs::write(bundle.join("build-plan.json"), &binding.stdout)?;

    let sign = |names: &[&str]| -> anyhow::Result<()> {
        let mut manifest = String::new();
        for name in names {
            let digest = sha256_bytes(&fs::read(bundle.join(name))?);
            writeln!(manifest, "{digest}  {name}")?;
        }
        fs::write(bundle.join("checksums.txt"), &manifest)?;
        fs::write(
            bundle.join(SIGNATURE_FILE),
            key.sign(manifest.as_bytes(), "test signature", "test release")?,
        )?;
        Ok(())
    };
    let verify = || {
        build_plan(
            input,
            &[
                OsStr::new("--verify-dir"),
                bundle.as_os_str(),
                OsStr::new("--public-key"),
                public.as_os_str(),
            ],
        )
    };
    let rejected = |expected: &str| {
        let output = verify();
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{output:?}"
        );
    };
    sign(&names)?;
    let receipt = verify();
    assert!(receipt.status.success(), "{receipt:?}");
    let receipt: Value = serde_json::from_slice(&receipt.stdout)?;
    assert_eq!(
        receipt,
        json!({
            "artifactKey": plan["artifactKey"],
            "verifiedArtifacts": 4,
            "signerKeyId": key.key_id().to_string(),
        })
    );

    sign(&names[..names.len() - 1])?;
    rejected("missing from the signed build plan bundle");
    let extra = "different.tar.gz";
    fs::write(bundle.join(extra), b"extra fixture")?;
    names.push(extra);
    sign(&names)?;
    rejected("outside the requested build plan");
    names.pop();
    fs::remove_file(bundle.join(extra))?;

    fs::write(bundle.join("build-plan.json"), b"a different plan")?;
    sign(&names)?;
    rejected("signed build-plan.json does not match the resolved plan");
    fs::write(bundle.join("build-plan.json"), &binding.stdout)?;

    sign(&names)?;
    fs::write(bundle.join(names[1]), b"tampered bytes")?;
    rejected("SHA-256 mismatch");
    Ok(())
}
