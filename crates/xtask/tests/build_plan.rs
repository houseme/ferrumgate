use std::{
    io::{Seek, Write},
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

fn preview(input: &[u8]) -> Output {
    let mut data = tempfile::tempfile().unwrap();
    data.write_all(input).unwrap();
    data.rewind().unwrap();
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("build-plan")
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
