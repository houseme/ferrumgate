use std::{
    fs,
    io::{self, Read, Write},
};

use anyhow::Result;
use fg_config::{
    ConfigStore,
    apply::{ApplyAction, apply_config_dir, apply_config_dir_with_plan, plan_config_dir},
};

#[test]
fn pinned_apply_matches_the_normalized_candidate_and_exact_target_bytes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    store.enable_history(5, &[]);
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("a-new.json"), "{}")?;
    fs::write(source.path().join("b-same.json"), "{}")?;
    fs::write(
        source.path().join("z-changed.json"),
        r#"{"fixture":"proposed"}"#,
    )?;
    fs::write(config.path().join("b-same.json"), "{}\n")?;
    let original = b"{\"fixture\":\"previous\"}\n";
    fs::write(config.path().join("z-changed.json"), original)?;

    let plan = plan_config_dir(config.path(), source.path())?;
    let actions: Vec<_> = plan
        .files
        .iter()
        .map(|file| (&*file.name, &file.action))
        .collect();
    assert_eq!(
        actions,
        [
            ("a-new", &ApplyAction::Create),
            ("b-same", &ApplyAction::Unchanged),
            ("z-changed", &ApplyAction::Replace),
        ]
    );
    assert!(store.load_raw("a-new")?.is_none());
    assert!(store.versions("z-changed")?.is_empty());

    let drifted = b"{\"fixture\":\"drifted!\"}\n";
    assert_eq!(drifted.len(), original.len());
    fs::write(config.path().join("z-changed.json"), drifted)?;
    assert!(apply_config_dir_with_plan(&store, source.path(), &plan.plan_sha256).is_err());
    assert!(store.load_raw("a-new")?.is_none());
    assert_eq!(
        store.load_raw("z-changed")?.as_deref(),
        Some(drifted.as_slice())
    );
    assert!(store.versions("z-changed")?.is_empty());

    fs::write(config.path().join("z-changed.json"), original)?;
    fs::write(
        source.path().join("z-changed.json"),
        r#"{"fixture":"changed!"}"#,
    )?;
    assert!(apply_config_dir_with_plan(&store, source.path(), &plan.plan_sha256).is_err());
    assert!(store.load_raw("a-new")?.is_none());
    fs::write(
        source.path().join("z-changed.json"),
        b"{\"fixture\":\"proposed\"}\n",
    )?;

    let report = apply_config_dir_with_plan(&store, source.path(), &plan.plan_sha256)?;
    assert_eq!(report.names, ["a-new", "z-changed"]);
    assert_eq!(report.skipped, 1);
    let versions = store.versions("z-changed")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(store.read_version("z-changed", &versions[0].id)?, original);
    Ok(())
}

#[test]
fn preview_and_pinned_apply_reject_an_oversized_candidate_list() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    for index in 0..129 {
        fs::write(source.path().join(format!("file-{index}.json")), "{}")?;
    }
    for result in [
        plan_config_dir(config.path(), source.path()).map(|_| ()),
        apply_config_dir_with_plan(&store, source.path(), &"0".repeat(64)).map(|_| ()),
    ] {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("128 candidate files")
        );
    }
    assert_eq!(fs::read_dir(config.path())?.count(), 0);
    Ok(())
}

#[test]
fn apply_writes_changed_file_once_and_skips_identical_content() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("ddns.json"), r#"{"tasks":[]}"#)?;

    let first = apply_config_dir(&store, source.path())?;
    assert_eq!(first.applied, 1);
    assert_eq!(first.skipped, 0);
    assert_eq!(first.names, ["ddns"]);
    assert_eq!(
        store.load_raw("ddns")?.as_deref(),
        Some(
            r#"{"tasks":[]}
"#
            .as_bytes()
        ),
        "the stored file carries the trailing newline"
    );

    let second = apply_config_dir(&store, source.path())?;
    assert_eq!(second.applied, 0);
    assert_eq!(second.skipped, 1);
    Ok(())
}

#[test]
fn apply_appends_missing_newline_before_comparing() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    store.save("ddns", &serde_json::json!({"tasks": []}))?;
    let before = store.load_raw("ddns")?.expect("stored file");

    let source = tempfile::tempdir()?;
    let trimmed = &before[..before.len() - 1];
    assert_eq!(trimmed.last(), Some(&b'}'));
    fs::write(source.path().join("ddns.json"), trimmed)?;
    let report = apply_config_dir(&store, source.path())?;
    assert_eq!(report.applied, 0, "missing newline alone is not a change");
    assert_eq!(report.skipped, 1);
    Ok(())
}

#[test]
fn apply_preserves_replaced_content_in_history() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    store.enable_history(10, &[]);
    store.write_raw("ddns", b"{\"previous\":true}\n")?;

    let source = tempfile::tempdir()?;
    fs::write(source.path().join("ddns.json"), r#"{"tasks":[]}"#)?;
    apply_config_dir(&store, source.path())?;

    let versions = store.versions("ddns")?;
    assert_eq!(versions.len(), 1);
    assert_eq!(
        store.read_version("ddns", &versions[0].id)?,
        b"{\"previous\":true}\n",
        "the replaced content is rollback-readable"
    );
    Ok(())
}

#[test]
fn apply_rejects_account_and_tokens_without_partial_writes() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("aa-first.json"), "{}")?;
    fs::write(source.path().join("account.json"), "{}")?;
    fs::write(source.path().join("tokens.json"), "{}")?;

    let error = apply_config_dir(&store, source.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("account"), "{error}");
    assert!(
        store.load_raw("aa-first")?.is_none(),
        "no file is written when another is rejected"
    );

    fs::remove_file(source.path().join("account.json"))?;
    fs::remove_file(source.path().join("tokens.json"))?;
    let report = apply_config_dir(&store, source.path())?;
    assert_eq!(report.names, ["aa-first"]);
    Ok(())
}

#[test]
fn apply_rejects_invalid_json_and_names_the_file() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("broken.json"), "{\"tasks\":")?;

    let error = apply_config_dir(&store, source.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("broken.json"), "{error}");
    assert!(error.contains("1 candidate file"), "{error}");
    Ok(())
}

#[test]
fn apply_rejects_oversized_final_bytes_before_replacing_earlier_files() -> Result<()> {
    const LIMIT: u64 = 64 * 1024 * 1024;
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    store.enable_history(10, &[]);
    let original = b"{\"original\":true}\n";
    store.write_raw("aa-first", original)?;

    let source = tempfile::tempdir()?;
    fs::write(
        source.path().join("aa-first.json"),
        r#"{"replacement":true}"#,
    )?;
    let mut later = fs::File::create(source.path().join("zz-limit.json"))?;
    later.write_all(b"{}")?;
    io::copy(&mut io::repeat(b' ').take(LIMIT - 2), &mut later)?;

    // This file is valid JSON and exactly meets the read limit. Its
    // normalized form would exceed the store limit by a single newline.
    let error = apply_config_dir(&store, source.path()).unwrap_err();
    assert!(
        format!("{error:#}").contains("normalize declarative file zz-limit.json"),
        "{error:#}"
    );
    assert_eq!(
        store.load_raw("aa-first")?.as_deref(),
        Some(original.as_slice())
    );
    assert!(store.versions("aa-first")?.is_empty());
    assert!(store.load_raw("zz-limit")?.is_none());

    // A source already above the limit is rejected before reading its body.
    later.set_len(LIMIT + 1)?;
    let error = apply_config_dir(&store, source.path()).unwrap_err();
    assert!(
        format!("{error:#}").contains("read declarative file zz-limit.json (limit 64 MiB)"),
        "{error:#}"
    );
    assert_eq!(
        store.load_raw("aa-first")?.as_deref(),
        Some(original.as_slice())
    );
    assert!(store.versions("aa-first")?.is_empty());
    Ok(())
}

#[test]
fn apply_rejects_invalid_configuration_names() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("Not-A-Name.json"), "{}")?;
    let error = apply_config_dir(&store, source.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("Not-A-Name.json"), "{error}");
    Ok(())
}

#[test]
fn apply_ignores_subdirectories_hidden_and_other_extensions() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    fs::create_dir(source.path().join("nested"))?;
    fs::write(source.path().join("nested/inner.json"), "{}")?;
    fs::write(source.path().join(".hidden.json"), "{}")?;
    fs::write(source.path().join("notes.txt"), "not json")?;
    fs::write(source.path().join("ddns.json"), "{}")?;

    let report = apply_config_dir(&store, source.path())?;
    assert_eq!(report.names, ["ddns"]);
    assert!(store.load_raw("inner")?.is_none());
    assert!(store.load_raw("hidden")?.is_none());
    Ok(())
}

#[test]
fn apply_processes_files_in_name_order() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    for name in ["zeta", "alpha", "mid-dle"] {
        fs::write(source.path().join(format!("{name}.json")), "{}")?;
    }
    let report = apply_config_dir(&store, source.path())?;
    assert_eq!(report.names, ["alpha", "mid-dle", "zeta"]);
    Ok(())
}

#[test]
fn apply_registers_the_source_directory_as_protected() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let source = tempfile::tempdir()?;
    fs::write(source.path().join("ddns.json"), "{}")?;
    apply_config_dir(&store, source.path())?;
    assert!(
        fg_core::fsperm::inside(source.path()).is_some(),
        "the declarative directory is never served externally"
    );
    Ok(())
}

#[test]
fn apply_reports_a_missing_source_directory() -> Result<()> {
    let config = tempfile::tempdir()?;
    let store = ConfigStore::open(config.path())?;
    let missing = config.path().join("absent");
    let error = apply_config_dir(&store, &missing).unwrap_err().to_string();
    assert!(error.contains("declarative directory"), "{error}");
    Ok(())
}
