//! Embedded per-language catalogs, decompressed and indexed on first use.

use std::{
    collections::HashMap,
    io::Read,
    sync::{LazyLock, OnceLock},
};

include!(concat!(env!("OUT_DIR"), "/embedded.rs"));

type Table = HashMap<String, String>;

struct Catalog {
    blob: &'static [u8],
    table: OnceLock<Table>,
}

static TABLES: LazyLock<HashMap<&'static str, Catalog>> = LazyLock::new(|| {
    EMBEDDED
        .iter()
        .map(|&(language, blob)| {
            (
                language,
                Catalog {
                    blob,
                    table: OnceLock::new(),
                },
            )
        })
        .collect()
});

fn table(language: &str) -> Option<&'static Table> {
    let catalog = TABLES.get(language)?;
    Some(catalog.table.get_or_init(|| {
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(catalog.blob)
            .read_to_end(&mut raw)
            .expect("a valid embedded locale");
        serde_json::from_slice(&raw).expect("a valid embedded catalog")
    }))
}

/// Returns the translation for `key`, or `None` when the language or the key
/// has no translation. The source language needs no catalog, and empty
/// values count as untranslated.
pub fn lookup(language: &str, key: &str) -> Option<&'static str> {
    if language.eq_ignore_ascii_case(crate::SOURCE) {
        return None;
    }
    let value = table(language)?.get(key)?;
    (!value.is_empty()).then_some(value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalogs_match_the_advertised_tier() {
        let expected = crate::BUILT
            .iter()
            .copied()
            .filter(|&language| language != crate::SOURCE);
        assert!(EMBEDDED.iter().map(|&(language, _)| language).eq(expected));
        for &(language, _) in EMBEDDED {
            assert!(table(language).is_some(), "catalog for {language}");
        }
    }
}
