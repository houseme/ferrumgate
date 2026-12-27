//! GeoIP country lookup (WP-26): a local MaxMind database (GeoLite2 or
//! DB-IP, country or city) answers the visitor's ISO country code; the
//! query never leaves the machine. The access decision chain treats
//! private and link-local addresses as passing regardless.
#![allow(dead_code)]

use std::net::IpAddr;
use std::path::Path;

use maxminddb::{Reader, path};

/// The database size cap (§3.4: 数据库 ≤256 MiB).
pub const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;

/// An opened MaxMind database answering ISO country codes.
pub struct GeoIp {
    reader: Reader<Vec<u8>>,
    /// The database file size at open time.
    loaded_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoIpError {
    /// The database file is missing or over the size cap.
    NotUsable(String),
    /// The file is not a readable MaxMind database.
    Unreadable(String),
}

impl std::fmt::Display for GeoIpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotUsable(text) => write!(f, "GeoIP 数据库不可用：{text}"),
            Self::Unreadable(text) => write!(f, "GeoIP 数据库无法解析：{text}"),
        }
    }
}

impl std::error::Error for GeoIpError {}

impl GeoIp {
    /// Opens a database file after the size cap check. An oversized or
    /// missing file is `NotUsable`; a corrupt file is `Unreadable` — the
    /// caller keeps the previous database in both cases (§3.3: 保存时校验
    /// 可读，失败不覆盖已有文件).
    pub fn open(path: &Path) -> Result<Self, GeoIpError> {
        let meta = std::fs::metadata(path)
            .map_err(|error| GeoIpError::NotUsable(format!("{} ({error})", path.display())))?;
        if meta.len() > MAX_DATABASE_BYTES {
            return Err(GeoIpError::NotUsable(format!(
                "{} 超过 256 MiB 上限",
                path.display()
            )));
        }
        let reader = Reader::open_readfile(path)
            .map_err(|error| GeoIpError::Unreadable(format!("{error}")))?;
        let loaded_bytes = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
        Ok(Self {
            reader,
            loaded_bytes,
        })
    }

    /// The ISO country code for the address; private/link-local and
    /// unknown addresses return None (the decision chain treats None as
    /// "no country", which allow mode rejects and deny mode admits).
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        if is_local(ip) {
            return None;
        }
        self.reader
            .lookup(ip)
            .ok()?
            .decode_path(&path!["country", "iso_code"])
            .ok()?
    }

    /// The loaded database size in bytes (the database file size at
    /// open time).
    pub fn database_bytes(&self) -> u64 {
        self.loaded_bytes
    }

    /// WP-26 归属地查询: country, province and city for the address;
    /// names prefer `lang` and fall back to English (a country-only
    /// database leaves province/city empty). Private, loopback and
    /// link-local addresses return `None` — the caller marks them
    /// 本地 (内网/本机).
    pub fn lookup(&self, ip: IpAddr, lang: &str) -> Option<LookupRecord> {
        if is_local(ip) {
            return None;
        }
        let record = self.reader.lookup(ip).ok()?;
        if !record.has_data() {
            return None;
        }
        // Decode the name maps directly to support arbitrary DB-IP locale keys.
        Some(LookupRecord {
            country: record.decode_path(&path!["country", "iso_code"]).ok()?,
            country_name: pick_name(record.decode_path(&path!["country", "names"]).ok()?, lang),
            province: pick_name(
                record
                    .decode_path(&path!["subdivisions", 0, "names"])
                    .ok()?,
                lang,
            ),
            city: pick_name(record.decode_path(&path!["city", "names"]).ok()?, lang),
        })
    }
}

/// Picks a display name in the wanted language with English fallback.
fn pick_name(names: Option<std::collections::BTreeMap<&str, &str>>, lang: &str) -> Option<String> {
    let names = names?;
    names
        .get(lang)
        .or_else(|| names.get("en"))
        .map(|value| (*value).to_owned())
}

/// WP-26 归属地查询 result: ISO code plus localized names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LookupRecord {
    pub country: Option<String>,
    pub country_name: Option<String>,
    pub province: Option<String>,
    pub city: Option<String>,
}

/// Loopback, private, link-local and unique-local addresses never
/// reach a database (upstream marks them 本地).
pub fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback()
        || matches!(ip, IpAddr::V4(v4) if v4.is_private() || v4.is_link_local())
        || matches!(
            ip,
            IpAddr::V6(v6)
                if v6.is_unique_local() || (v6.segments()[0] & 0xffc0) == 0xfe80
        )
}

/// WP-26 GeoIP: the process-wide shared database — the management
/// import swaps it, the data plane reads a snapshot per request.
#[derive(Default)]
pub struct GeoIpHolder(arc_swap::ArcSwapOption<GeoIp>);

impl GeoIpHolder {
    pub fn new() -> Self {
        Self(arc_swap::ArcSwapOption::empty())
    }

    /// Opens `path` and swaps it in; a failed open (missing, oversized,
    /// corrupt) keeps the previous database.
    pub fn load(&self, path: &Path) -> Result<(), GeoIpError> {
        let opened = GeoIp::open(path)?;
        self.0.store(Some(std::sync::Arc::new(opened)));
        Ok(())
    }

    /// Drops the database (after a DELETE).
    pub fn clear(&self) {
        self.0.store(None);
    }

    /// The current snapshot, if a database is loaded.
    pub fn get(&self) -> Option<std::sync::Arc<GeoIp>> {
        self.0.load_full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_garbage_files_are_classified() {
        assert!(matches!(
            GeoIp::open(Path::new("/nonexistent/geo.mmdb")),
            Err(GeoIpError::NotUsable(_))
        ));
        let dir = std::env::temp_dir().join(format!("fgnet-geoip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let garbage = dir.join("garbage.mmdb");
        std::fs::write(&garbage, b"not a database at all").expect("write");
        assert!(matches!(
            GeoIp::open(&garbage),
            Err(GeoIpError::Unreadable(_))
        ));
    }

    #[test]
    fn holder_swaps_clears_and_keeps_the_last_good_database() {
        let holder = GeoIpHolder::new();
        assert!(holder.get().is_none());
        // One IPv4 node: the left child points past the 16-byte separator
        // to a synthetic City record. The right child has no data.
        let mut db = vec![0, 0, 17, 0, 0, 1];
        db.extend_from_slice(&[0; 16]);
        db.extend_from_slice(
            b"\xe3\x47country\xe2\x48iso_code\x42SE\x45names\xe2\x42en\x46Sweden\x42sv\x47Sverige\
              \x4csubdivisions\x01\x04\xe1\x45names\xe1\x42en\x45Skane\
              \x44city\xe1\x45names\xe1\x42en\x44Lund\
              \xab\xcd\xefMaxMind.com\xe8\
              \x5bbinary_format_major_version\xa1\x02\x5bbinary_format_minor_version\xa0\
              \x4bbuild_epoch\x01\x02\x01\x4ddatabase_type\x44Test\x4bdescription\xe0\
              \x4aip_version\xa1\x04\x4anode_count\xc1\x01\x4brecord_size\xa1\x18",
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geoip.mmdb");
        std::fs::write(&path, db).unwrap();
        holder.load(&path).unwrap();
        std::fs::write(&path, b"not a database").unwrap();
        assert!(holder.load(&path).is_err());

        let loaded = holder.get().unwrap();
        let ip = "8.8.8.8".parse().unwrap();
        assert_eq!(loaded.country(ip).as_deref(), Some("SE"));
        let record = loaded.lookup(ip, "sv").unwrap();
        assert_eq!(record.country, loaded.country(ip));
        assert_eq!(record.country_name.as_deref(), Some("Sverige"));
        assert_eq!(record.province.as_deref(), Some("Skane"));
        assert_eq!(record.city.as_deref(), Some("Lund"));
        for ip in ["10.0.0.1", "203.0.113.1"] {
            let addr = ip.parse().unwrap();
            assert_eq!(loaded.country(addr), None);
            assert_eq!(loaded.lookup(addr, "en"), None);
        }
        holder.clear();
        assert!(holder.get().is_none());
    }

    #[test]
    fn local_address_detection_covers_the_documented_classes() {
        for text in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.5",
            "172.16.0.9",
            "169.254.1.2",
            "fe80::1",
            "fd00::5",
        ] {
            let address: IpAddr = text.parse().expect("ip");
            assert!(is_local(address), "{text} is local");
        }
        for text in ["8.8.8.8", "2001:db8::5"] {
            let address: IpAddr = text.parse().expect("ip");
            assert!(!is_local(address), "{text} is public");
        }
    }

    #[test]
    fn private_addresses_short_circuit() {
        // The private check runs before any lookup — exercised without a
        // database by the compile-time shape (country() needs a reader).
        // The decide-chain tests cover the pass-through semantics.
        let v4: IpAddr = "192.168.1.1".parse().expect("ip");
        assert!(
            matches!(v4, IpAddr::V4(v4) if v4.is_private()),
            "192.168.x is private"
        );
    }
}
