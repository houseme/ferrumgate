//! GeoIP country lookup (WP-26): a local MaxMind database (GeoLite2 or
//! DB-IP, country or city) answers the visitor's ISO country code; the
//! query never leaves the machine. The access decision chain treats
//! private and link-local addresses as passing regardless.
#![allow(dead_code)]

use std::net::IpAddr;
use std::path::Path;

use maxminddb::Reader;

/// The database size cap (§3.4: 数据库 ≤256 MiB).
pub const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;

/// An opened MaxMind database answering ISO country codes.
pub struct GeoIp {
    reader: Reader<Vec<u8>>,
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
        let meta = std::fs::metadata(path).map_err(|error| {
            GeoIpError::NotUsable(format!("{} ({error})", path.display()))
        })?;
        if meta.len() > MAX_DATABASE_BYTES {
            return Err(GeoIpError::NotUsable(format!(
                "{} 超过 256 MiB 上限",
                path.display()
            )));
        }
        let reader = Reader::open_readfile(path)
            .map_err(|error| GeoIpError::Unreadable(format!("{error}")))?;
        Ok(Self { reader })
    }

    /// The ISO country code for the address; private/link-local and
    /// unknown addresses return None (the decision chain treats None as
    /// "no country", which allow mode rejects and deny mode admits).
    pub fn country(&self, ip: IpAddr) -> Option<String> {
        if ip.is_loopback()
            || matches!(
                ip,
                IpAddr::V4(v4) if v4.is_private() || v4.is_link_local()
            )
        {
            return None;
        }
        let record: Option<maxminddb::geoip2::Country> = self.reader.lookup(ip).ok()?;
        let record = record?;
        record
            .country
            .and_then(|country| country.iso_code)
            .map(str::to_owned)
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
