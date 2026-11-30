//! Pure validation, normalization, secret masking, and schedule parsing for WP-70.

use std::{fmt, time::Duration};

use serde::{Deserialize, Serialize};
use time::{Date, Month, OffsetDateTime, Time, ext::NumericalDuration};

use crate::model::{BackupTarget, Settings, limits};

/// A single validation problem tied to a schema field path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub field: String,
    pub reason: String,
}

impl Problem {
    pub fn new(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

/// Normalizes settings in place (trims strings, applies defaults for empty schedule / zero keepCount).
pub fn normalize_settings(settings: &mut Settings) {
    settings.schedule = settings.schedule.trim().to_string();
    if settings.schedule.is_empty() {
        settings.schedule = limits::DEFAULT_SCHEDULE.to_string();
    }
    if settings.keep_count == 0 {
        settings.keep_count = limits::DEFAULT_KEEP_COUNT;
    }
    settings.mount_key = settings.mount_key.trim().to_string();
    settings.remote_dir = settings.remote_dir.trim().trim_matches('/').to_string();
}

/// Returns a copy of `settings` with any non-empty password replaced by `********`.
pub fn mask_settings(settings: &Settings) -> Settings {
    let mut masked = settings.clone();
    if !masked.password.is_empty() {
        masked.password = limits::SECRET_MASK.to_string();
    }
    masked
}

/// Preserves the existing stored password when an update submits `********`
/// or submits an empty password while a password is already stored (conventions §3.3).
pub fn merge_settings_secrets(incoming: &mut Settings, existing: &Settings) {
    if !existing.password.is_empty()
        && (incoming.password == limits::SECRET_MASK || incoming.password.is_empty())
    {
        incoming.password = existing.password.clone();
    }
}

/// Checks whether a mount key is syntactically valid (`[a-zA-Z0-9_-]`, 1..=64 chars).
pub fn is_valid_mount_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= limits::MAX_MOUNT_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Checks whether a remote directory relative path is safe (no traversal, null bytes, or backslashes).
pub fn is_valid_remote_dir(dir: &str) -> bool {
    if dir.is_empty() {
        return true;
    }
    if dir.len() > limits::MAX_REMOTE_DIR_LEN
        || dir.starts_with('/')
        || dir.contains('\0')
        || dir.contains('\\')
    {
        return false;
    }
    dir.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Validates normalized backup settings and returns all detected problems.
pub fn validate_settings(settings: &Settings) -> Vec<Problem> {
    let mut problems = Vec::new();

    if settings.schedule.len() > limits::MAX_SCHEDULE_LEN {
        problems.push(Problem::new(
            "schedule",
            format!("must be at most {} bytes", limits::MAX_SCHEDULE_LEN),
        ));
    } else if let Err(err) = parse_schedule(&settings.schedule) {
        problems.push(Problem::new("schedule", err.0));
    }

    validate_retention(settings.keep_count, settings.keep_days, &mut problems);

    if settings.password.len() > limits::MAX_PASSWORD_LEN {
        problems.push(Problem::new(
            "password",
            format!("must be at most {} bytes", limits::MAX_PASSWORD_LEN),
        ));
    }

    if settings.encrypt {
        if settings.password.is_empty() {
            problems.push(Problem::new(
                "password",
                "password is required when encryption is enabled",
            ));
        } else if settings.password == limits::SECRET_MASK {
            problems.push(Problem::new(
                "password",
                "password cannot be the masked placeholder",
            ));
        }
    }

    match settings.target {
        BackupTarget::Local => {}
        BackupTarget::Mount => {
            if settings.mount_key.is_empty() {
                problems.push(Problem::new(
                    "mountKey",
                    "mountKey is required when target is mount",
                ));
            } else if !is_valid_mount_key(&settings.mount_key) {
                problems.push(Problem::new(
                    "mountKey",
                    "mountKey contains invalid characters or exceeds 64 bytes",
                ));
            }
        }
    }

    if !is_valid_remote_dir(&settings.remote_dir) {
        problems.push(Problem::new(
            "remoteDir",
            "must be a relative path without '..' or backslashes",
        ));
    }

    problems
}

pub(crate) fn validate_retention(keep_count: u32, keep_days: u32, problems: &mut Vec<Problem>) {
    if !(limits::MIN_KEEP_COUNT..=limits::MAX_KEEP_COUNT).contains(&keep_count) {
        problems.push(Problem::new(
            "keepCount",
            format!(
                "must be between {} and {}",
                limits::MIN_KEEP_COUNT,
                limits::MAX_KEEP_COUNT
            ),
        ));
    }
    if keep_days > limits::MAX_KEEP_DAYS {
        problems.push(Problem::new(
            "keepDays",
            format!("must be at most {}", limits::MAX_KEEP_DAYS),
        ));
    }
}

/// Validates a single backup filename passed via API path/body (prevents path traversal).
pub fn is_valid_backup_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.contains("..")
        && (name.ends_with(".zip") || name.ends_with(".zip.enc"))
}

// ---------------------------------------------------------------------------
// 5-field cron + descriptor + @every interval schedule parser (UTC)
// ---------------------------------------------------------------------------

/// Schedule parse error with user-facing description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleError(pub String);

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScheduleError {}

/// A parsed backup schedule (either 5-field cron or fixed interval).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    repr: ScheduleRepr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScheduleRepr {
    Every(Duration),
    Cron {
        minute: u64,
        hour: u64,
        dom: u64,
        month: u64,
        dow: u64,
        dom_restricted: bool,
        dow_restricted: bool,
    },
}

struct Column {
    min: u32,
    max: u32,
    names: Option<&'static [(&'static str, u32)]>,
}

const MINUTE_COL: Column = Column {
    min: 0,
    max: 59,
    names: None,
};
const HOUR_COL: Column = Column {
    min: 0,
    max: 23,
    names: None,
};
const DOM_COL: Column = Column {
    min: 1,
    max: 31,
    names: None,
};
const MONTH_COL: Column = Column {
    min: 1,
    max: 12,
    names: Some(&[
        ("jan", 1),
        ("feb", 2),
        ("mar", 3),
        ("apr", 4),
        ("may", 5),
        ("jun", 6),
        ("jul", 7),
        ("aug", 8),
        ("sep", 9),
        ("oct", 10),
        ("nov", 11),
        ("dec", 12),
    ]),
};
const DOW_COL: Column = Column {
    min: 0,
    max: 7,
    names: Some(&[
        ("sun", 0),
        ("mon", 1),
        ("tue", 2),
        ("wed", 3),
        ("thu", 4),
        ("fri", 5),
        ("sat", 6),
    ]),
};

impl Column {
    fn full_mask(&self) -> u64 {
        let mut mask = 0u64;
        for v in self.min..=self.max {
            mask |= 1u64 << v;
        }
        mask
    }
}

/// Parses a 5-field cron expression, descriptor (`@daily`, `@weekly`, `@hourly`,
/// `@monthly`, `@yearly`, `@annually`, `@midnight`), or interval (`@every <duration>`).
pub fn parse_schedule(spec: &str) -> Result<Schedule, ScheduleError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ScheduleError("schedule expression cannot be empty".into()));
    }

    if let Some(rest) = trimmed.strip_prefix('@') {
        let lower = rest.to_ascii_lowercase();
        return match lower.as_str() {
            "yearly" | "annually" => parse_cron_fields("0 0 1 1 *"),
            "monthly" => parse_cron_fields("0 0 1 * *"),
            "weekly" => parse_cron_fields("0 0 * * 0"),
            "daily" | "midnight" => parse_cron_fields("0 0 * * *"),
            "hourly" => parse_cron_fields("0 * * * *"),
            _ => {
                if let Some(dur_str) = rest
                    .strip_prefix("every ")
                    .or_else(|| rest.strip_prefix("EVERY "))
                {
                    let dur = parse_duration(dur_str.trim())?;
                    if dur.is_zero() {
                        return Err(ScheduleError(
                            "@every duration must be greater than 0".into(),
                        ));
                    }
                    Ok(Schedule {
                        repr: ScheduleRepr::Every(dur),
                    })
                } else {
                    Err(ScheduleError(format!(
                        "unknown schedule descriptor @{rest}"
                    )))
                }
            }
        };
    }

    parse_cron_fields(trimmed)
}

fn parse_cron_fields(expr: &str) -> Result<Schedule, ScheduleError> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(ScheduleError(format!(
            "expected 5 cron fields (minute hour dom month dow), got {}",
            parts.len()
        )));
    }

    let minute = parse_field(parts[0], &MINUTE_COL, "minute")?;
    let hour = parse_field(parts[1], &HOUR_COL, "hour")?;
    let dom = parse_field(parts[2], &DOM_COL, "day-of-month")?;
    let month = parse_field(parts[3], &MONTH_COL, "month")?;
    let mut dow = parse_field(parts[4], &DOW_COL, "day-of-week")?;

    // Normalize Sunday: both 0 and 7 mean Sunday (bit 0).
    if (dow & (1u64 << 7)) != 0 {
        dow = (dow & !(1u64 << 7)) | 1;
    }

    let dom_restricted = parts[2] != "*";
    let dow_restricted = parts[4] != "*";

    Ok(Schedule {
        repr: ScheduleRepr::Cron {
            minute,
            hour,
            dom,
            month,
            dow,
            dom_restricted,
            dow_restricted,
        },
    })
}

fn parse_field(field: &str, col: &Column, label: &str) -> Result<u64, ScheduleError> {
    if field.is_empty() {
        return Err(ScheduleError(format!("empty {label} field")));
    }
    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(ScheduleError(format!("empty item in {label} field")));
        }
        let (range_str, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let s: u32 = rhs
                    .parse()
                    .map_err(|_| ScheduleError(format!("invalid step '{rhs}' in {label} field")))?;
                if s == 0 {
                    return Err(ScheduleError(format!("step cannot be 0 in {label} field")));
                }
                (lhs, s)
            }
            None => (part, 1),
        };

        let (start, end) = if range_str == "*" {
            (col.min, col.max)
        } else if let Some((a, b)) = range_str.split_once('-') {
            let start = parse_atom(a, col, label)?;
            let end = parse_atom(b, col, label)?;
            if start > end {
                return Err(ScheduleError(format!(
                    "range start {start} exceeds end {end} in {label} field"
                )));
            }
            (start, end)
        } else {
            let val = parse_atom(range_str, col, label)?;
            if part.contains('/') {
                (val, col.max)
            } else {
                (val, val)
            }
        };

        let mut cur = start;
        while cur <= end {
            mask |= 1u64 << cur;
            cur = cur.saturating_add(step);
            if cur == u32::MAX {
                break;
            }
        }
    }

    if mask == 0 {
        return Err(ScheduleError(format!(
            "no matching values in {label} field"
        )));
    }
    let _ = col.full_mask();
    Ok(mask)
}

fn parse_atom(raw: &str, col: &Column, label: &str) -> Result<u32, ScheduleError> {
    let lower = raw.to_ascii_lowercase();
    if let Some(names) = col.names {
        for &(name, value) in names {
            if lower == name {
                return Ok(value);
            }
        }
    }
    let val: u32 = raw
        .parse()
        .map_err(|_| ScheduleError(format!("invalid value '{raw}' in {label} field")))?;
    if val < col.min || val > col.max {
        return Err(ScheduleError(format!(
            "value {val} out of range {}..={} in {label} field",
            col.min, col.max
        )));
    }
    Ok(val)
}

fn parse_duration(raw: &str) -> Result<Duration, ScheduleError> {
    if raw.is_empty() {
        return Err(ScheduleError("empty @every duration".into()));
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut total_secs: u64 = 0;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(ScheduleError(format!(
                "invalid duration '{raw}': expected digits"
            )));
        }
        let qty: u64 = raw[num_start..i]
            .parse()
            .map_err(|_| ScheduleError(format!("duration overflow in '{raw}'")))?;

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &raw[unit_start..i];
        let mult: u64 = match unit {
            "s" | "sec" | "secs" => 1,
            "m" | "min" | "mins" => 60,
            "h" | "hr" | "hrs" => 3600,
            "d" | "day" | "days" => 86_400,
            _ => {
                return Err(ScheduleError(format!(
                    "unsupported duration unit '{unit}' in '{raw}' (use s, m, h, d)"
                )));
            }
        };
        total_secs = total_secs
            .checked_add(
                qty.checked_mul(mult)
                    .ok_or_else(|| ScheduleError("duration overflow".into()))?,
            )
            .ok_or_else(|| ScheduleError("duration overflow".into()))?;
    }

    Ok(Duration::from_secs(total_secs))
}

impl Schedule {
    /// Computes the next UTC run time strictly after `after`.
    pub fn next_after(&self, after: OffsetDateTime) -> Option<OffsetDateTime> {
        let after_utc = after.to_offset(time::UtcOffset::UTC);
        match self.repr {
            ScheduleRepr::Every(dur) => {
                let secs = i64::try_from(dur.as_secs()).ok()?;
                after_utc.checked_add(secs.seconds())
            }
            ScheduleRepr::Cron {
                minute,
                hour,
                dom,
                month,
                dow,
                dom_restricted,
                dow_restricted,
            } => {
                // Start at the next whole minute strictly after `after_utc`.
                let base_min = after_utc
                    .replace_second(0)
                    .ok()?
                    .replace_nanosecond(0)
                    .ok()?
                    .checked_add(1.minutes())?;

                let max_year = base_min.year() + 5;
                let mut cur = base_min;

                while cur.year() <= max_year {
                    let m = u32::from(u8::from(cur.month()));
                    if (month & (1u64 << m)) == 0 {
                        // Advance to the 1st of the next month at 00:00.
                        cur = next_month_start(cur)?;
                        continue;
                    }

                    let day_of_month = u32::from(cur.day());
                    let day_of_week = u32::from(cur.weekday().number_days_from_sunday());
                    let dom_ok = (dom & (1u64 << day_of_month)) != 0;
                    let dow_ok = (dow & (1u64 << day_of_week)) != 0;
                    let day_matches = match (dom_restricted, dow_restricted) {
                        (true, true) => dom_ok || dow_ok,
                        (true, false) => dom_ok,
                        (false, true) => dow_ok,
                        (false, false) => true,
                    };
                    if !day_matches {
                        cur = next_day_start(cur)?;
                        continue;
                    }

                    let h = u32::from(cur.hour());
                    if (hour & (1u64 << h)) == 0 {
                        cur = cur.replace_minute(0).ok()?.checked_add(1.hours())?;
                        continue;
                    }

                    let min = u32::from(cur.minute());
                    if (minute & (1u64 << min)) == 0 {
                        cur = cur.checked_add(1.minutes())?;
                        continue;
                    }

                    return Some(cur);
                }
                None
            }
        }
    }
}

fn next_day_start(dt: OffsetDateTime) -> Option<OffsetDateTime> {
    let next_date = dt.date().next_day()?;
    Some(OffsetDateTime::new_utc(next_date, Time::MIDNIGHT))
}

fn next_month_start(dt: OffsetDateTime) -> Option<OffsetDateTime> {
    let (year, month) = if dt.month() == Month::December {
        (dt.year().checked_add(1)?, Month::January)
    } else {
        (dt.year(), dt.month().next())
    };
    let date = Date::from_calendar_date(year, month, 1).ok()?;
    Some(OffsetDateTime::new_utc(date, Time::MIDNIGHT))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_defaults_keep_7_schedule_0300() {
        let s = Settings::default();
        assert!(!s.enable);
        assert_eq!(s.schedule, "0 3 * * *");
        assert_eq!(s.keep_count, 7);
        assert_eq!(s.keep_days, 0);
        assert!(!s.encrypt);
        assert!(!s.include_history);
        assert_eq!(s.target, BackupTarget::Local);
        assert!(validate_settings(&s).is_empty());
    }

    #[test]
    fn mask_and_merge_preserve_existing_password() {
        let existing = Settings {
            encrypt: true,
            password: "super-secret-passphrase".into(),
            ..Default::default()
        };
        let masked = mask_settings(&existing);
        assert_eq!(masked.password, limits::SECRET_MASK);

        let mut incoming_masked = Settings {
            encrypt: true,
            password: limits::SECRET_MASK.into(),
            ..Default::default()
        };
        merge_settings_secrets(&mut incoming_masked, &existing);
        assert_eq!(incoming_masked.password, "super-secret-passphrase");

        let mut incoming_blank = Settings {
            encrypt: true,
            password: String::new(),
            ..Default::default()
        };
        merge_settings_secrets(&mut incoming_blank, &existing);
        assert_eq!(incoming_blank.password, "super-secret-passphrase");

        let mut incoming_new = Settings {
            encrypt: true,
            password: "rotated-password".into(),
            ..Default::default()
        };
        merge_settings_secrets(&mut incoming_new, &existing);
        assert_eq!(incoming_new.password, "rotated-password");
    }

    #[test]
    fn validate_rejects_invalid_settings() {
        let bad = Settings {
            schedule: "not a cron".into(),
            keep_count: 500,
            keep_days: 9999,
            encrypt: true,
            password: String::new(),
            target: BackupTarget::Mount,
            mount_key: String::new(),
            remote_dir: "../escape".into(),
            ..Default::default()
        };
        let problems = validate_settings(&bad);
        let fields: Vec<&str> = problems.iter().map(|p| p.field.as_str()).collect();
        assert!(fields.contains(&"schedule"));
        assert!(fields.contains(&"keepCount"));
        assert!(fields.contains(&"keepDays"));
        assert!(fields.contains(&"password"));
        assert!(fields.contains(&"mountKey"));
        assert!(fields.contains(&"remoteDir"));
    }

    #[test]
    fn schedule_cron_and_every_next_run() {
        let cron = parse_schedule("0 3 * * *").unwrap();
        let t = OffsetDateTime::new_utc(
            Date::from_calendar_date(2026, Month::November, 29).unwrap(),
            Time::from_hms(2, 30, 0).unwrap(),
        );
        let next = cron.next_after(t).unwrap();
        assert_eq!(next.hour(), 3);
        assert_eq!(next.minute(), 0);
        assert_eq!(next.day(), 29);

        let after_three = OffsetDateTime::new_utc(
            Date::from_calendar_date(2026, Month::November, 29).unwrap(),
            Time::from_hms(3, 0, 0).unwrap(),
        );
        let next_day = cron.next_after(after_three).unwrap();
        assert_eq!(next_day.day(), 30);
        assert_eq!(next_day.hour(), 3);

        let every = parse_schedule("@every 1h30m").unwrap();
        assert_eq!(every.next_after(t).unwrap(), t + 90.minutes());

        assert!(parse_schedule("@daily").is_ok());
        assert!(parse_schedule("@weekly").is_ok());
        assert!(parse_schedule("*/15 * * * mon-fri").is_ok());
        assert!(parse_schedule("@bogus").is_err());
        assert!(parse_schedule("@every 0s").is_err());
    }
}
