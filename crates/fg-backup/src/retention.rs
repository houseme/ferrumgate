//! Retention policy pruning by count (`keepCount`) and age (`keepDays`) for WP-70.

use std::collections::HashSet;

use time::{Date, Month, OffsetDateTime, Time, ext::NumericalDuration};

use crate::{archive, model::limits};

/// Retention limits evaluated against backups matching [`limits::BACKUP_PREFIX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(unix, derive(serde::Deserialize))]
#[cfg_attr(unix, serde(rename_all = "camelCase", deny_unknown_fields))]
pub struct RetentionPolicy {
    /// Keep at most the newest `keep_count` backups (`0` disables count pruning).
    pub keep_count: u32,
    /// Prune backups strictly older than `now - keep_days` (`0` disables age pruning).
    pub keep_days: u32,
}

/// A single candidate backup file evaluated by [`select_to_prune`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionCandidate {
    pub name: String,
    pub created_at: OffsetDateTime,
}

/// Parses the UTC timestamp encoded in a FerrumGate backup filename:
/// `ferrumgate-backup-YYYYMMDD-HHMMSS.zip[.enc]`.
pub fn parse_backup_timestamp(name: &str) -> Option<OffsetDateTime> {
    let rest = name.strip_prefix(limits::BACKUP_PREFIX)?;
    let ts_part = rest
        .strip_suffix(".zip.enc")
        .or_else(|| rest.strip_suffix(".zip"))?;
    // Expected format: YYYYMMDD-HHMMSS (15 ASCII bytes).
    if ts_part.len() != 15
        || !ts_part.bytes().enumerate().all(|(index, byte)| {
            if index == 8 {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return None;
    }
    let year: i32 = ts_part[0..4].parse().ok()?;
    let month_u8: u8 = ts_part[4..6].parse().ok()?;
    let day: u8 = ts_part[6..8].parse().ok()?;
    let hour: u8 = ts_part[9..11].parse().ok()?;
    let minute: u8 = ts_part[11..13].parse().ok()?;
    let second: u8 = ts_part[13..15].parse().ok()?;

    let month = Month::try_from(month_u8).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms(hour, minute, second).ok()?;
    Some(OffsetDateTime::new_utc(date, time))
}

/// Selects backup filenames to prune according to `policy` at reference time `now`.
///
/// Only files matching [`archive::is_own_backup_name`] are ever selected; upstream
/// `gately-backup-*` and arbitrary user files are left untouched.
/// Returned filenames are ordered oldest-first.
pub fn select_to_prune(
    candidates: &[RetentionCandidate],
    policy: RetentionPolicy,
    now: OffsetDateTime,
) -> Vec<String> {
    select_prune_entries(
        candidates.iter().map(|candidate| (candidate, ())),
        policy,
        now,
        |_, (), _, _| {},
    )
}

/// Observes per-file metadata only for selected candidates.
pub(crate) fn select_prune_entries<'a, T>(
    candidates: impl Iterator<Item = (&'a RetentionCandidate, T)>,
    policy: RetentionPolicy,
    now: OffsetDateTime,
    mut observe: impl FnMut(&RetentionCandidate, T, bool, bool),
) -> Vec<String> {
    let mut own: Vec<_> = candidates
        .filter(|(candidate, _)| archive::is_own_backup_name(&candidate.name))
        .collect();

    // Sort newest first; break ties deterministically by filename descending.
    own.sort_by(|(a, _), (b, _)| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.name.cmp(&a.name))
    });

    let now_utc = now.to_offset(time::UtcOffset::UTC);
    let cutoff = if policy.keep_days > 0 {
        now_utc.checked_sub(i64::from(policy.keep_days).days())
    } else {
        None
    };

    let mut to_prune = Vec::new();
    let mut seen = HashSet::new();

    for (idx, (candidate, metadata)) in own.into_iter().enumerate() {
        let over_count = policy.keep_count > 0 && idx >= policy.keep_count as usize;
        let over_age = cutoff.is_some_and(|c| candidate.created_at < c);
        if (over_count || over_age) && seen.insert(candidate.name.as_str()) {
            observe(candidate, metadata, over_count, over_age);
            to_prune.push(candidate.name.clone());
        }
    }

    // Reverse so oldest backups are pruned first.
    to_prune.reverse();
    to_prune
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(year: i32, month: Month, day: u8, hour: u8) -> OffsetDateTime {
        OffsetDateTime::new_utc(
            Date::from_calendar_date(year, month, day).unwrap(),
            Time::from_hms(hour, 0, 0).unwrap(),
        )
    }

    #[test]
    fn parse_backup_timestamp_roundtrips() {
        let dt = utc(2026, Month::November, 29, 15);
        let name = archive::format_backup_filename(dt, true);
        assert_eq!(parse_backup_timestamp(&name), Some(dt));
        assert_eq!(
            parse_backup_timestamp("gately-backup-20261129-150000.zip"),
            None
        );
        assert_eq!(
            parse_backup_timestamp("ferrumgate-backup-111界11-000000.zip"),
            None
        );
    }

    #[test]
    fn retention_keeps_newest_n_and_ignores_foreign_files() {
        let now = utc(2026, Month::November, 29, 12);
        let candidates = vec![
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 25, 3), false),
                created_at: utc(2026, Month::November, 25, 3),
            },
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 26, 3), false),
                created_at: utc(2026, Month::November, 26, 3),
            },
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 27, 3), false),
                created_at: utc(2026, Month::November, 27, 3),
            },
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 28, 3), false),
                created_at: utc(2026, Month::November, 28, 3),
            },
            // Foreign / upstream files must never be pruned.
            RetentionCandidate {
                name: "gately-backup-20200101-000000.zip".into(),
                created_at: utc(2020, Month::January, 1, 0),
            },
            RetentionCandidate {
                name: "manual-keep.zip".into(),
                created_at: utc(2020, Month::January, 1, 0),
            },
        ];

        let pruned = select_to_prune(
            &candidates,
            RetentionPolicy {
                keep_count: 2,
                keep_days: 0,
            },
            now,
        );
        assert_eq!(
            pruned,
            vec![
                "ferrumgate-backup-20261125-030000.zip",
                "ferrumgate-backup-20261126-030000.zip",
            ]
        );
    }

    #[test]
    fn retention_observer_reports_each_exceeded_limit_and_the_strict_age_cutoff() {
        let now = utc(2026, Month::November, 29, 12);
        let fixtures: Vec<_> = [10, 20, 22, 27, 29]
            .into_iter()
            .map(|day| {
                let created_at = utc(2026, Month::November, day, 12);
                RetentionCandidate {
                    name: archive::format_backup_filename(created_at, false),
                    created_at,
                }
            })
            .collect();
        for (keep_count, expected) in [
            (2, &[(4, true, false), (3, true, true), (2, true, true)][..]),
            (4, &[(3, false, true), (2, true, true)][..]),
        ] {
            let mut observed = Vec::new();
            let names = select_prune_entries(
                fixtures
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| (entry, index + 2)),
                RetentionPolicy {
                    keep_count,
                    keep_days: 7,
                },
                now,
                |_, metadata, over_count, over_age| observed.push((metadata, over_count, over_age)),
            );
            assert_eq!(observed, expected);
            assert_eq!(
                names,
                expected
                    .iter()
                    .rev()
                    .map(|(metadata, _, _)| fixtures[metadata - 2].name.clone())
                    .collect::<Vec<_>>(),
            );
        }
    }

    #[test]
    fn retention_prunes_by_age_and_count_combined() {
        let now = utc(2026, Month::November, 29, 12);
        let candidates = vec![
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 10, 3), false),
                created_at: utc(2026, Month::November, 10, 3),
            },
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 20, 3), false),
                created_at: utc(2026, Month::November, 20, 3),
            },
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 27, 3), false),
                created_at: utc(2026, Month::November, 27, 3),
            },
            RetentionCandidate {
                name: archive::format_backup_filename(utc(2026, Month::November, 29, 3), false),
                created_at: utc(2026, Month::November, 29, 3),
            },
        ];

        let pruned = select_to_prune(
            &candidates,
            RetentionPolicy {
                keep_count: 10,
                keep_days: 7,
            },
            now,
        );
        assert_eq!(
            pruned,
            vec![
                "ferrumgate-backup-20261110-030000.zip",
                "ferrumgate-backup-20261120-030000.zip",
            ]
        );
    }
}
