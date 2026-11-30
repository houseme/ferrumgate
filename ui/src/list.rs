use std::cmp::Ordering;

pub const DEFAULT_PAGE_SIZE: usize = 50;

/// Filters the caller's searchable fields and keeps the input order for ties.
pub fn filter_sorted<'a, T, const N: usize>(
    items: &'a [T],
    query: &str,
    fields: impl Fn(&T) -> [&str; N],
    order: impl Fn(&T, &T) -> Ordering,
) -> Vec<&'a T> {
    let query = query.trim().to_lowercase();
    let ascii = query.is_ascii();
    let mut rows = items
        .iter()
        .filter(|row| {
            query.is_empty()
                || fields(row).into_iter().any(|field| {
                    if ascii && field.is_ascii() {
                        field
                            .as_bytes()
                            .windows(query.len())
                            .any(|window| window.eq_ignore_ascii_case(query.as_bytes()))
                    } else {
                        field.to_lowercase().contains(&query)
                    }
                })
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| order(left, right));
    rows
}

pub struct Page<'a, T> {
    pub rows: &'a [T],
    pub number: usize,
    pub count: usize,
}

/// Returns a one-based page and clamps a stale request after list changes.
pub fn paginate<T>(rows: &[T], requested: usize, size: usize) -> Page<'_, T> {
    let size = size.max(1);
    let count = rows.len().div_ceil(size).max(1);
    let number = requested.clamp(1, count);
    let start = (number - 1) * size;
    let end = start.saturating_add(size).min(rows.len());
    Page {
        rows: &rows[start..end],
        number,
        count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_visible_fields_without_case_and_preserves_ties() {
        let rows = [("Zulu", "ÉTAGE"), ("Alpha", "Étage"), ("Alpha", "étage 2")];
        let matched = filter_sorted(
            &rows,
            "  étage ",
            |row| [row.0, row.1],
            |left, right| left.0.cmp(right.0),
        );
        assert_eq!(matched, [&rows[1], &rows[2], &rows[0]]);
        let matched = filter_sorted(&rows, "Lu", |row| [row.0], |_, _| Ordering::Equal);
        assert_eq!(matched, [&rows[0]]);
        assert!(filter_sorted(&rows, "missing", |row| [row.0], |_, _| Ordering::Equal).is_empty());
    }

    #[test]
    fn whitespace_query_preserves_input_order_without_a_sort_key() {
        let rows = ["z", "a", "m"];
        let selected = filter_sorted(&rows, " \t", |_| [], |_, _| Ordering::Equal);
        assert_eq!(selected, [&"z", &"a", &"m"]);
    }

    #[test]
    fn pagination_clamps_empty_stale_and_invalid_inputs() {
        let empty = paginate::<u8>(&[], usize::MAX, DEFAULT_PAGE_SIZE);
        assert_eq!((empty.number, empty.count, empty.rows), (1, 1, &[][..]));
        let rows = [1, 2, 3, 4, 5];
        let first = paginate(&rows, 0, 2);
        assert_eq!((first.number, first.count, first.rows), (1, 3, &[1, 2][..]));
        let last = paginate(&rows, usize::MAX, 2);
        assert_eq!((last.number, last.count, last.rows), (3, 3, &[5][..]));
        let normalized = paginate(&rows, 2, 0);
        assert_eq!(
            (normalized.number, normalized.count, normalized.rows),
            (2, 5, &[2][..])
        );
        assert_eq!(paginate(&rows, usize::MAX, usize::MAX).rows, &rows);
    }
}
