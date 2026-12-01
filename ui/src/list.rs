use std::cmp::Ordering;

use leptos::prelude::*;

pub const DEFAULT_PAGE_SIZE: usize = 50;
const PAGE_SIZES: [usize; 4] = [20, 50, 100, 200];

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

#[derive(Clone, Copy)]
pub struct Pager {
    number: RwSignal<usize>,
    size: RwSignal<usize>,
    storage_key: &'static str,
}

impl Pager {
    pub fn new(storage_key: &'static str) -> Self {
        let saved_size =
            local_storage().and_then(|storage| storage.get_item(storage_key).ok().flatten());
        Self {
            number: RwSignal::new(1),
            size: RwSignal::new(saved_size.as_deref().map_or(DEFAULT_PAGE_SIZE, page_size)),
            storage_key,
        }
    }

    pub fn reset(self) {
        self.number.set(1);
    }

    pub fn clamp(self, total: impl FnOnce() -> usize) {
        let requested = self.number.get_untracked();
        if requested == 1 {
            return;
        }
        let last = page_count(total(), self.size.get_untracked());
        if requested > last {
            self.number.set(last);
        }
    }

    pub fn page<T>(self, rows: &[T]) -> Page<'_, T> {
        paginate(rows, self.number.get(), self.size.get())
    }

    pub fn controls(
        self,
        label: &'static str,
        total: usize,
        number: usize,
        count: usize,
    ) -> impl IntoView {
        (total > PAGE_SIZES[0]).then(|| view! {
            <nav aria-label=label class="list-pagination">
                <label>
                    "每页条数 "
                    <select prop:value=move || self.size.get().to_string()
                        on:change=move |event| {
                            let value = event_target::<web_sys::HtmlSelectElement>(&event).value();
                            let size = page_size(&value);
                            if let Some(storage) = local_storage() {
                                let _ = storage.set_item(self.storage_key, &size.to_string());
                            }
                            batch(|| {
                                self.size.set(size);
                                self.clamp(|| total);
                            });
                        }>
                        {PAGE_SIZES.into_iter().map(|size| {
                            let selected = self.size.get_untracked() == size;
                            view! { <option value=size.to_string() selected=selected>{size}</option> }
                        }).collect_view()}
                    </select>
                </label>
                <button type="button" class="quiet" disabled={number <= 1}
                    on:click=move |_| self.number.set(number.saturating_sub(1))>"上一页"</button>
                <span role="status">{format!("第 {number}/{count} 页")}</span>
                <button type="button" class="quiet" disabled={number >= count}
                    on:click=move |_| self.number.set(number.saturating_add(1))>"下一页"</button>
            </nav>
        })
    }
}

pub(crate) fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

fn page_size(value: &str) -> usize {
    value
        .parse()
        .ok()
        .filter(|size| PAGE_SIZES.contains(size))
        .unwrap_or(DEFAULT_PAGE_SIZE)
}

fn page_count(total: usize, size: usize) -> usize {
    total.div_ceil(size).max(1)
}

/// Returns a one-based page and clamps a stale request after list changes.
pub fn paginate<T>(rows: &[T], requested: usize, size: usize) -> Page<'_, T> {
    let size = size.max(1);
    let count = page_count(rows.len(), size);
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
    fn saved_page_size_accepts_only_list_choices() {
        for size in PAGE_SIZES {
            assert_eq!(page_size(&size.to_string()), size);
        }
        for invalid in [
            "",
            "0",
            "-20",
            "21",
            "50.0",
            "201",
            "999999999999999999999999",
        ] {
            assert_eq!(page_size(invalid), DEFAULT_PAGE_SIZE);
        }
    }

    #[test]
    fn pager_clamps_current_page_permanently_after_shrink() {
        let owner = Owner::new();
        owner.with(|| {
            let pager = Pager {
                number: RwSignal::new(3),
                size: RwSignal::new(20),
                storage_key: "gately.pageSize.test",
            };
            assert_eq!(pager.page(&[(); 60]).rows.len(), 20);
            pager.clamp(|| 41);
            assert_eq!(pager.page(&[(); 41]).number, 3);
            pager.clamp(|| 21);
            assert_eq!(pager.page(&[(); 60]).number, 2);
            pager.size.set(50);
            pager.clamp(|| 40);
            assert_eq!(pager.page(&[(); 180]).number, 1);
            pager.clamp(|| panic!("the first page cannot become out of range"));
            pager.number.set(4);
            pager.reset();
            assert_eq!(pager.page(&[(); 180]).number, 1);
        });
    }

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
