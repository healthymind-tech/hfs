//! Small view-model helpers shared by the terminology pages that compose
//! the MedWeave design-system macros (`templates/ds/macros.html`, DESIGN.md):
//! badge tones, shortened canonical URLs, the browsers' column / status /
//! sort / pagination models.

use helios_ui_chrome::ds::{Col, Opt, Tab};

use crate::i18n::I18n;

/// The `ds::badge` tone of a FHIR publication status (audit X4: semantic
/// tones only; ok carries its icon).
pub(crate) fn status_tone(status: &str) -> &'static str {
    match status {
        "active" => "ok",
        "draft" => "info",
        _ => "muted",
    }
}

/// A canonical URL shortened so the part that tells two resources apart
/// survives (audit G4-07): the scheme is dropped, and a long URL keeps its
/// host and last path segment around an ellipsis
/// (`cts.nlm.nih.gov/…/2.16.840.1.113762.1.4.1034.126`). Callers keep the
/// full URL in the cell's `title`.
pub(crate) fn short_url(url: &str) -> String {
    const MAX: usize = 44;
    let bare = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    if bare.chars().count() <= MAX {
        return bare.to_owned();
    }
    let Some((host, path)) = bare.split_once('/') else {
        return bare.to_owned();
    };
    let tail = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or(path);
    if tail == path {
        return bare.to_owned();
    }
    format!("{host}/…/{tail}")
}

/// "26–50 of 1,065" (+ " · 1,230 versions" when grouped rows hide versions)
/// for the pagination summary under a browser table (audit G4-08).
pub(crate) fn range_summary(
    i18n: &I18n,
    offset: u32,
    rows: usize,
    total: Option<u64>,
    versions: Option<u64>,
) -> String {
    let from = if rows == 0 { 0 } else { offset as u64 + 1 };
    let to = offset as u64 + rows as u64;
    let base = match total {
        Some(t) => i18n.t_args(
            "hts-browser-range",
            &[
                ("from", i18n.num(from)),
                ("to", i18n.num(to)),
                ("total", i18n.num(t)),
            ],
        ),
        None => i18n.t_args(
            "hts-browser-range-open",
            &[("from", i18n.num(from)), ("to", i18n.num(to))],
        ),
    };
    match (total, versions) {
        (Some(t), Some(v)) if v != t => format!(
            "{base} · {}",
            i18n.t_arg("hts-browser-range-versions", "versions", i18n.num(v))
        ),
        _ => base,
    }
}

/// The browsers' columns: Name (title as its second line) · Canonical URL ·
/// Version (ConceptMaps: Mapping) · Status · actions. `prefix` picks the
/// resource's own column keys (`hts-cs-browser`, `hts-vs-browser`,
/// `hts-cm-browser`).
pub(crate) fn browser_cols(i18n: &I18n, prefix: &str) -> Vec<Col> {
    let third = if prefix == "hts-cm-browser" {
        "mapping"
    } else {
        "version"
    };
    vec![
        Col::new(i18n.t(&format!("{prefix}-column-name"))),
        Col::new(i18n.t(&format!("{prefix}-column-url"))),
        Col::new(i18n.t(&format!("{prefix}-column-{third}"))),
        Col::new(i18n.t(&format!("{prefix}-column-status"))),
        Col::actions(i18n.t("hts-term-col-actions")),
    ]
}

/// The `$expand` members table: Code · Display · System.
pub(crate) fn expand_cols(i18n: &I18n) -> Vec<Col> {
    vec![
        Col::new(i18n.t("hts-vs-expand-column-code")),
        Col::new(i18n.t("hts-vs-expand-column-display")),
        Col::new(i18n.t("hts-vs-expand-column-system")),
    ]
}

/// The status filter as `ds::segmented` items: any + the four FHIR
/// statuses, each a link built by `href(status)`.
pub(crate) fn status_tabs(
    i18n: &I18n,
    status_prefix: &str,
    current: Option<&str>,
    href: impl Fn(&str) -> String,
) -> Vec<Tab> {
    let mut out = vec![
        Tab::new(href(""), i18n.t("hts-facet-status-any"))
            .current(current.is_none_or(str::is_empty)),
    ];
    for s in ["active", "draft", "retired", "unknown"] {
        out.push(
            Tab::new(href(s), i18n.t(&format!("{status_prefix}-{s}"))).current(current == Some(s)),
        );
    }
    out
}

/// The browsers' sort control as `ds::filter_select` options.
pub(crate) fn sort_opts(i18n: &I18n, current: &str) -> Vec<Opt> {
    crate::upstream::BROWSER_SORTS
        .iter()
        .map(|s| {
            Opt::new(*s, i18n.t(crate::upstream::browser_sort_label_key(s))).selected(*s == current)
        })
        .collect()
}

/// How many of the optional filters are set, for the "Filters" toggle's
/// count (empty when none, which also keeps the disclosure closed).
pub(crate) fn set_count(values: &[&Option<String>]) -> String {
    let n = values
        .iter()
        .filter(|v| v.as_deref().is_some_and(|s| !s.is_empty()))
        .count();
    if n == 0 { String::new() } else { n.to_string() }
}

/// Percent-encode one path segment the way Askama's `urlencode_strict` does.
pub(crate) fn enc_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_urls_keep_the_distinguishing_tail() {
        assert_eq!(
            short_url("http://hl7.org/fhir/sid/cvx"),
            "hl7.org/fhir/sid/cvx"
        );
        assert_eq!(
            short_url("http://cts.nlm.nih.gov/fhir/ValueSet/2.16.840.1.113762.1.4.1034.126"),
            "cts.nlm.nih.gov/…/2.16.840.1.113762.1.4.1034.126"
        );
        assert_eq!(short_url("urn:iso:std:iso:4217"), "urn:iso:std:iso:4217");
    }

    #[test]
    fn status_tones_are_semantic() {
        assert_eq!(status_tone("active"), "ok");
        assert_eq!(status_tone("draft"), "info");
        assert_eq!(status_tone("retired"), "muted");
    }
}
