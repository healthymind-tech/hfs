//! Fluent catalog invariants for `locales/{en,es,de,zh-Hant}/*.ftl`.
//!
//! Every user-visible string in the HTS UI is a catalog key (#551 D5), and
//! `I18n::t` renders an unknown key *as the key itself* rather than crashing.
//! That failure mode is invisible in a passing render test, so the catalogs
//! are checked structurally here instead:
//!
//! - all four locales carry every catalog file `en` has and define exactly
//!   the same key set, so switching language can never drop a label;
//! - every `.ftl` still parses, so a bad edit fails the ring rather than
//!   silently truncating the catalog at the malformed entry.
//!
//! `en` is the source locale and the fallback, so a key present only in a
//! translation is just as much a bug as one missing from it — it means the
//! English string it was translated from has been removed or renamed.

use fluent_syntax::ast;
use fluent_syntax::parser;
use std::collections::BTreeSet;

const LOCALES: [&str; 4] = ["en", "es", "de", "zh-Hant"];

/// Catalog files of one locale (`main.ftl`, `terminology.ftl`, …).
fn files_of(locale: &str) -> BTreeSet<String> {
    let dir = format!("../../locales/{locale}");
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{dir} must be readable: {e}"))
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.ends_with(".ftl").then_some(name)
        })
        .collect()
}

/// Message and term identifiers defined by one catalog, across every file
/// `en` carries (the console shares one catalog split over several files;
/// unified-server design §9.3).
fn key_set(locale: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for file in files_of("en") {
        let path = format!("../../locales/{locale}/{file}");
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{path} must be readable: {e}"));
        // A `.ftl` with syntax errors still yields the entries it managed to
        // parse; treat any error as fatal so a malformed catalog cannot
        // quietly pass as a smaller one.
        let resource = parser::parse(source.as_str()).unwrap_or_else(|(_, errors)| {
            panic!("{path} failed to parse: {errors:?}");
        });
        keys.extend(resource.body.iter().filter_map(|entry| match entry {
            ast::Entry::Message(m) => Some(format!("{file}:{}", m.id.name)),
            ast::Entry::Term(t) => Some(format!("{file}:-{}", t.id.name)),
            _ => None,
        }));
    }
    keys
}

#[test]
fn every_locale_carries_every_catalog_file() {
    let en = files_of("en");
    for locale in LOCALES.iter().filter(|l| **l != "en") {
        assert_eq!(
            files_of(locale),
            en,
            "locales/{locale}/ must carry exactly the catalog files of locales/en/"
        );
    }
}

#[test]
fn every_locale_defines_the_same_key_set() {
    let en = key_set("en");
    assert!(!en.is_empty(), "the English catalog must not be empty");
    for locale in LOCALES.iter().filter(|l| **l != "en") {
        let other = key_set(locale);
        let missing: Vec<&String> = en.difference(&other).collect();
        let extra: Vec<&String> = other.difference(&en).collect();
        assert!(
            missing.is_empty(),
            "locales/{locale} is missing {} key(s) present in en: {missing:?}",
            missing.len(),
        );
        assert!(
            extra.is_empty(),
            "locales/{locale} defines {} key(s) that no longer exist in en \
             (renamed or pruned upstream?): {extra:?}",
            extra.len(),
        );
    }
}

#[test]
fn the_home_chart_keys_exist_in_every_locale() {
    // Named explicitly because 153 dead keys were pruned recently: a key that
    // exists nowhere renders as its own name in the UI, and the parity test
    // above would happily accept it being absent from all four.
    const CHART_KEYS: [&str; 20] = [
        "hts-home-chart-title",
        "hts-home-chart-window",
        "hts-home-chart-series",
        "hts-home-chart-window-15m",
        "hts-home-chart-window-1h",
        "hts-home-chart-window-6h",
        "hts-home-chart-series-all",
        "hts-home-chart-series-2xx",
        "hts-home-chart-series-4xx",
        "hts-home-chart-series-5xx",
        "hts-home-chart-hint",
        "hts-home-chart-empty-unreachable",
        "hts-home-chart-empty-none",
        "hts-home-chart-empty-first",
        "hts-home-chart-empty-window",
        "hts-home-chart-axis-now",
        "hts-home-chart-axis-minutes",
        "hts-home-chart-axis-hours",
        // Pre-existing tile keys the chart card reuses.
        "hts-home-tile-metrics-hint",
        "hts-home-subtitle",
    ];
    for locale in LOCALES {
        let keys = key_set(locale);
        for key in CHART_KEYS {
            assert!(
                keys.iter()
                    .any(|k| k.split_once(':').map(|(_, id)| id) == Some(key)),
                "`{key}` is missing from locales/{locale}/",
            );
        }
    }
}
