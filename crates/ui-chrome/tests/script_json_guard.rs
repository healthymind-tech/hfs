//! Guards the UI templates against `{{ …|safe }}` inside a `<script>` element.
//!
//! The HTML parser does not decode entities inside `<script>` and ends the
//! element at the first `</script`, so text written there unescaped can break
//! out of it (upstream #2857: the Home chart's tooltip JSON carried stored
//! resource-type names). Every such expression must hold JSON produced by
//! [`helios_ui_chrome::json_for_script`], and is listed below with the code
//! that guarantees it. A new one fails this test until it is reviewed and
//! added.

use std::path::{Path, PathBuf};

/// `(template, expression)` pairs known to go through `json_for_script`.
const REVIEWED: &[(&str, &str)] = &[
    // crates/ui/src/lib.rs `build_chart` -> `json_for_script_element`.
    ("ui/templates/pages/index.html", "chart.tip_json|safe"),
    // crates/ui/src/idp/scopes.rs `catalog_json`.
    (
        "ui/templates/partials/idp/scope-builder.html",
        "sb.catalog_json|safe",
    ),
    // crates/hts-ui/src/explore.rs `explore_page`.
    ("hts-ui/templates/pages/explore.html", "config_json|safe"),
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .to_path_buf()
}

fn templates(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            templates(&path, out);
        } else if path.extension().is_some_and(|e| e == "html") {
            out.push(path);
        }
    }
}

/// `text` with every `open … close` span removed.
fn strip(text: &str, open: &str, close: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(open) {
        out.push_str(&rest[..at]);
        match rest[at + open.len()..].find(close) {
            Some(end) => rest = &rest[at + open.len() + end + close.len()..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The `|safe` expressions inside `<script>` elements of one template.
fn safe_in_script(source: &str) -> Vec<String> {
    let text = strip(&strip(source, "{#", "#}"), "<!--", "-->");
    let lower = text.to_ascii_lowercase();
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(open) = lower[from..].find("<script") {
        let start = from + open;
        let Some(tag_end) = lower[start..].find('>') else {
            break;
        };
        let body_start = start + tag_end + 1;
        let body_end = lower[body_start..]
            .find("</script")
            .map_or(text.len(), |e| body_start + e);
        let body = &text[body_start..body_end];
        let mut rest = body;
        while let Some(at) = rest.find("{{") {
            let Some(end) = rest[at..].find("}}") else {
                break;
            };
            let expr: String = rest[at + 2..at + end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let expr = expr.trim_matches('-').trim().to_string();
            if expr.contains("|safe") {
                found.push(expr);
            }
            rest = &rest[at + end + 2..];
        }
        from = body_end;
    }
    found
}

#[test]
fn every_safe_expression_inside_a_script_element_is_reviewed() {
    let root = crates_dir();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&root).expect("crates/").flatten() {
        templates(&entry.path().join("templates"), &mut files);
    }
    assert!(files.len() > 50, "found only {} templates", files.len());
    let mut unreviewed = Vec::new();
    let mut seen = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("template");
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        for expr in safe_in_script(&source) {
            if REVIEWED.iter().any(|(f, e)| *f == rel && *e == expr) {
                seen.push((rel.clone(), expr));
            } else {
                unreviewed.push(format!("{rel}: {{{{ {expr} }}}}"));
            }
        }
    }
    assert!(
        unreviewed.is_empty(),
        "|safe inside <script> must hold helios_ui_chrome::json_for_script output; \
         review and list these in REVIEWED:\n{}",
        unreviewed.join("\n")
    );
    // A stale entry means a template moved: keep the list honest.
    for (f, e) in REVIEWED {
        assert!(
            seen.iter().any(|(sf, se)| sf == f && se == e),
            "REVIEWED entry no longer found: {f}: {e}"
        );
    }
}

#[test]
fn the_scanner_finds_safe_text_inside_a_script_element() {
    let found = safe_in_script(
        "{# <script>{{ a|safe }}</script> #}<p>{{ b|safe }}</p>\
         <SCRIPT type=\"application/json\">{{ c|safe }} {{ d }}</script>",
    );
    assert_eq!(found, ["c|safe"]);
}
