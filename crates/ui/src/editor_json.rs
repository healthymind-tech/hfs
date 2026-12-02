//! Lossless JSON for the resource editor.
//!
//! The editor posts the whole document on every mutation and the server
//! re-serializes it (see `editor.rs`). `serde_json` is built without
//! `arbitrary_precision` in this workspace, so a FHIR `decimal` of `1.50`
//! parses to the float `1.5` and would come back as `1.5` — the precision the
//! author typed silently dropped by an edit somewhere else in the document.
//! FHIR treats the trailing zero as significant (`decimal` keeps precision),
//! so the editor must not do that.
//!
//! [`parse`] therefore records, next to the parsed [`Value`], the source text
//! of every number whose canonical `serde_json` spelling differs from what
//! was written (`1.50`, `1e2`, `100.0`, an integer wider than `u64`), keyed by
//! the editor's dotted path. [`to_string`]/[`to_string_pretty`] write the
//! document back with those spellings restored, as long as the number at that
//! path still has the same value — a number the user changed is written the
//! way they changed it. The output format is byte-for-byte what `serde_json`
//! itself produces (compact, or two-space pretty), so nothing else in the
//! editor notices the difference.

use std::collections::HashMap;

use serde_json::Value;

/// Number spellings to restore, keyed by dotted path (`component.0.valueQuantity.value`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lexemes(HashMap<String, String>);

impl Lexemes {
    /// Records `lexeme` as the spelling of the number at `path`, when it is a
    /// JSON number whose canonical form differs; otherwise forgets any
    /// spelling recorded there.
    pub(crate) fn record(&mut self, path: &str, lexeme: &str) {
        match canonical_number(lexeme) {
            Some(canonical) if canonical != lexeme => {
                self.0.insert(path.to_string(), lexeme.to_string());
            }
            _ => {
                self.0.remove(path);
            }
        }
    }

    /// The spelling recorded for `path`, if any.
    pub(crate) fn get(&self, path: &str) -> Option<&str> {
        self.0.get(path).map(String::as_str)
    }

    /// Re-keys the spellings below an array after `array_path[from]` was
    /// removed: every later item moves down by one.
    pub(crate) fn removed_item(&mut self, array_path: &str, from: usize) {
        self.remap_items(array_path, |index| match index.cmp(&from) {
            std::cmp::Ordering::Less => Some(index),
            std::cmp::Ordering::Equal => None,
            std::cmp::Ordering::Greater => Some(index - 1),
        });
    }

    /// Re-keys the spellings below an array after the item at `from` moved
    /// to `to` (the others shifting to make room).
    pub(crate) fn moved_item(&mut self, array_path: &str, from: usize, to: usize) {
        self.remap_items(array_path, |index| {
            Some(if index == from {
                to
            } else if from < to && index > from && index <= to {
                index - 1
            } else if to < from && index >= to && index < from {
                index + 1
            } else {
                index
            })
        });
    }

    /// Re-keys the spellings below an array by `map(old index) -> new index`
    /// (`None` drops them).
    pub(crate) fn remap_items(&mut self, array_path: &str, map: impl Fn(usize) -> Option<usize>) {
        let prefix = if array_path.is_empty() {
            String::new()
        } else {
            format!("{array_path}.")
        };
        let old = std::mem::take(&mut self.0);
        for (path, lexeme) in old {
            let Some(rest) = path.strip_prefix(&prefix) else {
                self.0.insert(path, lexeme);
                continue;
            };
            let (head, tail) = rest.split_once('.').unwrap_or((rest, ""));
            let Ok(index) = head.parse::<usize>() else {
                self.0.insert(path, lexeme);
                continue;
            };
            if let Some(new_index) = map(index) {
                let key = if tail.is_empty() {
                    format!("{prefix}{new_index}")
                } else {
                    format!("{prefix}{new_index}.{tail}")
                };
                self.0.insert(key, lexeme);
            }
        }
    }

    /// Drops every spelling at or below `path`.
    pub(crate) fn forget_below(&mut self, path: &str) {
        let prefix = format!("{path}.");
        self.0
            .retain(|key, _| key != path && !key.starts_with(&prefix));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// `serde_json`'s own spelling of a JSON number, or `None` when `text` is not one.
fn canonical_number(text: &str) -> Option<String> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

/// Parses `text` into a [`Value`] plus the number spellings `serde_json` would
/// not reproduce. Errors are `serde_json`'s own, unchanged.
pub(crate) fn parse(text: &str) -> Result<(Value, Lexemes), serde_json::Error> {
    let value: Value = serde_json::from_str(text)?;
    let mut lexemes = Lexemes::default();
    // `serde_json` accepted the text, so the scanner below only ever sees
    // well-formed JSON; it bails out quietly rather than panic otherwise.
    let _ = Scanner {
        bytes: text.as_bytes(),
        pos: 0,
    }
    .value(&mut String::new(), &mut lexemes);
    Ok((value, lexemes))
}

/// A minimal JSON walker that tracks the dotted path of every number.
struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Scanner<'_> {
    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| b.is_ascii_whitespace())
        {
            self.pos += 1;
        }
    }

    fn value(&mut self, path: &mut String, out: &mut Lexemes) -> Option<()> {
        self.skip_ws();
        match *self.bytes.get(self.pos)? {
            b'{' => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    match *self.bytes.get(self.pos)? {
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        b',' => {
                            self.pos += 1;
                            continue;
                        }
                        _ => {}
                    }
                    let key = self.string()?;
                    self.skip_ws();
                    if *self.bytes.get(self.pos)? != b':' {
                        return None;
                    }
                    self.pos += 1;
                    let len = path.len();
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(&key);
                    self.value(path, out)?;
                    path.truncate(len);
                }
            }
            b'[' => {
                self.pos += 1;
                let mut index = 0usize;
                loop {
                    self.skip_ws();
                    match *self.bytes.get(self.pos)? {
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        b',' => {
                            self.pos += 1;
                            continue;
                        }
                        _ => {}
                    }
                    let len = path.len();
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(&index.to_string());
                    self.value(path, out)?;
                    path.truncate(len);
                    index += 1;
                }
            }
            b'"' => self.string().map(|_| ()),
            b't' | b'f' | b'n' => {
                while self
                    .bytes
                    .get(self.pos)
                    .is_some_and(u8::is_ascii_alphabetic)
                {
                    self.pos += 1;
                }
                Some(())
            }
            _ => {
                let start = self.pos;
                while self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                {
                    self.pos += 1;
                }
                let lexeme = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
                if lexeme.is_empty() {
                    return None;
                }
                out.record(path, lexeme);
                Some(())
            }
        }
    }

    /// Reads a JSON string starting at `"`, returning its decoded value.
    fn string(&mut self) -> Option<String> {
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        let start = self.pos;
        self.pos += 1;
        loop {
            match *self.bytes.get(self.pos)? {
                b'\\' => self.pos += 2,
                b'"' => {
                    self.pos += 1;
                    break;
                }
                _ => self.pos += 1,
            }
        }
        serde_json::from_slice::<String>(&self.bytes[start..self.pos]).ok()
    }
}

/// Compact serialization, spellings restored.
pub(crate) fn to_string(value: &Value, lexemes: &Lexemes) -> String {
    if lexemes.is_empty() {
        return serde_json::to_string(value).unwrap_or_default();
    }
    let mut out = String::new();
    write(value, lexemes, &mut String::new(), None, &mut out);
    out
}

/// Two-space pretty serialization (exactly `serde_json::to_string_pretty`'s
/// layout), spellings restored.
pub(crate) fn to_string_pretty(value: &Value, lexemes: &Lexemes) -> String {
    if lexemes.is_empty() {
        return serde_json::to_string_pretty(value).unwrap_or_default();
    }
    let mut out = String::new();
    write(value, lexemes, &mut String::new(), Some(0), &mut out);
    out
}

/// The display spelling of the number at `path`: the recorded lexeme when it
/// still denotes `number`, else `serde_json`'s.
pub(crate) fn number_text(number: &serde_json::Number, path: &str, lexemes: &Lexemes) -> String {
    match lexemes.get(path) {
        Some(lexeme) if same_number(lexeme, number) => lexeme.to_string(),
        _ => number.to_string(),
    }
}

fn same_number(lexeme: &str, number: &serde_json::Number) -> bool {
    match serde_json::from_str::<Value>(lexeme) {
        Ok(Value::Number(parsed)) => {
            parsed == *number
                || matches!((parsed.as_f64(), number.as_f64()), (Some(a), Some(b)) if a == b)
        }
        _ => false,
    }
}

fn indent(out: &mut String, level: usize) {
    out.push('\n');
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write(
    value: &Value,
    lexemes: &Lexemes,
    path: &mut String,
    level: Option<usize>,
    out: &mut String,
) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => out.push_str(&number_text(number, path, lexemes)),
        Value::String(text) => out.push_str(&serde_json::to_string(text).unwrap_or_default()),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                if let Some(level) = level {
                    indent(out, level + 1);
                }
                let len = path.len();
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(&index.to_string());
                write(item, lexemes, path, level.map(|l| l + 1), out);
                path.truncate(len);
            }
            if let Some(level) = level {
                indent(out, level);
            }
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (index, (key, item)) in map.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                if let Some(level) = level {
                    indent(out, level + 1);
                }
                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push(':');
                if level.is_some() {
                    out.push(' ');
                }
                let len = path.len();
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(key);
                write(item, lexemes, path, level.map(|l| l + 1), out);
                path.truncate(len);
            }
            if let Some(level) = level {
                indent(out, level);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_precision_survives_a_round_trip() {
        let text = r#"{"resourceType":"Observation","valueQuantity":{"value":1.50,"unit":"mg"},"component":[{"valueQuantity":{"value":100.0}},{"valueInteger":7}],"x":1e2}"#;
        let (value, lexemes) = parse(text).unwrap();
        assert_eq!(to_string(&value, &lexemes), text);
        // Integers never need a recorded spelling.
        assert_eq!(lexemes.get("component.1.valueInteger"), None);
    }

    #[test]
    fn layout_matches_serde_json_exactly() {
        let text = r#"{"a":[1,{"b":[],"c":{}},"x\"yé"],"d":true,"e":null,"f":-0.5}"#;
        let (value, lexemes) = parse(text).unwrap();
        assert!(lexemes.is_empty());
        assert_eq!(
            to_string_pretty(&value, &lexemes),
            serde_json::to_string_pretty(&value).unwrap()
        );
        // Forcing the slow path with an unrelated spelling keeps the layout.
        let mut forced = Lexemes::default();
        forced.record("zzz", "1.0");
        assert_eq!(
            to_string_pretty(&value, &forced),
            serde_json::to_string_pretty(&value).unwrap()
        );
        assert_eq!(
            to_string(&value, &forced),
            serde_json::to_string(&value).unwrap()
        );
    }

    #[test]
    fn a_changed_number_is_written_as_changed() {
        let (mut value, lexemes) = parse(r#"{"v":1.50}"#).unwrap();
        value["v"] = serde_json::json!(2.5);
        assert_eq!(to_string(&value, &lexemes), r#"{"v":2.5}"#);
    }

    #[test]
    fn removal_and_moves_re_key_the_spellings() {
        let (mut value, mut lexemes) =
            parse(r#"{"c":[{"v":1.10},{"v":2.20},{"v":3.30}]}"#).unwrap();
        value["c"].as_array_mut().unwrap().remove(0);
        lexemes.removed_item("c", 0);
        assert_eq!(
            to_string(&value, &lexemes),
            r#"{"c":[{"v":2.20},{"v":3.30}]}"#
        );
        let item = value["c"].as_array_mut().unwrap().remove(1);
        value["c"].as_array_mut().unwrap().insert(0, item);
        lexemes.moved_item("c", 1, 0);
        assert_eq!(
            to_string(&value, &lexemes),
            r#"{"c":[{"v":3.30},{"v":2.20}]}"#
        );
    }

    #[test]
    fn keys_with_escapes_and_nested_arrays_are_tracked() {
        let text = r#"{"a\"b":[[1.0,2.00]]}"#;
        let (value, lexemes) = parse(text).unwrap();
        assert_eq!(to_string(&value, &lexemes), text);
        assert_eq!(
            to_string_pretty(&value, &lexemes),
            "{\n  \"a\\\"b\": [\n    [\n      1.0,\n      2.00\n    ]\n  ]\n}"
        );
    }

    /// The re-keying itself, independent of whether this build's
    /// `serde_json` keeps spellings on its own (`arbitrary_precision`).
    #[test]
    fn forget_and_remap_keys() {
        let mut lexemes = Lexemes::default();
        lexemes.0.insert("a.b".into(), "1.0".into());
        lexemes.forget_below("a");
        assert_eq!(lexemes.get("a.b"), None);
        lexemes.0.insert("c.0.v".into(), "1.10".into());
        lexemes.0.insert("c.2.v".into(), "3.30".into());
        lexemes.removed_item("c", 0);
        assert_eq!(lexemes.get("c.1.v"), Some("3.30"));
        lexemes.moved_item("c", 1, 0);
        assert_eq!(lexemes.get("c.0.v"), Some("3.30"));
        // Restored at write time only while the value still matches.
        let value = serde_json::json!({"c": [{"v": 3.3}]});
        assert_eq!(to_string(&value, &lexemes), r#"{"c":[{"v":3.30}]}"#);
    }
}
