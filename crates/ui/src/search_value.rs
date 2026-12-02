//! Typed value controls for the Resources search builder.
//!
//! Once a condition row names a parameter, the builder offers a value
//! control that fits the parameter's search type. Both halves of that are
//! FHIR knowledge and live here, where they are tested:
//!
//! * [`control_for`] picks the control from the endpoint's catalog entry
//!   ([`crate::search_catalog::CatalogParam`]) and pre-fills it from the
//!   row's current modifier and value, so a pasted or hand-edited query opens
//!   in its control;
//! * [`build_parts`] turns the submitted control back into FHIR query
//!   pairs — prefixes, modifiers, `system|code`, `number|system|code`,
//!   comma OR, the `ge`+`le` pair of a date range, chained keys and
//!   `$`-joined composites — with FHIR escaping (`\,` `\$` `\|` `\\`) and the
//!   same percent-encoding the builder applies.
//!
//! | Search type | Control |
//! |---|---|
//! | token bound to a small/required ValueSet | multi-select chips over the expansion (comma OR) |
//! | other token | system (suggested) + code type-ahead (`$expand?filter=`) + free `system\|code` |
//! | date | prefix + date/datetime picker, or a from/to range (`ge`+`le`) |
//! | number | prefix + number |
//! | quantity | prefix + number + UCUM unit |
//! | reference | resource picker over `SearchParameter.target` + manual entry; guided chain `param:Type.leaf` |
//! | string | text + `:exact` / `:contains` |
//! | uri | text + `:below` / `:above` |
//! | composite | one field per component, joined with `$` |
//! | any | `:missing` true/false |
//!
//! The markup is rendered by `partials/search-value-control.html`; the
//! widgets inside it are the shared `assets/fhir-inputs.js` ones
//! (`data-fhir-input=multi|code|reference|unit|date`), and
//! `assets/search-builder.js` only moves the result into the row.

use crate::search_catalog::CatalogParam;

/// FHIR search prefixes for ordered types, in the spec's order.
pub(crate) const PREFIXES: &[&str] = &["eq", "ne", "gt", "lt", "ge", "le", "sa", "eb", "ap"];

/// A bound ValueSet with at most this many codes renders as chips over the
/// full list; a larger one (or one without an embedded expansion that is not
/// `required`) gets the system + code type-ahead instead.
const VALUESET_CHIP_LIMIT: usize = 60;
/// The most embedded options shipped to the browser.
const EMBED_LIMIT: usize = 800;

/// Code systems suggested for a token's system box when the binding names
/// none.
const COMMON_SYSTEMS: &[&str] = &[
    "http://loinc.org",
    "http://snomed.info/sct",
    "http://hl7.org/fhir/sid/icd-10-cm",
    "http://hl7.org/fhir/sid/icd-10",
    "http://www.nlm.nih.gov/research/umls/rxnorm",
    "http://unitsofmeasure.org",
    "urn:ietf:rfc:3986",
];

/// UCUM's canonical system, used for a quantity's unit.
pub(crate) const UCUM: &str = "http://unitsofmeasure.org";

/// Which control a parameter gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    ValueSet,
    Token,
    Date,
    Number,
    Quantity,
    Reference,
    String,
    Uri,
    Composite,
    Text,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Kind::ValueSet => "valueset",
            Kind::Token => "token",
            Kind::Date => "date",
            Kind::Number => "number",
            Kind::Quantity => "quantity",
            Kind::Reference => "reference",
            Kind::String => "string",
            Kind::Uri => "uri",
            Kind::Composite => "composite",
            Kind::Text => "text",
        }
    }

    pub(crate) fn parse(text: &str) -> Kind {
        match text {
            "valueset" => Kind::ValueSet,
            "token" => Kind::Token,
            "date" => Kind::Date,
            "number" => Kind::Number,
            "quantity" => Kind::Quantity,
            "reference" => Kind::Reference,
            "string" => Kind::String,
            "uri" => Kind::Uri,
            "composite" => Kind::Composite,
            _ => Kind::Text,
        }
    }

    /// The colon modifiers the control itself offers (besides `:missing`).
    pub(crate) fn modifiers(self) -> &'static [&'static str] {
        match self {
            Kind::String => &["exact", "contains"],
            Kind::Uri => &["below", "above"],
            Kind::Token | Kind::ValueSet => &["not", "text"],
            _ => &[],
        }
    }
}

/// One code of an embedded expansion.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct CodeOption {
    #[serde(rename = "s")]
    pub system: String,
    #[serde(rename = "c")]
    pub code: String,
    #[serde(rename = "d")]
    pub display: String,
}

/// A chip pre-filled from the row's current value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChipView {
    pub system: String,
    pub code: String,
    pub label: String,
}

/// One composite component field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ComponentField {
    pub code: String,
    pub param_type: String,
    pub value: String,
}

/// A chain target with the parameters it can be searched by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainTarget {
    pub resource_type: String,
    pub leaves: Vec<(String, String)>,
}

/// The decided control and its pre-filled state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValueControl {
    pub param: String,
    pub param_type: String,
    pub kind: Kind,
    pub description: String,
    pub modifiers: Vec<String>,
    pub vs_url: String,
    pub strength: String,
    /// JSON `[{s,c,d}]` for `data-options` (empty when not embedded).
    pub options_json: String,
    pub systems: Vec<String>,
    pub targets: Vec<String>,
    pub chain_targets: Vec<ChainTarget>,
    pub components: Vec<ComponentField>,
    // Pre-filled state.
    pub chips: Vec<ChipView>,
    pub modifier: String,
    pub missing: String,
    pub prefix: String,
    pub text: String,
    pub number: String,
    pub unit: String,
    pub system: String,
    pub code: String,
}

/// Decides the control for `param` and pre-fills it from the row's current
/// `modifier` and FHIR-escaped `value` (comma OR alternatives).
/// `expansion` is the embedded expansion of the bound ValueSet, if any.
pub(crate) fn control_for(
    param: &CatalogParam,
    expansion: Option<Vec<CodeOption>>,
    modifier: &str,
    value: &str,
) -> ValueControl {
    let binding = param.binding.as_ref();
    let small = expansion
        .as_ref()
        .is_some_and(|codes| !codes.is_empty() && codes.len() <= VALUESET_CHIP_LIMIT);
    let kind = match param.param_type.as_str() {
        "token" if param.code == "_id" => Kind::Text,
        "token" if binding.is_some() && small => Kind::ValueSet,
        "token" => Kind::Token,
        "date" => Kind::Date,
        "number" => Kind::Number,
        "quantity" => Kind::Quantity,
        "reference" => Kind::Reference,
        "string" => Kind::String,
        "uri" => Kind::Uri,
        "composite" if !param.components.is_empty() => Kind::Composite,
        _ => Kind::Text,
    };
    let embedded: Vec<CodeOption> = expansion
        .unwrap_or_default()
        .into_iter()
        .take(EMBED_LIMIT)
        .collect();
    let mut systems: Vec<String> = Vec::new();
    for option in &embedded {
        if !option.system.is_empty() && !systems.contains(&option.system) {
            systems.push(option.system.clone());
        }
    }
    if systems.is_empty() {
        systems = COMMON_SYSTEMS.iter().map(|s| s.to_string()).collect();
    }

    let mut control = ValueControl {
        param: param.code.clone(),
        param_type: param.param_type.clone(),
        kind,
        description: param.description.clone(),
        modifiers: param.modifiers.clone(),
        vs_url: binding.map(|b| b.value_set.clone()).unwrap_or_default(),
        strength: binding.map(|b| b.strength.clone()).unwrap_or_default(),
        options_json: if embedded.is_empty() {
            String::new()
        } else {
            serde_json::to_string(&embedded).unwrap_or_default()
        },
        systems,
        targets: param.targets.clone(),
        chain_targets: Vec::new(),
        components: param
            .components
            .iter()
            .map(|c| ComponentField {
                code: c.code.clone(),
                param_type: c.param_type.clone(),
                value: String::new(),
            })
            .collect(),
        chips: Vec::new(),
        modifier: String::new(),
        missing: String::new(),
        prefix: String::new(),
        text: String::new(),
        number: String::new(),
        unit: String::new(),
        system: String::new(),
        code: String::new(),
    };

    if modifier == "missing" {
        if matches!(value, "true" | "false") {
            control.missing = value.to_string();
        }
        return control;
    }
    if kind.modifiers().contains(&modifier) {
        control.modifier = modifier.to_string();
    }
    let alternatives = split_unescaped(value, ',');
    let first = alternatives.first().cloned().unwrap_or_default();
    match kind {
        Kind::ValueSet => {
            for alternative in alternatives.iter().filter(|a| !a.is_empty()) {
                let (system, code) = split_token(alternative);
                let label = embedded
                    .iter()
                    .find(|o| o.code == code && (system.is_empty() || o.system == system))
                    .map(|o| {
                        if o.display.is_empty() {
                            o.code.clone()
                        } else {
                            o.display.clone()
                        }
                    })
                    .unwrap_or_else(|| code.clone());
                control.chips.push(ChipView {
                    system,
                    code,
                    label,
                });
            }
        }
        Kind::Token => {
            let (system, code) = split_token(&first);
            control.system = system;
            control.code = code;
        }
        Kind::Date | Kind::Number => {
            let (prefix, rest) = split_prefix(&first);
            control.prefix = prefix;
            control.number = unescape(&rest);
            control.text = control.number.clone();
        }
        Kind::Quantity => {
            let (prefix, rest) = split_prefix(&first);
            control.prefix = prefix;
            let pieces = split_unescaped(&rest, '|');
            control.number = pieces.first().map(|p| unescape(p)).unwrap_or_default();
            control.unit = pieces.get(2).map(|p| unescape(p)).unwrap_or_default();
        }
        Kind::Composite => {
            let pieces = split_unescaped(&first, '$');
            for (field, piece) in control.components.iter_mut().zip(pieces) {
                field.value = unescape_keep_pipe(&piece);
            }
        }
        Kind::Reference | Kind::String | Kind::Uri | Kind::Text => {
            control.text = unescape(&first);
        }
    }
    control
}

/// The submitted control, as the form names its fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ConditionForm {
    pub param: String,
    pub kind: String,
    pub modifier: String,
    pub missing: String,
    /// Chosen codes / references (comma OR); each `code` or `system|code`.
    pub values: Vec<String>,
    pub system: String,
    pub code: String,
    pub prefix: String,
    pub number: String,
    pub unit: String,
    pub text: String,
    pub range: bool,
    pub from: String,
    pub to: String,
    pub chain_type: String,
    pub chain_leaf: String,
    /// The value a chained search matches (falls back to `text`).
    pub chain_value: String,
    pub comps: Vec<String>,
}

impl ConditionForm {
    /// Reads the form from a raw `application/x-www-form-urlencoded` query.
    pub(crate) fn from_query(query: &str) -> Self {
        let mut form = ConditionForm::default();
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            let value = value.trim().to_string();
            match key.as_ref() {
                "param" => form.param = value,
                "kind" => form.kind = value,
                "modifier" => form.modifier = value,
                "missing" => form.missing = value,
                "value" if !value.is_empty() => form.values.push(value),
                "system" => form.system = value,
                "code" => form.code = value,
                "prefix" => form.prefix = value,
                "number" => form.number = value,
                "unit" => form.unit = value,
                "text" => form.text = value,
                "range" => form.range = matches!(value.as_str(), "on" | "true" | "1"),
                "from" => form.from = value,
                "to" => form.to = value,
                "chain_type" => form.chain_type = value,
                "chain_leaf" => form.chain_leaf = value,
                "chain_value" => form.chain_value = value,
                "comp" => form.comps.push(value),
                _ => {}
            }
        }
        form
    }
}

/// Why a submitted control builds no condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuildError {
    /// No parameter named.
    NoParam,
    /// Nothing entered.
    Empty,
    /// A number field holds something that is not a number.
    NotANumber,
    /// A chained search names no target type or no parameter.
    IncompleteChain,
}

/// Builds the FHIR query pairs (`key=value`, value percent-encoded per
/// alternative, alternatives joined with a literal `,`) of a submitted
/// control. Most controls yield one pair; a date range yields two (`ge` and
/// `le`, which FHIR ANDs).
pub(crate) fn build_parts(form: &ConditionForm) -> Result<Vec<String>, BuildError> {
    let param = form.param.trim();
    if param.is_empty() || param.contains(['=', '&', ' ']) {
        return Err(BuildError::NoParam);
    }
    if matches!(form.missing.as_str(), "true" | "false") {
        return Ok(vec![format!("{param}:missing={}", form.missing)]);
    }
    let kind = Kind::parse(&form.kind);
    let modifier = if kind.modifiers().contains(&form.modifier.as_str()) {
        form.modifier.as_str()
    } else {
        ""
    };
    let key = if modifier.is_empty() {
        param.to_string()
    } else {
        format!("{param}:{modifier}")
    };
    let prefix = if PREFIXES.contains(&form.prefix.as_str()) && form.prefix != "eq" {
        form.prefix.as_str()
    } else {
        ""
    };
    let pair = |key: &str, alternatives: Vec<String>| -> Result<Vec<String>, BuildError> {
        let alternatives: Vec<String> =
            alternatives.into_iter().filter(|a| !a.is_empty()).collect();
        if alternatives.is_empty() {
            return Err(BuildError::Empty);
        }
        let value = alternatives
            .iter()
            .map(|a| encode_uri_component(a))
            .collect::<Vec<_>>()
            .join(",");
        Ok(vec![format!("{key}={value}")])
    };

    match kind {
        Kind::ValueSet | Kind::Token => {
            let mut alternatives: Vec<String> =
                form.values.iter().map(|v| token_value(v, "")).collect();
            if alternatives.is_empty() && !form.code.is_empty() {
                alternatives.push(token_value(&form.code, &form.system));
            }
            pair(&key, alternatives)
        }
        Kind::Date => {
            if form.range {
                let mut parts = Vec::new();
                if !form.from.is_empty() {
                    parts.push(format!(
                        "{param}=ge{}",
                        encode_uri_component(&escape(&form.from))
                    ));
                }
                if !form.to.is_empty() {
                    parts.push(format!(
                        "{param}=le{}",
                        encode_uri_component(&escape(&form.to))
                    ));
                }
                if parts.is_empty() {
                    return Err(BuildError::Empty);
                }
                return Ok(parts);
            }
            let value = first_non_empty(&[&form.text, &form.number]);
            if value.is_empty() {
                return Err(BuildError::Empty);
            }
            pair(param, vec![format!("{prefix}{}", escape(value))])
        }
        Kind::Number => {
            let number = first_non_empty(&[&form.number, &form.text]);
            if number.is_empty() {
                return Err(BuildError::Empty);
            }
            if !is_number(number) {
                return Err(BuildError::NotANumber);
            }
            pair(param, vec![format!("{prefix}{number}")])
        }
        Kind::Quantity => {
            let number = form.number.as_str();
            if number.is_empty() {
                return Err(BuildError::Empty);
            }
            if !is_number(number) {
                return Err(BuildError::NotANumber);
            }
            let value = if form.unit.is_empty() {
                format!("{prefix}{number}")
            } else {
                format!("{prefix}{number}|{UCUM}|{}", escape(&form.unit))
            };
            pair(param, vec![value])
        }
        Kind::Reference => {
            if !form.chain_type.is_empty() || !form.chain_leaf.is_empty() {
                let (chain_type, leaf) = (form.chain_type.trim(), form.chain_leaf.trim());
                if chain_type.is_empty()
                    || leaf.is_empty()
                    || !chain_type.chars().all(|c| c.is_ascii_alphanumeric())
                    || leaf.contains(['=', '&', ' '])
                {
                    return Err(BuildError::IncompleteChain);
                }
                let value = first_non_empty(&[&form.chain_value, &form.text]);
                return pair(&format!("{param}:{chain_type}.{leaf}"), vec![escape(value)]);
            }
            let mut alternatives: Vec<String> = form.values.iter().map(|v| escape(v)).collect();
            if alternatives.is_empty() {
                alternatives.push(escape(&form.text));
            }
            pair(param, alternatives)
        }
        Kind::String | Kind::Uri | Kind::Text => pair(&key, vec![escape(&form.text)]),
        Kind::Composite => {
            if form.comps.iter().all(|c| c.is_empty()) {
                return Err(BuildError::Empty);
            }
            let joined = form
                .comps
                .iter()
                .map(|c| escape_keep_pipe(c))
                .collect::<Vec<_>>()
                .join("$");
            pair(param, vec![joined])
        }
    }
}

/// A token alternative: `code`, or `system|code` (the pipe structural, the
/// parts escaped). A typed `system|code` is split on its first pipe.
fn token_value(text: &str, system: &str) -> String {
    let (typed_system, code) = match text.split_once('|') {
        Some((s, c)) => (Some(s), c),
        None => (None, text),
    };
    match typed_system.or((!system.is_empty()).then_some(system)) {
        Some(s) => format!("{}|{}", escape(s), escape(code)),
        None => escape(code),
    }
}

fn first_non_empty<'a>(values: &[&'a String]) -> &'a str {
    values
        .iter()
        .map(|v| v.as_str())
        .find(|v| !v.is_empty())
        .unwrap_or("")
}

fn is_number(text: &str) -> bool {
    let body = text.strip_prefix(['-', '+']).unwrap_or(text);
    let mut parts = body.splitn(2, ['e', 'E']);
    let mantissa = parts.next().unwrap_or("");
    let exponent_ok = parts.next().is_none_or(|e| {
        let e = e.strip_prefix(['-', '+']).unwrap_or(e);
        !e.is_empty() && e.chars().all(|c| c.is_ascii_digit())
    });
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, "0"));
    exponent_ok
        && !int.is_empty()
        && !frac.is_empty()
        && int.chars().all(|c| c.is_ascii_digit())
        && frac.chars().all(|c| c.is_ascii_digit())
}

/// FHIR search escaping of a literal value: `\` `,` `$` `|`.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | ',' | '$' | '|') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Like [`escape`] but keeps `|` structural (a composite's token component).
fn escape_keep_pipe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | ',' | '$') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Undoes [`escape`].
pub(crate) fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn unescape_keep_pipe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek().is_some_and(|n| *n != '|') {
            out.push(chars.next().unwrap_or_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Splits on `sep` where it is not escaped; the pieces stay escaped.
pub(crate) fn split_unescaped(text: &str, sep: char) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            parts.last_mut().expect("one part").push(c);
            escaped = false;
        } else if c == '\\' {
            parts.last_mut().expect("one part").push(c);
            escaped = true;
        } else if c == sep {
            parts.push(String::new());
        } else {
            parts.last_mut().expect("one part").push(c);
        }
    }
    parts
}

/// `system|code` (escaped) → unescaped `(system, code)`.
fn split_token(text: &str) -> (String, String) {
    let pieces = split_unescaped(text, '|');
    match pieces.as_slice() {
        [code] => (String::new(), unescape(code)),
        [system, code, ..] => (unescape(system), unescape(code)),
        [] => (String::new(), String::new()),
    }
}

/// A leading search prefix (`ge2020` → `("ge", "2020")`).
fn split_prefix(text: &str) -> (String, String) {
    if text.len() > 2
        && let Some(prefix) = PREFIXES.iter().find(|p| text.starts_with(**p))
        && text[2..].starts_with(|c: char| c.is_ascii_digit() || c == '-')
    {
        return ((*prefix).to_string(), text[2..].to_string());
    }
    (String::new(), text.to_string())
}

/// JavaScript's `encodeURIComponent`, which the builder applies to each
/// alternative, so a built condition reads back exactly as the builder
/// would have written it.
pub(crate) fn encode_uri_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        let c = byte as char;
        if c.is_ascii_alphanumeric() || "-_.!~*'()".contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search_catalog::{CatalogBinding, CatalogComponent};

    fn param(code: &str, ptype: &str) -> CatalogParam {
        CatalogParam {
            code: code.into(),
            param_type: ptype.into(),
            description: String::new(),
            targets: Vec::new(),
            modifiers: Vec::new(),
            comparators: Vec::new(),
            components: Vec::new(),
            binding: None,
            expression: String::new(),
        }
    }

    fn gender_codes() -> Vec<CodeOption> {
        ["female", "male", "other", "unknown"]
            .iter()
            .map(|c| CodeOption {
                system: "http://hl7.org/fhir/administrative-gender".into(),
                code: (*c).into(),
                display: c[..1].to_uppercase() + &c[1..],
            })
            .collect()
    }

    fn form(param: &str, kind: &str) -> ConditionForm {
        ConditionForm {
            param: param.into(),
            kind: kind.into(),
            ..ConditionForm::default()
        }
    }

    #[test]
    fn a_small_bound_token_gets_chips_and_prefills_them() {
        let mut gender = param("gender", "token");
        gender.binding = Some(CatalogBinding {
            value_set: "http://hl7.org/fhir/ValueSet/administrative-gender".into(),
            strength: "required".into(),
        });
        let c = control_for(&gender, Some(gender_codes()), "", "female,male");
        assert_eq!(c.kind, Kind::ValueSet);
        assert!(c.options_json.contains(r#""c":"female""#));
        let labels: Vec<&str> = c.chips.iter().map(|chip| chip.label.as_str()).collect();
        assert_eq!(labels, ["Female", "Male"]);
        // Without an expansion the same token falls back to the type-ahead.
        assert_eq!(control_for(&gender, None, "", "").kind, Kind::Token);
    }

    #[test]
    fn controls_follow_the_search_type() {
        let mut composite = param("code-value-quantity", "composite");
        composite.components = vec![
            CatalogComponent {
                code: "code".into(),
                param_type: "token".into(),
            },
            CatalogComponent {
                code: "value-quantity".into(),
                param_type: "quantity".into(),
            },
        ];
        let cases = [
            (param("code", "token"), Kind::Token),
            (param("_id", "token"), Kind::Text),
            (param("birthdate", "date"), Kind::Date),
            (param("probability", "number"), Kind::Number),
            (param("value-quantity", "quantity"), Kind::Quantity),
            (param("subject", "reference"), Kind::Reference),
            (param("name", "string"), Kind::String),
            (param("url", "uri"), Kind::Uri),
            (composite, Kind::Composite),
            (param("_text", "special"), Kind::Text),
        ];
        for (p, kind) in cases {
            assert_eq!(control_for(&p, None, "", "").kind, kind, "{}", p.code);
        }
    }

    #[test]
    fn prefill_reads_prefixes_units_modifiers_and_missing() {
        let date = control_for(&param("birthdate", "date"), None, "", "ge1980-01-01");
        assert_eq!(
            (date.prefix.as_str(), date.text.as_str()),
            ("ge", "1980-01-01")
        );
        let q = control_for(
            &param("value-quantity", "quantity"),
            None,
            "",
            "lt5.4|http://unitsofmeasure.org|mg",
        );
        assert_eq!(
            (q.prefix.as_str(), q.number.as_str(), q.unit.as_str()),
            ("lt", "5.4", "mg")
        );
        let s = control_for(&param("name", "string"), None, "exact", r"Smith\, Jr");
        assert_eq!(
            (s.modifier.as_str(), s.text.as_str()),
            ("exact", "Smith, Jr")
        );
        let m = control_for(&param("name", "string"), None, "missing", "true");
        assert_eq!(m.missing, "true");
        let t = control_for(&param("code", "token"), None, "", "http://loinc.org|1234-5");
        assert_eq!(
            (t.system.as_str(), t.code.as_str()),
            ("http://loinc.org", "1234-5")
        );
    }

    #[test]
    fn valueset_multi_select_is_a_comma_or() {
        let mut f = form("gender", "valueset");
        f.values = vec!["female".into(), "male".into()];
        assert_eq!(build_parts(&f).unwrap(), ["gender=female,male"]);
        f.modifier = "not".into();
        assert_eq!(build_parts(&f).unwrap(), ["gender:not=female,male"]);
    }

    #[test]
    fn token_system_and_code_join_with_a_pipe() {
        let mut f = form("code", "token");
        f.system = "http://loinc.org".into();
        f.code = "8480-6".into();
        assert_eq!(
            build_parts(&f).unwrap(),
            ["code=http%3A%2F%2Floinc.org%7C8480-6"]
        );
        // A free `system|code` entry is taken as typed.
        let mut free = form("code", "token");
        free.code = "http://snomed.info/sct|38341003".into();
        assert_eq!(
            build_parts(&free).unwrap(),
            ["code=http%3A%2F%2Fsnomed.info%2Fsct%7C38341003"]
        );
        // A comma inside a code is escaped, not an OR.
        let mut comma = form("identifier", "token");
        comma.code = "a,b".into();
        assert_eq!(build_parts(&comma).unwrap(), [r"identifier=a%5C%2Cb"]);
    }

    #[test]
    fn date_prefix_and_range() {
        let mut f = form("birthdate", "date");
        f.prefix = "ge".into();
        f.text = "1980-01-01".into();
        assert_eq!(build_parts(&f).unwrap(), ["birthdate=ge1980-01-01"]);
        f.prefix = "eq".into();
        assert_eq!(
            build_parts(&f).unwrap(),
            ["birthdate=1980-01-01"],
            "eq is the default"
        );
        let mut range = form("birthdate", "date");
        range.range = true;
        range.from = "1970-01-01".into();
        range.to = "1989-12-31".into();
        assert_eq!(
            build_parts(&range).unwrap(),
            ["birthdate=ge1970-01-01", "birthdate=le1989-12-31"]
        );
        range.to.clear();
        assert_eq!(build_parts(&range).unwrap(), ["birthdate=ge1970-01-01"]);
        let mut datetime = form("_lastUpdated", "date");
        datetime.prefix = "gt".into();
        datetime.text = "2024-01-01T10:00:00+08:00".into();
        assert_eq!(
            build_parts(&datetime).unwrap(),
            ["_lastUpdated=gt2024-01-01T10%3A00%3A00%2B08%3A00"]
        );
    }

    #[test]
    fn number_and_quantity() {
        let mut n = form("probability", "number");
        n.prefix = "gt".into();
        n.number = "0.8".into();
        assert_eq!(build_parts(&n).unwrap(), ["probability=gt0.8"]);
        n.number = "abc".into();
        assert_eq!(build_parts(&n), Err(BuildError::NotANumber));
        let mut q = form("value-quantity", "quantity");
        q.prefix = "lt".into();
        q.number = "5.4".into();
        q.unit = "mg".into();
        assert_eq!(
            build_parts(&q).unwrap(),
            ["value-quantity=lt5.4%7Chttp%3A%2F%2Funitsofmeasure.org%7Cmg"]
        );
        q.unit.clear();
        assert_eq!(build_parts(&q).unwrap(), ["value-quantity=lt5.4"]);
    }

    #[test]
    fn reference_picks_and_chains() {
        let mut r = form("subject", "reference");
        r.values = vec!["Patient/123".into(), "Patient/456".into()];
        assert_eq!(
            build_parts(&r).unwrap(),
            ["subject=Patient%2F123,Patient%2F456"]
        );
        let mut manual = form("subject", "reference");
        manual.text = "Patient/abc".into();
        assert_eq!(build_parts(&manual).unwrap(), ["subject=Patient%2Fabc"]);
        let mut chain = form("subject", "reference");
        chain.chain_type = "Patient".into();
        chain.chain_leaf = "name".into();
        chain.text = "peter".into();
        assert_eq!(build_parts(&chain).unwrap(), ["subject:Patient.name=peter"]);
        chain.chain_value = "paul".into();
        assert_eq!(build_parts(&chain).unwrap(), ["subject:Patient.name=paul"]);
        chain.chain_leaf.clear();
        assert_eq!(build_parts(&chain), Err(BuildError::IncompleteChain));
    }

    #[test]
    fn string_and_uri_modifiers() {
        let mut s = form("name", "string");
        s.text = "Smith, Jr".into();
        s.modifier = "contains".into();
        assert_eq!(build_parts(&s).unwrap(), ["name:contains=Smith%5C%2C%20Jr"]);
        // A modifier the type cannot take is dropped.
        s.modifier = "below".into();
        assert_eq!(build_parts(&s).unwrap(), ["name=Smith%5C%2C%20Jr"]);
        let mut u = form("url", "uri");
        u.text = "http://acme.org/fhir/".into();
        u.modifier = "below".into();
        assert_eq!(
            build_parts(&u).unwrap(),
            ["url:below=http%3A%2F%2Facme.org%2Ffhir%2F"]
        );
    }

    #[test]
    fn composite_joins_components_with_a_dollar() {
        let mut c = form("code-value-quantity", "composite");
        c.comps = vec!["http://loinc.org|8480-6".into(), "gt100".into()];
        assert_eq!(
            build_parts(&c).unwrap(),
            ["code-value-quantity=http%3A%2F%2Floinc.org%7C8480-6%24gt100"]
        );
    }

    #[test]
    fn missing_wins_over_any_value() {
        let mut f = form("birthdate", "date");
        f.text = "1980".into();
        f.missing = "true".into();
        assert_eq!(build_parts(&f).unwrap(), ["birthdate:missing=true"]);
        f.missing = "false".into();
        assert_eq!(build_parts(&f).unwrap(), ["birthdate:missing=false"]);
    }

    #[test]
    fn empty_and_unnamed_conditions_are_refused() {
        assert_eq!(build_parts(&form("", "string")), Err(BuildError::NoParam));
        assert_eq!(build_parts(&form("name", "string")), Err(BuildError::Empty));
    }

    #[test]
    fn form_reads_repeated_fields() {
        let f = ConditionForm::from_query(
            "param=gender&kind=valueset&value=female&value=male&range=on&comp=a&comp=b",
        );
        assert_eq!(f.values, ["female", "male"]);
        assert!(f.range);
        assert_eq!(f.comps, ["a", "b"]);
    }

    #[test]
    fn escaping_round_trips() {
        for text in [r"a,b", r"x$y|z", r"back\slash"] {
            assert_eq!(unescape(&escape(text)), text);
        }
        assert_eq!(split_unescaped(r"a\,b,c", ','), [r"a\,b", "c"]);
        assert_eq!(encode_uri_component("a b/é"), "a%20b%2F%C3%A9");
    }
}
