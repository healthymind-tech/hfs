//! Schema → control mapping for the resource editor's guided form.
//!
//! Every row of the guided form used to get a plain text box. This module
//! decides, from the element's FHIR definition — its type, cardinality,
//! binding (strength + ValueSet) and the profile's constraints (`minValue[x]`,
//! `maxValue[x]`, `maxLength`, simple range invariants) — which control the
//! row renders instead. The decision is FHIR knowledge, so it lives here in
//! Rust where it is tested; the template only renders what it is handed, and
//! `assets/editor-controls.js` only drives what the markup declares.
//!
//! | FHIR element | Control |
//! |---|---|
//! | `code` + required binding, small expansion | `code-select` (native select, enhanced) |
//! | `code` + other binding / large / unexpandable | `code-combo` (searchable, free entry unless required) |
//! | `Coding` / `CodeableConcept` + binding | `coding` / `concept` picker on the row, children collapsed |
//! | repeating coded element + binding | `multi` (chips + checkbox list) on the collection row |
//! | `boolean` | `switch` |
//! | `integer` / `positiveInt` / `unsignedInt` / `integer64` | `integer` with type + profile bounds |
//! | `decimal` | `decimal` (precision kept), profile bounds |
//! | `date` / `dateTime` / `instant` / `time` | text (partial dates allowed) + native picker |
//! | `uri` / `url` / `canonical` / `oid` / `uuid` | format-checked text; canonical gets a picker |
//! | `markdown` | `textarea` |
//! | `Quantity` and its profiles | value + UCUM unit combobox |
//! | `Reference` | resource picker over the allowed target types |
//! | `Identifier` | `system` gets known-system suggestions |
//! | `Period` / `Range` | low ≤ high checked live |

use std::sync::Arc;

use helios_fhir_validator::{FhirSchema, SchemaResolver, Step, editor};
use serde_json::Value;

use crate::editor_json::{self, Lexemes};

/// The most options a required binding may have and still render as a plain
/// select; more than that gets the searchable combobox.
const SELECT_LIMIT: usize = 40;
/// The most embedded options shipped to the browser for client-side search;
/// a larger value set is searched through the terminology service instead.
const EMBED_LIMIT: usize = 800;

/// FHIR `integer` is a signed 32-bit value.
const INT_MIN: i64 = -2_147_483_648;
const INT_MAX: i64 = 2_147_483_647;

/// One code of a value set, as the pickers show and store it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeOption {
    #[serde(rename = "s")]
    pub system: String,
    #[serde(rename = "c")]
    pub code: String,
    #[serde(rename = "d")]
    pub display: String,
}

/// One chip of a multi-select: an existing item of the array.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Chip {
    pub index: usize,
    pub system: String,
    pub code: String,
    pub label: String,
}

/// What a row renders in place of its plain text box.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Control {
    /// The control kind; see the module table.
    pub kind: &'static str,
    /// The FHIR type the control edits (`positiveInt`, `CodeableConcept` ...).
    pub fhir_type: String,
    /// Inclusive lower / upper numeric bound, `""` when unbounded.
    pub min: String,
    pub max: String,
    /// Whether the bound itself is excluded (`value > 0`).
    pub min_exclusive: bool,
    pub max_exclusive: bool,
    /// Most characters a string may hold, 0 when unlimited.
    pub max_length: u64,
    /// Binding strength (`required` ...), `""` when unbound.
    pub strength: String,
    /// The bound ValueSet canonical, version stripped.
    pub vs_url: String,
    /// The embedded expansion, when the value set is a core one.
    pub options: Vec<CodeOption>,
    /// `options` as JSON for the browser (`[]` when none).
    pub options_json: String,
    /// The current value's system / code / display (coded controls).
    pub system: String,
    pub code: String,
    pub display: String,
    /// The CodeableConcept's `text` (concept controls).
    pub text: String,
    /// Quantity: value text (precision kept), unit, comparator.
    pub value: String,
    pub unit: String,
    /// Reference: allowed target resource types; `[]` means any.
    pub targets: Vec<String>,
    /// `targets` joined by commas, for the markup.
    pub targets_csv: String,
    /// Reference: the current `reference` and `display`.
    pub reference: String,
    /// Multi-select: the array's current items, in order.
    pub chips: Vec<Chip>,
    /// Multi-select: max items (0 = unbounded) and min items.
    pub max_items: u64,
    pub min_items: u64,
    /// What one multi-select item is (`code`, `Coding`, `CodeableConcept`).
    pub item_type: String,
    /// Suggested values (Identifier systems), rendered as a datalist.
    pub suggestions: Vec<String>,
}

impl Control {
    fn new(kind: &'static str, fhir_type: &str) -> Self {
        Self {
            kind,
            fhir_type: fhir_type.to_string(),
            options_json: "[]".to_string(),
            ..Self::default()
        }
    }

    /// The lower bound worth showing: the 32-bit limits of plain `integer`
    /// are a type fact, not a hint anyone needs.
    pub fn hint_min(&self) -> &str {
        if self.min == INT_MIN.to_string() {
            ""
        } else {
            &self.min
        }
    }

    /// The upper bound worth showing (see [`Self::hint_min`]).
    pub fn hint_max(&self) -> &str {
        if self.max == INT_MAX.to_string() {
            ""
        } else {
            &self.max
        }
    }

    /// Whether the control shows a numeric range hint.
    pub fn has_range(&self) -> bool {
        !self.hint_min().is_empty() || !self.hint_max().is_empty()
    }

    /// Whether the binding accepts only codes of the value set.
    pub fn closed(&self) -> bool {
        self.strength == "required"
    }

    /// Whether the coded control can list the whole value set from the
    /// embedded expansion (no terminology round trip needed).
    pub fn has_options(&self) -> bool {
        !self.options.is_empty()
    }

    /// Whether the multi-select may take another item.
    pub fn can_add_item(&self) -> bool {
        self.max_items == 0 || (self.chips.len() as u64) < self.max_items
    }
}

/// The FHIR primitive behind a schema type name: FHIRPath system types (on
/// `id`, `Extension.url` ...) map onto their FHIR counterparts.
pub fn primitive_name(type_name: &str) -> &str {
    match type_name {
        "http://hl7.org/fhirpath/System.String" | "System.String" => "string",
        "http://hl7.org/fhirpath/System.Boolean" | "System.Boolean" => "boolean",
        "http://hl7.org/fhirpath/System.Integer" | "System.Integer" => "integer",
        "http://hl7.org/fhirpath/System.Decimal" | "System.Decimal" => "decimal",
        "http://hl7.org/fhirpath/System.Date" | "System.Date" => "date",
        "http://hl7.org/fhirpath/System.DateTime" | "System.DateTime" => "dateTime",
        "http://hl7.org/fhirpath/System.Time" | "System.Time" => "time",
        other => other,
    }
}

/// Whether `type_name` is a Quantity or one of its constrained profiles.
pub fn is_quantity(type_name: &str) -> bool {
    matches!(
        type_name,
        "Quantity" | "SimpleQuantity" | "Age" | "Duration" | "Distance" | "Count" | "MoneyQuantity"
    )
}

/// Where the editor is, for one row.
pub struct Site<'a> {
    pub resolver: &'a dyn SchemaResolver,
    pub version: helios_fhir::FhirVersion,
    /// The schema key the walk starts from (the profile url, or the type).
    pub root: &'a str,
    pub document: &'a Value,
    pub lexemes: &'a Lexemes,
}

impl Site<'_> {
    fn schema(&self, path: &[Step]) -> Option<Arc<FhirSchema>> {
        editor::schema_at_in(self.resolver, self.root, Some(self.document), path)
    }
}

/// The control for a primitive row (`node` a JSON string/number/bool) or a
/// ghost row (`node` `None`) whose element is primitive.
pub fn primitive_control(
    site: &Site<'_>,
    path: &[Step],
    schema: &FhirSchema,
    node: Option<&Value>,
) -> Control {
    let type_name = primitive_name(schema.type_.as_deref().unwrap_or("string")).to_string();
    let mut control = match type_name.as_str() {
        "boolean" => Control::new("switch", &type_name),
        "integer" | "positiveInt" | "unsignedInt" | "integer64" => {
            let mut c = Control::new("integer", &type_name);
            let (low, high) = match type_name.as_str() {
                "positiveInt" => (Some(1), Some(INT_MAX)),
                "unsignedInt" => (Some(0), Some(INT_MAX)),
                "integer" => (Some(INT_MIN), Some(INT_MAX)),
                _ => (None, None),
            };
            c.min = low.map(|n| n.to_string()).unwrap_or_default();
            c.max = high.map(|n| n.to_string()).unwrap_or_default();
            c
        }
        "decimal" => Control::new("decimal", &type_name),
        "date" => Control::new("date", &type_name),
        "dateTime" => Control::new("datetime", &type_name),
        "instant" => Control::new("instant", &type_name),
        "time" => Control::new("time", &type_name),
        "uri" | "oid" | "uuid" => Control::new("uri", &type_name),
        "url" => Control::new("url", &type_name),
        "canonical" => {
            let mut c = Control::new("canonical", &type_name);
            c.targets = target_types(site.resolver, schema);
            c.targets_csv = c.targets.join(",");
            c
        }
        "markdown" => Control::new("textarea", &type_name),
        "code" if schema.binding.is_some() => Control::new("code-combo", &type_name),
        _ => Control::new("text", &type_name),
    };

    apply_bounds(site, path, schema, &mut control);
    control.max_length = schema.max_length.unwrap_or(0);

    if let Some(binding) = &schema.binding
        && type_name == "code"
    {
        bind(site, binding, &mut control);
        if control.closed() && !control.options.is_empty() && control.options.len() <= SELECT_LIMIT
        {
            control.kind = "code-select";
        }
        if let Some(Value::String(code)) = node {
            control.code = code.clone();
            control.display = control
                .options
                .iter()
                .find(|o| &o.code == code)
                .map(|o| o.display.clone())
                .unwrap_or_default();
        }
    }

    // An Identifier's system: suggest the systems this document and the
    // profile already use, then the well-known ones.
    if matches!(path.last(), Some(Step::Field(name)) if name == "system")
        && let Some((_, parent)) = path.split_last()
        && site
            .schema(parent)
            .and_then(|s| s.type_.clone())
            .is_some_and(|t| t == "Identifier")
    {
        control.suggestions = identifier_systems(site.document);
    }
    control
}

/// The control a complex row renders on its head, if any.
pub fn complex_control(
    site: &Site<'_>,
    path: &[Step],
    schema: &FhirSchema,
    node: Option<&Value>,
) -> Option<Control> {
    let type_name = schema.type_.clone().unwrap_or_default();
    let empty = Value::Object(Default::default());
    let object = node.unwrap_or(&empty);
    match type_name.as_str() {
        "Coding" | "CodeableConcept" => {
            let binding = schema.binding.as_ref()?;
            let kind = if type_name == "Coding" {
                "coding"
            } else {
                "concept"
            };
            let mut control = Control::new(kind, &type_name);
            bind(site, binding, &mut control);
            let coding = if type_name == "Coding" {
                Some(object)
            } else {
                object
                    .get("coding")
                    .and_then(Value::as_array)
                    .and_then(|c| c.first())
            };
            if let Some(coding) = coding {
                control.system = str_of(coding, "system");
                control.code = str_of(coding, "code");
                control.display = str_of(coding, "display");
                if control.display.is_empty() {
                    control.display = control
                        .options
                        .iter()
                        .find(|o| o.code == control.code && o.system == control.system)
                        .map(|o| o.display.clone())
                        .unwrap_or_default();
                }
            }
            control.text = str_of(object, "text");
            Some(control)
        }
        t if is_quantity(t) => {
            let mut control = Control::new("quantity", t);
            let mut value_path = path.to_vec();
            value_path.push(Step::Field("value".to_string()));
            if let Some(value_schema) = site.schema(&value_path) {
                apply_bounds(site, &value_path, &value_schema, &mut control);
            }
            // Quantity-level bounds (`minValueQuantity`) bound the value.
            numeric_bound(schema.min_value.as_ref(), &mut control.min, false);
            numeric_bound(schema.max_value.as_ref(), &mut control.max, true);
            invariant_bounds(schema, "value", &mut control);
            control.value = match object.get("value") {
                Some(Value::Number(n)) => {
                    editor_json::number_text(n, &editor::path_to_string(&value_path), site.lexemes)
                }
                Some(Value::String(s)) => s.clone(),
                _ => String::new(),
            };
            control.unit = str_of(object, "unit");
            control.code = str_of(object, "code");
            control.system = str_of(object, "system");
            Some(control)
        }
        "Reference" => {
            let mut control = Control::new("reference", "Reference");
            control.targets = target_types(site.resolver, schema);
            control.targets_csv = control.targets.join(",");
            control.reference = str_of(object, "reference");
            control.display = str_of(object, "display");
            Some(control)
        }
        _ => None,
    }
}

/// The multi-select for a repeating coded element, on its collection row.
/// `items` is the array as it stands (empty for a ghost row).
pub fn multi_control(site: &Site<'_>, schema: &FhirSchema, items: &[Value]) -> Option<Control> {
    if schema.array != Some(true) {
        return None;
    }
    let binding = schema.binding.as_ref()?;
    let item_type = primitive_name(schema.type_.as_deref()?).to_string();
    if !matches!(item_type.as_str(), "code" | "Coding" | "CodeableConcept") {
        return None;
    }
    let mut control = Control::new("multi", &item_type);
    control.item_type = item_type.clone();
    bind(site, binding, &mut control);
    control.max_items = schema.max.unwrap_or(0);
    control.min_items = schema.min.unwrap_or(0);
    control.chips = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let (system, code, display, text) = match item {
                Value::String(code) => (String::new(), code.clone(), String::new(), String::new()),
                other => {
                    let coding = if item_type == "Coding" {
                        Some(other)
                    } else {
                        other
                            .get("coding")
                            .and_then(Value::as_array)
                            .and_then(|c| c.first())
                    };
                    let (s, c, d) = coding
                        .map(|c| (str_of(c, "system"), str_of(c, "code"), str_of(c, "display")))
                        .unwrap_or_default();
                    (s, c, d, str_of(other, "text"))
                }
            };
            let known = control
                .options
                .iter()
                .find(|o| o.code == code && (system.is_empty() || o.system == system))
                .map(|o| o.display.clone())
                .unwrap_or_default();
            let label = [display, known, text, code.clone()]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_else(|| format!("[{index}]"));
            Chip {
                index,
                system,
                code,
                label,
            }
        })
        .collect();
    Some(control)
}

fn str_of(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// Fills the binding fields and, for a core value set, its embedded expansion.
fn bind(site: &Site<'_>, binding: &helios_fhir_validator::Binding, control: &mut Control) {
    control.strength = binding.strength.clone().unwrap_or_default();
    control.vs_url = binding
        .value_set
        .split('|')
        .next()
        .unwrap_or_default()
        .to_string();
    if let Some(codes) =
        helios_fhir_validator::core_terminology(site.version).expansion(&control.vs_url)
        && !codes.is_empty()
        && codes.len() <= EMBED_LIMIT
    {
        control.options = codes
            .into_iter()
            .map(|(system, code, display)| CodeOption {
                system,
                code,
                display,
            })
            .collect();
        control.options_json =
            serde_json::to_string(&control.options).unwrap_or_else(|_| "[]".to_string());
    }
}

/// The resource types a Reference/canonical may point at. Profile canonicals
/// resolve to the type they constrain; `Resource`/`Any` mean any.
pub fn target_types(resolver: &dyn SchemaResolver, schema: &FhirSchema) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for target in schema.refers.iter().flatten() {
        let name = resolver
            .resolve(target)
            .and_then(|s| s.type_.clone().or_else(|| s.name.clone()))
            .unwrap_or_else(|| target.rsplit('/').next().unwrap_or(target).to_string());
        if name == "Resource" || name == "Any" || name == "DomainResource" {
            return Vec::new();
        }
        if name.chars().next().is_some_and(char::is_uppercase) && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Tightens `control`'s numeric bounds by the element's `minValue[x]` /
/// `maxValue[x]` and by simple invariants on the element or its parent.
fn apply_bounds(site: &Site<'_>, path: &[Step], schema: &FhirSchema, control: &mut Control) {
    if !matches!(control.kind, "integer" | "decimal" | "quantity") {
        return;
    }
    numeric_bound(schema.min_value.as_ref(), &mut control.min, false);
    numeric_bound(schema.max_value.as_ref(), &mut control.max, true);
    invariant_bounds(schema, "$this", control);
    if let Some((Step::Field(name), parent)) = path.split_last()
        && let Some(parent_schema) = site.schema(parent)
    {
        invariant_bounds(&parent_schema, name, control);
    }
}

/// Applies a `minValue[x]`/`maxValue[x]` value (a number, or a Quantity's
/// `value`) onto a bound, keeping the tighter of the two.
fn numeric_bound(bound: Option<&Value>, current: &mut String, upper: bool) {
    let number = match bound {
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Object(q)) => q
            .get("value")
            .and_then(Value::as_number)
            .map(|n| n.to_string()),
        Some(Value::String(s)) if s.parse::<f64>().is_ok() => Some(s.clone()),
        _ => None,
    };
    if let Some(number) = number {
        tighten(current, &number, upper);
    }
}

fn tighten(current: &mut String, candidate: &str, upper: bool) {
    let (Ok(new), old) = (candidate.parse::<f64>(), current.parse::<f64>()) else {
        return;
    };
    let tighter = match old {
        Ok(old) if upper => new < old,
        Ok(old) => new > old,
        Err(_) => true,
    };
    if tighter {
        *current = candidate.to_string();
    }
}

/// Applies every error-severity invariant on `schema` that bounds `subject`
/// (`value` for a Quantity's own constraint, `$this` for the element's).
fn invariant_bounds(schema: &FhirSchema, subject: &str, control: &mut Control) {
    for constraint in schema.constraints.iter().flat_map(|c| c.values()) {
        if constraint.severity.as_deref().is_some_and(|s| s != "error") {
            continue;
        }
        for bound in parse_bound_invariant(&constraint.expression, subject) {
            let integer = control.kind == "integer";
            let (mut value, mut exclusive) = (bound.value.clone(), bound.exclusive);
            // `> 0` on an integer is `>= 1`.
            if integer
                && exclusive
                && let Ok(n) = value.parse::<i64>()
            {
                value = if bound.upper { n - 1 } else { n + 1 }.to_string();
                exclusive = false;
            }
            let before = if bound.upper {
                control.max.clone()
            } else {
                control.min.clone()
            };
            if bound.upper {
                tighten(&mut control.max, &value, true);
                if control.max != before {
                    control.max_exclusive = exclusive;
                }
            } else {
                tighten(&mut control.min, &value, false);
                if control.min != before {
                    control.min_exclusive = exclusive;
                }
            }
        }
    }
}

/// One bound read off an invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    pub value: String,
    pub upper: bool,
    pub exclusive: bool,
}

/// Reads the bounds a simple FHIRPath invariant puts on `subject`: a
/// conjunction of `subject OP number` comparisons (`>=`, `>`, `<=`, `<`, or
/// the mirrored `number OP subject`), optionally guarded by
/// `subject.exists() implies (...)` / `subject.empty() or (...)`. Anything
/// else — an `or`, a function call, another path — yields nothing: a
/// constraint not understood is left to the server, never half-applied.
pub fn parse_bound_invariant(expression: &str, subject: &str) -> Vec<Bound> {
    let mut text = expression.trim().to_string();
    for guard in [
        format!("{subject}.exists() implies"),
        format!("{subject}.empty() or"),
        format!("{subject}.hasValue() implies"),
    ] {
        if let Some(rest) = text.strip_prefix(&guard) {
            text = rest.trim().to_string();
        }
    }
    while text.starts_with('(') && text.ends_with(')') && balanced(&text[1..text.len() - 1]) {
        text = text[1..text.len() - 1].trim().to_string();
    }
    let mut bounds = Vec::new();
    for part in text.split(" and ") {
        let part = part
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        let Some(bound) = comparison(part, subject) else {
            return Vec::new();
        };
        bounds.push(bound);
    }
    bounds
}

fn balanced(text: &str) -> bool {
    let mut depth = 0i32;
    for ch in text.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn comparison(part: &str, subject: &str) -> Option<Bound> {
    for op in [">=", "<=", ">", "<"] {
        let Some((left, right)) = part.split_once(op) else {
            continue;
        };
        let (left, right) = (left.trim(), right.trim());
        let is_number = |s: &str| !s.is_empty() && s.parse::<f64>().is_ok();
        let (upper, exclusive, value) = if left == subject && is_number(right) {
            (op.starts_with('<'), op.len() == 1, right)
        } else if right == subject && is_number(left) {
            (op.starts_with('>'), op.len() == 1, left)
        } else {
            return None;
        };
        return Some(Bound {
            value: value.to_string(),
            upper,
            exclusive,
        });
    }
    None
}

/// Identifier systems worth suggesting: the ones already in the document,
/// then a short list of well-known ones.
fn identifier_systems(document: &Value) -> Vec<String> {
    fn walk(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let (Some(Value::String(system)), Some(_)) =
                    (map.get("system"), map.get("value"))
                    && !out.contains(system)
                    && !map.contains_key("unit")
                {
                    out.push(system.clone());
                }
                map.values().for_each(|v| walk(v, out));
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(document, &mut out);
    for known in KNOWN_IDENTIFIER_SYSTEMS {
        if !out.iter().any(|s| s == known) {
            out.push((*known).to_string());
        }
    }
    out
}

/// Well-known identifier systems offered on any Identifier.system.
const KNOWN_IDENTIFIER_SYSTEMS: &[&str] = &[
    "http://hl7.org/fhir/sid/us-npi",
    "http://hl7.org/fhir/sid/us-ssn",
    "http://hl7.org/fhir/sid/us-medicare",
    "http://hl7.org/fhir/sid/passport-USA",
    "http://www.moi.gov.tw",
    "http://www.nhi.gov.tw",
    "urn:ietf:rfc:3986",
    "urn:oid:2.16.840.1.113883.4.1",
];

/// A low ≤ high violation on a Period or Range, as an i18n key, when both
/// ends are present and comparable.
pub fn compound_issue(type_name: &str, node: &Value) -> Option<&'static str> {
    match type_name {
        "Period" => {
            let start = node.get("start")?.as_str()?;
            let end = node.get("end")?.as_str()?;
            (compare_instants(start, end)? == std::cmp::Ordering::Greater)
                .then_some("editor-check-period")
        }
        "Range" => {
            let low = node.get("low")?;
            let high = node.get("high")?;
            let unit = |q: &Value| {
                q.get("code")
                    .or_else(|| q.get("unit"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            if unit(low).is_some() && unit(high).is_some() && unit(low) != unit(high) {
                return None;
            }
            let (low, high) = (low.get("value")?.as_f64()?, high.get("value")?.as_f64()?);
            (low > high).then_some("editor-check-range")
        }
        _ => None,
    }
}

/// Compares two FHIR date/dateTime strings when FHIRPath would: same
/// precision. A timezone on both full date-times is normalized to UTC; a
/// precision mismatch (or a time zone on only one side) is not judged.
pub fn compare_instants(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    fn split(s: &str) -> (&str, Option<i64>) {
        if let Some(t) = s.find('T') {
            let (date_time, rest) = s.split_at(t);
            let _ = date_time;
            if let Some(stripped) = rest.strip_suffix('Z') {
                return (&s[..t + stripped.len()], Some(0));
            }
            if let Some(pos) = rest.rfind(['+', '-'])
                && pos > 0
            {
                let offset = &rest[pos..];
                let sign = if offset.starts_with('-') { -1 } else { 1 };
                let mut parts = offset[1..].split(':');
                let h: i64 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
                let m: i64 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
                return (&s[..t + pos], Some(sign * (h * 60 + m)));
            }
        }
        (s, None)
    }
    fn minutes(local: &str, offset: i64) -> Option<(i64, String)> {
        // Days since an epoch good enough for ordering, plus the seconds tail.
        let (date, time) = local.split_once('T')?;
        let mut d = date.split('-');
        let (y, mo, da): (i64, i64, i64) = (
            d.next()?.parse().ok()?,
            d.next()?.parse().ok()?,
            d.next()?.parse().ok()?,
        );
        let mut t = time.split(':');
        let (h, mi): (i64, i64) = (t.next()?.parse().ok()?, t.next()?.parse().ok()?);
        let secs = t.next().unwrap_or("00").to_string();
        let (yy, mm) = if mo <= 2 {
            (y - 1, mo + 9)
        } else {
            (y, mo - 3)
        };
        let days = 365 * yy + yy / 4 - yy / 100 + yy / 400 + (153 * mm + 2) / 5 + da;
        Some((days * 1440 + h * 60 + mi - offset, secs))
    }
    let (la, za) = split(a);
    let (lb, zb) = split(b);
    if la.len() != lb.len() {
        return None;
    }
    match (za, zb) {
        (Some(oa), Some(ob)) => {
            let (ma, sa) = minutes(la, oa)?;
            let (mb, sb) = minutes(lb, ob)?;
            Some(ma.cmp(&mb).then_with(|| {
                sa.parse::<f64>()
                    .unwrap_or(0.0)
                    .partial_cmp(&sb.parse::<f64>().unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            }))
        }
        (None, None) => Some(la.cmp(lb)),
        _ => None,
    }
}

/// `min..max` of an element as FHIR writes it (`0..1`, `1..*`).
pub fn cardinality(schema: &FhirSchema, required: bool) -> String {
    let min = if required {
        schema.min.unwrap_or(1).max(1)
    } else {
        schema.min.unwrap_or(0)
    };
    let max = if schema.array == Some(true) {
        schema
            .max
            .map(|m| m.to_string())
            .unwrap_or_else(|| "*".to_string())
    } else {
        "1".to_string()
    };
    format!("{min}..{max}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_fhir::FhirVersion;
    use serde_json::json;

    fn core() -> Arc<helios_fhir_validator::SchemaRegistry> {
        helios_fhir_validator::packs::core_registry(FhirVersion::R4)
    }

    fn site<'a>(
        registry: &'a Arc<helios_fhir_validator::SchemaRegistry>,
        root: &'a str,
        document: &'a Value,
        lexemes: &'a Lexemes,
    ) -> Site<'a> {
        Site {
            resolver: registry.as_ref(),
            version: FhirVersion::R4,
            root,
            document,
            lexemes,
        }
    }

    fn control_at(root: &str, document: &Value, path: &str) -> Control {
        let registry = core();
        let lexemes = Lexemes::default();
        let site = site(&registry, root, document, &lexemes);
        let path = editor::path_from_string(path);
        let schema = site.schema(&path).expect("schema");
        let node = editor::node_at(document, &path);
        match node {
            Some(Value::Object(_)) => {
                complex_control(&site, &path, &schema, node).expect("complex")
            }
            Some(Value::Array(items)) => multi_control(&site, &schema, items).expect("multi"),
            _ => primitive_control(&site, &path, &schema, node),
        }
    }

    #[test]
    fn a_required_code_binding_becomes_a_select_with_the_core_expansion() {
        let doc = json!({"resourceType": "Patient", "gender": "female"});
        let control = control_at("Patient", &doc, "gender");
        assert_eq!(control.kind, "code-select");
        assert_eq!(control.strength, "required");
        assert_eq!(
            control.vs_url,
            "http://hl7.org/fhir/ValueSet/administrative-gender"
        );
        let codes: Vec<&str> = control.options.iter().map(|o| o.code.as_str()).collect();
        assert_eq!(codes, ["female", "male", "other", "unknown"]);
        assert_eq!(control.display, "Female");
    }

    #[test]
    fn a_bound_codeable_concept_gets_a_picker_and_reads_the_current_coding() {
        let doc = json!({"resourceType": "Observation", "status": "final",
            "code": {"text": "x"},
            "category": [{"coding": [{"system": "http://terminology.hl7.org/CodeSystem/observation-category", "code": "vital-signs"}]}],
            "interpretation": [{"coding": [{"system": "http://terminology.hl7.org/CodeSystem/v3-ObservationInterpretation", "code": "H", "display": "High"}]}]});
        let control = control_at("Observation", &doc, "interpretation.0");
        assert_eq!(control.kind, "concept");
        assert_eq!(control.strength, "extensible");
        assert_eq!(control.code, "H");
        assert_eq!(control.display, "High");
        // The repeating, bound category is a multi-select on its collection row.
        let multi = control_at("Observation", &doc, "category");
        assert_eq!(multi.kind, "multi");
        assert_eq!(multi.item_type, "CodeableConcept");
        assert_eq!(multi.chips.len(), 1);
        assert_eq!(multi.chips[0].code, "vital-signs");
        assert_eq!(multi.chips[0].label, "Vital Signs");
        assert!(multi.can_add_item());
    }

    #[test]
    fn numeric_types_carry_their_type_limits() {
        let doc = json!({"resourceType": "Questionnaire", "status": "draft",
            "item": [{"linkId": "1", "type": "string", "maxLength": 5}]});
        let max_length = control_at("Questionnaire", &doc, "item.0.maxLength");
        assert_eq!(max_length.kind, "integer");
        assert_eq!(max_length.fhir_type, "integer");
        assert_eq!(max_length.min, INT_MIN.to_string());

        let doc = json!({"resourceType": "Observation", "status": "final", "code": {"text": "x"},
            "referenceRange": [{"low": {"value": 1}}], "valueInteger": 3});
        assert_eq!(
            control_at("Observation", &doc, "valueInteger").kind,
            "integer"
        );

        let doc = json!({"resourceType": "Patient", "multipleBirthInteger": 2});
        assert_eq!(
            control_at("Patient", &doc, "multipleBirthInteger").kind,
            "integer"
        );

        let doc = json!({"resourceType": "ImmunizationRecommendation", "patient": {"reference": "Patient/1"}, "date": "2024",
            "recommendation": [{"forecastStatus": {"text": "x"}, "doseNumberPositiveInt": 1}]});
        let positive = control_at(
            "ImmunizationRecommendation",
            &doc,
            "recommendation.0.doseNumberPositiveInt",
        );
        assert_eq!(
            (positive.min.as_str(), positive.max.as_str()),
            ("1", "2147483647")
        );
    }

    #[test]
    fn primitive_type_controls() {
        let doc = json!({"resourceType": "Patient", "active": true, "birthDate": "1970",
            "deceasedDateTime": "2020-01-01T10:00:00+08:00", "photo": [{"url": "http://x"}]});
        assert_eq!(control_at("Patient", &doc, "active").kind, "switch");
        assert_eq!(control_at("Patient", &doc, "birthDate").kind, "date");
        assert_eq!(
            control_at("Patient", &doc, "deceasedDateTime").kind,
            "datetime"
        );
        assert_eq!(control_at("Patient", &doc, "photo.0.url").kind, "url");
        let doc = json!({"resourceType": "Questionnaire", "status": "draft", "description": "**x**",
            "derivedFrom": ["http://x"], "url": "http://y"});
        assert_eq!(
            control_at("Questionnaire", &doc, "description").kind,
            "textarea"
        );
        let canonical = control_at("Questionnaire", &doc, "derivedFrom.0");
        assert_eq!(canonical.kind, "canonical");
        assert_eq!(canonical.targets, ["Questionnaire"]);
        assert_eq!(control_at("Questionnaire", &doc, "url").kind, "uri");
    }

    #[test]
    fn quantity_reference_and_identifier_controls() {
        let text = r#"{"resourceType":"Observation","status":"final","code":{"text":"x"},
            "subject":{"reference":"Patient/1","display":"Ann"},
            "valueQuantity":{"value":1.50,"unit":"mg","system":"http://unitsofmeasure.org","code":"mg"},
            "identifier":[{"system":"http://example.org/mrn","value":"1"}]}"#;
        let (doc, lexemes) = editor_json::parse(text).unwrap();
        let registry = core();
        let site = site(&registry, "Observation", &doc, &lexemes);
        let path = editor::path_from_string("valueQuantity");
        let schema = site.schema(&path).unwrap();
        let q = complex_control(&site, &path, &schema, editor::node_at(&doc, &path)).unwrap();
        assert_eq!(q.kind, "quantity");
        assert_eq!(q.value, "1.50", "the typed precision is shown");
        assert_eq!((q.unit.as_str(), q.code.as_str()), ("mg", "mg"));

        let path = editor::path_from_string("subject");
        let schema = site.schema(&path).unwrap();
        let r = complex_control(&site, &path, &schema, editor::node_at(&doc, &path)).unwrap();
        assert_eq!(r.kind, "reference");
        assert!(r.targets.contains(&"Patient".to_string()));
        assert_eq!(r.reference, "Patient/1");

        let path = editor::path_from_string("identifier.0.system");
        let schema = site.schema(&path).unwrap();
        let s = primitive_control(&site, &path, &schema, editor::node_at(&doc, &path));
        assert_eq!(s.suggestions[0], "http://example.org/mrn");
        assert!(
            s.suggestions
                .iter()
                .any(|x| x == "http://hl7.org/fhir/sid/us-npi")
        );
    }

    #[test]
    fn profile_min_max_value_and_max_length_tighten_the_bounds() {
        let mut profiles = helios_fhir_validator::SchemaRegistry::new();
        profiles.insert(
            serde_json::from_value(json!({
                "url": "http://example.org/StructureDefinition/scored-obs",
                "base": "http://hl7.org/fhir/StructureDefinition/Observation",
                "derivation": "constraint", "type": "Observation", "kind": "resource",
                "elements": {
                    "valueInteger": {"minValue": 1, "maxValue": 100},
                    "valueString": {"maxLength": 20},
                    "valueQuantity": {"constraints": {"score-1": {
                        "expression": "value.exists() implies (value >= 0 and value <= 10)",
                        "severity": "error", "human": "0..10"}}}
                }
            }))
            .unwrap(),
        );
        let resolver = helios_fhir_validator::CompositeResolver::new(vec![
            Arc::new(profiles) as Arc<dyn SchemaResolver>,
            core() as Arc<dyn SchemaResolver>,
        ]);
        let doc = json!({"resourceType": "Observation", "valueInteger": 5});
        let lexemes = Lexemes::default();
        let site = Site {
            resolver: &resolver,
            version: FhirVersion::R4,
            root: "http://example.org/StructureDefinition/scored-obs",
            document: &doc,
            lexemes: &lexemes,
        };
        let path = editor::path_from_string("valueInteger");
        let schema = site.schema(&path).unwrap();
        let c = primitive_control(&site, &path, &schema, editor::node_at(&doc, &path));
        assert_eq!(
            (c.kind, c.min.as_str(), c.max.as_str()),
            ("integer", "1", "100")
        );

        let path = editor::path_from_string("valueString");
        let schema = site.schema(&path).unwrap();
        assert_eq!(
            primitive_control(&site, &path, &schema, None).max_length,
            20
        );

        let path = editor::path_from_string("valueQuantity");
        let schema = site.schema(&path).unwrap();
        let q = complex_control(&site, &path, &schema, None).unwrap();
        assert_eq!((q.min.as_str(), q.max.as_str()), ("0", "10"));
    }

    #[test]
    fn bound_invariants_are_read_only_when_simple() {
        let b = parse_bound_invariant("value >= 1 and value <= 100", "value");
        assert_eq!(b.len(), 2);
        assert_eq!(
            b[0],
            Bound {
                value: "1".into(),
                upper: false,
                exclusive: false
            }
        );
        assert_eq!(
            b[1],
            Bound {
                value: "100".into(),
                upper: true,
                exclusive: false
            }
        );
        let b = parse_bound_invariant("$this > 0", "$this");
        assert_eq!(
            b,
            vec![Bound {
                value: "0".into(),
                upper: false,
                exclusive: true
            }]
        );
        let b = parse_bound_invariant("100 >= value", "value");
        assert_eq!(
            b,
            vec![Bound {
                value: "100".into(),
                upper: true,
                exclusive: false
            }]
        );
        assert!(parse_bound_invariant("value >= 1 or value <= 3", "value").is_empty());
        assert!(parse_bound_invariant("value.count() >= 1", "value").is_empty());
        assert!(
            parse_bound_invariant("low.empty() or high.empty() or (low <= high)", "value")
                .is_empty()
        );
        assert!(parse_bound_invariant("code.empty() or system.exists()", "value").is_empty());
    }

    #[test]
    fn period_and_range_order_is_checked_when_comparable() {
        assert_eq!(
            compound_issue(
                "Period",
                &json!({"start": "2024-05-02", "end": "2024-05-01"})
            ),
            Some("editor-check-period")
        );
        assert_eq!(
            compound_issue("Period", &json!({"start": "2024", "end": "2024-05-01"})),
            None
        );
        assert_eq!(
            compound_issue(
                "Period",
                &json!({"start": "2024-05-01T10:00:00+08:00", "end": "2024-05-01T03:00:00Z"})
            ),
            None,
            "03:00Z is 11:00+08:00 — later"
        );
        assert_eq!(
            compound_issue(
                "Period",
                &json!({"start": "2024-05-01T10:00:00Z", "end": "2024-05-01T10:00:00+08:00"})
            ),
            Some("editor-check-period")
        );
        assert_eq!(
            compound_issue("Range", &json!({"low": {"value": 5}, "high": {"value": 2}})),
            Some("editor-check-range")
        );
        assert_eq!(
            compound_issue(
                "Range",
                &json!({"low": {"value": 5, "code": "kg"}, "high": {"value": 2, "code": "g"}})
            ),
            None
        );
    }

    #[test]
    fn cardinality_text() {
        let s: FhirSchema = serde_json::from_value(json!({"array": true})).unwrap();
        assert_eq!(cardinality(&s, false), "0..*");
        assert_eq!(cardinality(&s, true), "1..*");
        let s: FhirSchema = serde_json::from_value(json!({})).unwrap();
        assert_eq!(cardinality(&s, true), "1..1");
    }
}
