//! ELM expressions as readable text and as a logic tree.
//!
//! The tree keeps what a reader reasons about — And/Or/Not, Exists,
//! If/Case, queries (source / where / return), unions — as nested groups,
//! and folds everything else (comparisons, interval operators, function
//! calls) into one leaf whose label is the original CQL text when the ELM
//! carries locators, else a rendering of the ELM. Conversion wrappers the
//! translator inserts (`FHIRHelpers.ToConcept`, `ToDateTime`, `ToList`, …)
//! are unwrapped, so a leaf reads like the CQL its author wrote.

use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};

use serde::Serialize;
use serde_json::Value;

use super::source::truncate;

/// Graph node id of a local `define` or function.
pub(crate) fn define_id(name: &str) -> String {
    format!("d:{name}")
}

/// Graph node id of a definition in an included library (by alias).
pub(crate) fn external_id(library: &str, name: &str) -> String {
    format!("x:{library}.{name}")
}

/// A parsed ELM `locator` (`"12:3-14:20"`), 1-based, end inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Locator {
    pub(crate) start_line: u32,
    pub(crate) start_col: u32,
    pub(crate) end_line: u32,
    pub(crate) end_col: u32,
}

/// The `locator` of an ELM node, when present and well formed.
pub(crate) fn locator(node: &Value) -> Option<Locator> {
    let text = node.get("locator")?.as_str()?;
    let (a, b) = text.split_once('-').unwrap_or((text, text));
    let parse = |p: &str| -> Option<(u32, u32)> {
        let (l, c) = p.trim().split_once(':')?;
        Some((l.parse().ok()?, c.parse().ok()?))
    };
    let (start_line, start_col) = parse(a)?;
    let (end_line, end_col) = parse(b)?;
    (start_line > 0 && end_line >= start_line).then_some(Locator {
        start_line,
        start_col,
        end_line,
        end_col,
    })
}

/// The `type` of an ELM node (`""` when absent).
pub(crate) fn kind(node: &Value) -> &str {
    node.get("type").and_then(Value::as_str).unwrap_or("")
}

/// The operands of a node: `operand` as an array or a single object.
pub(crate) fn operands(node: &Value) -> Vec<&Value> {
    match node.get("operand") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        _ => Vec::new(),
    }
}

/// The data type name of a qualified ELM type (`{http://hl7.org/fhir}Observation`).
pub(crate) fn short_type(qualified: &str) -> &str {
    qualified.rsplit('}').next().unwrap_or(qualified)
}

/// FHIRHelpers functions that only convert a FHIR element to a CQL value.
const HELPER_CONVERSIONS: &[&str] = &[
    "ToBoolean",
    "ToCode",
    "ToConcept",
    "ToDate",
    "ToDateTime",
    "ToDecimal",
    "ToInteger",
    "ToInterval",
    "ToQuantity",
    "ToRatio",
    "ToString",
    "ToTime",
    "ToValue",
    "ToCalendarUnit",
];

/// System conversions the translator inserts implicitly.
const SYSTEM_CONVERSIONS: &[&str] = &[
    "ToBoolean",
    "ToConcept",
    "ToDate",
    "ToDateTime",
    "ToDecimal",
    "ToInteger",
    "ToList",
    "ToLong",
    "ToQuantity",
    "ToString",
    "ToTime",
    "ToChars",
];

/// What the renderers know about the library being read.
pub(crate) struct Ctx<'a> {
    /// The CQL source lines, when the source is available and the ELM
    /// locators refer to it.
    pub(crate) source: Option<Vec<&'a str>>,
    /// Include aliases that name FHIRHelpers.
    pub(crate) helpers: HashSet<String>,
    /// Names of the library's own expression and function definitions.
    pub(crate) locals: HashSet<String>,
    budget: Cell<usize>,
}

impl<'a> Ctx<'a> {
    pub(crate) fn new(
        source: Option<&'a str>,
        helpers: HashSet<String>,
        locals: HashSet<String>,
    ) -> Self {
        Self {
            source: source.map(|s| s.lines().collect()),
            helpers,
            locals,
            budget: Cell::new(0),
        }
    }

    fn is_helper(&self, library: Option<&str>) -> bool {
        library.is_some_and(|l| self.helpers.contains(l))
    }

    /// The source text a locator spans, whitespace collapsed.
    pub(crate) fn snippet(&self, loc: Locator) -> Option<String> {
        let lines = self.source.as_ref()?;
        let mut out = String::new();
        for n in loc.start_line..=loc.end_line {
            let line = lines.get(n as usize - 1)?;
            let chars: Vec<char> = line.chars().collect();
            let from = if n == loc.start_line {
                (loc.start_col as usize).saturating_sub(1)
            } else {
                0
            };
            let to = if n == loc.end_line {
                (loc.end_col as usize).min(chars.len())
            } else {
                chars.len()
            };
            if from < to {
                out.push(' ');
                out.extend(&chars[from..to]);
            }
        }
        let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
        (!collapsed.is_empty()).then_some(collapsed)
    }

    /// Strips conversion wrappers from `node`.
    pub(crate) fn unwrap<'v>(&self, mut node: &'v Value) -> &'v Value {
        for _ in 0..16 {
            let k = kind(node);
            let ops = operands(node);
            let next = match k {
                "FunctionRef"
                    if ops.len() == 1
                        && self.is_helper(node.get("libraryName").and_then(Value::as_str))
                        && node
                            .get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|n| HELPER_CONVERSIONS.contains(&n)) =>
                {
                    ops[0]
                }
                k if SYSTEM_CONVERSIONS.contains(&k) && ops.len() == 1 => ops[0],
                "As" if node.get("strict").and_then(Value::as_bool) != Some(true) => {
                    match ops.first() {
                        Some(o) => o,
                        None => break,
                    }
                }
                _ => break,
            };
            node = next;
        }
        node
    }
}

// ---------------------------------------------------------------- text

fn quoted(name: &str) -> String {
    if !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
    {
        name.to_string()
    } else {
        format!("\"{}\"", name.replace('"', "\\\""))
    }
}

fn named(node: &Value) -> String {
    let name = node.get("name").and_then(Value::as_str).unwrap_or("?");
    match node.get("libraryName").and_then(Value::as_str) {
        Some(lib) => format!("{lib}.{}", quoted(name)),
        None => quoted(name),
    }
}

fn binary_symbol(k: &str) -> Option<&'static str> {
    Some(match k {
        "Equal" => "=",
        "Equivalent" => "~",
        "NotEqual" => "!=",
        "Less" => "<",
        "Greater" => ">",
        "LessOrEqual" => "<=",
        "GreaterOrEqual" => ">=",
        "Add" => "+",
        "Subtract" => "-",
        "Multiply" => "*",
        "Divide" => "/",
        "TruncatedDivide" => "div",
        "Modulo" => "mod",
        "Power" => "^",
        "Concatenate" => "+",
        "And" => "and",
        "Or" => "or",
        "Xor" => "xor",
        "Implies" => "implies",
        "In" => "in",
        "Contains" => "contains",
        "Includes" => "includes",
        "IncludedIn" => "included in",
        "ProperIncludes" => "properly includes",
        "ProperIncludedIn" => "properly included in",
        "ProperIn" => "properly in",
        "ProperContains" => "properly contains",
        "Overlaps" => "overlaps",
        "OverlapsBefore" => "overlaps before",
        "OverlapsAfter" => "overlaps after",
        "Meets" => "meets",
        "MeetsBefore" => "meets before",
        "MeetsAfter" => "meets after",
        "Starts" => "starts",
        "Ends" => "ends",
        "Before" => "before",
        "After" => "after",
        "SameAs" => "same as",
        "SameOrBefore" => "same or before",
        "SameOrAfter" => "same or after",
        "Union" => "union",
        "Intersect" => "intersect",
        "Except" => "except",
        "InValueSet" => "in",
        "AnyInValueSet" => "in",
        "InCodeSystem" => "in",
        "AnyInCodeSystem" => "in",
        "Subsumes" => "subsumes",
        "SubsumedBy" => "subsumed by",
        _ => return None,
    })
}

fn precision(node: &Value) -> Option<String> {
    node.get("precision")
        .and_then(Value::as_str)
        .map(|p| p.to_ascii_lowercase())
}

const MAX_TEXT: usize = 400;

impl Ctx<'_> {
    /// `node` rendered as CQL-like text (at most a few hundred characters).
    pub(crate) fn text(&self, node: &Value) -> String {
        truncate(&self.text_inner(node, 0), MAX_TEXT)
    }

    fn list_text(&self, items: &[Value], depth: usize) -> String {
        let parts: Vec<String> = items
            .iter()
            .take(12)
            .map(|v| self.text_inner(v, depth + 1))
            .collect();
        let more = if items.len() > 12 { ", …" } else { "" };
        format!("{{ {}{more} }}", parts.join(", "))
    }

    fn text_inner(&self, node: &Value, depth: usize) -> String {
        if depth > 24 {
            return "…".into();
        }
        let node = self.unwrap(node);
        let t = |v: &Value| self.text_inner(v, depth + 1);
        let field = |key: &str| node.get(key).map(t).unwrap_or_default();
        let k = kind(node);
        let ops = operands(node);
        if let Some(sym) = binary_symbol(k) {
            let mut parts: Vec<String> = ops.iter().map(|o| t(o)).collect();
            if matches!(k, "InValueSet" | "AnyInValueSet") {
                parts = vec![
                    either(field("code"), field("codes")),
                    named_ref(node.get("valueset")),
                ];
                if parts[0].is_empty() {
                    parts[0] = ops.first().map(|o| t(o)).unwrap_or_default();
                }
            } else if matches!(k, "InCodeSystem" | "AnyInCodeSystem") {
                parts = vec![
                    either(field("code"), field("codes")),
                    named_ref(node.get("codesystem")),
                ];
            }
            let sym = match precision(node) {
                Some(p)
                    if matches!(
                        k,
                        "Before" | "After" | "SameOrBefore" | "SameOrAfter" | "SameAs"
                    ) =>
                {
                    format!("{sym} {p} of")
                }
                Some(p) => format!("{sym} {p}"),
                None => sym.to_string(),
            };
            return match parts.len() {
                0 => k.to_string(),
                1 => format!("{sym} {}", parts[0]),
                _ => parts.join(&format!(" {sym} ")),
            };
        }
        match k {
            "Literal" => {
                let v = node.get("value").and_then(Value::as_str).unwrap_or("");
                let vt = node.get("valueType").and_then(Value::as_str).unwrap_or("");
                if vt.ends_with("String") {
                    format!("'{}'", v.replace('\'', "\\'"))
                } else {
                    v.to_string()
                }
            }
            "Null" => "null".into(),
            "Quantity" => {
                let value = node
                    .get("value")
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                match node.get("unit").and_then(Value::as_str) {
                    Some(u) if !u.is_empty() && u != "1" => format!("{value} {u}"),
                    _ => value,
                }
            }
            "Ratio" => format!("{}:{}", field("numerator"), field("denominator")),
            "ExpressionRef" | "ParameterRef" | "ValueSetRef" | "CodeSystemRef" | "CodeRef"
            | "ConceptRef" => named(node),
            "AliasRef" | "QueryLetRef" | "OperandRef" | "IdentifierRef" => node
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string(),
            "Property" => {
                let path = node.get("path").and_then(Value::as_str).unwrap_or("?");
                if let Some(scope) = node.get("scope").and_then(Value::as_str) {
                    format!("{scope}.{path}")
                } else if let Some(src) = node.get("source") {
                    format!("{}.{path}", t(src))
                } else {
                    path.to_string()
                }
            }
            "FunctionRef" => {
                let args: Vec<String> = ops.iter().map(|o| t(o)).collect();
                format!("{}({})", named(node), args.join(", "))
            }
            "Not" => format!("not ({})", ops.first().map(|o| t(o)).unwrap_or_default()),
            "Exists" => format!("exists {}", ops.first().map(|o| t(o)).unwrap_or_default()),
            "IsNull" => format!("{} is null", ops.first().map(|o| t(o)).unwrap_or_default()),
            "IsTrue" => format!("{} is true", ops.first().map(|o| t(o)).unwrap_or_default()),
            "IsFalse" => format!("{} is false", ops.first().map(|o| t(o)).unwrap_or_default()),
            "Negate" => format!("-{}", ops.first().map(|o| t(o)).unwrap_or_default()),
            "Start" => format!("start of {}", ops.first().map(|o| t(o)).unwrap_or_default()),
            "End" => format!("end of {}", ops.first().map(|o| t(o)).unwrap_or_default()),
            "Width" => format!("width of {}", ops.first().map(|o| t(o)).unwrap_or_default()),
            "PointFrom" => format!(
                "point from {}",
                ops.first().map(|o| t(o)).unwrap_or_default()
            ),
            "Is" => {
                let ty = node
                    .get("isType")
                    .and_then(Value::as_str)
                    .map(short_type)
                    .unwrap_or("?");
                format!("{} is {ty}", ops.first().map(|o| t(o)).unwrap_or_default())
            }
            "As" => {
                let ty = node
                    .get("asType")
                    .and_then(Value::as_str)
                    .map(short_type)
                    .unwrap_or("?");
                format!("{} as {ty}", ops.first().map(|o| t(o)).unwrap_or_default())
            }
            "Interval" => {
                let open = if node.get("lowClosed").and_then(Value::as_bool) == Some(false) {
                    "("
                } else {
                    "["
                };
                let close = if node.get("highClosed").and_then(Value::as_bool) == Some(false) {
                    ")"
                } else {
                    "]"
                };
                format!("Interval{open}{}, {}{close}", field("low"), field("high"))
            }
            "List" => node
                .get("element")
                .and_then(Value::as_array)
                .map(|e| self.list_text(e, depth))
                .unwrap_or_else(|| "{ }".into()),
            "Tuple" | "Instance" => {
                let elements = node.get("element").and_then(Value::as_array);
                let body: Vec<String> = elements
                    .into_iter()
                    .flatten()
                    .take(8)
                    .map(|e| {
                        format!(
                            "{}: {}",
                            e.get("name").and_then(Value::as_str).unwrap_or("?"),
                            e.get("value").map(t).unwrap_or_default()
                        )
                    })
                    .collect();
                let ty = node
                    .get("classType")
                    .and_then(Value::as_str)
                    .map(short_type)
                    .unwrap_or("Tuple");
                format!("{ty} {{ {} }}", body.join(", "))
            }
            "Code" => format!(
                "Code '{}'",
                node.get("code").and_then(Value::as_str).unwrap_or("?")
            ),
            "If" => format!(
                "if {} then {} else {}",
                field("condition"),
                field("then"),
                field("else")
            ),
            "Case" => {
                let items = node
                    .get("caseItem")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .map(|i| {
                                format!(
                                    "when {} then {}",
                                    i.get("when").map(t).unwrap_or_default(),
                                    i.get("then").map(t).unwrap_or_default()
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                format!("case {items} else {} end", field("else"))
            }
            "Retrieve" => self.retrieve_label(node),
            "Query" => {
                let sources = query_sources(node)
                    .iter()
                    .map(|s| {
                        format!(
                            "{} {}",
                            s.get("expression").map(t).unwrap_or_default(),
                            s.get("alias").and_then(Value::as_str).unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let mut s = sources;
                if let Some(w) = node.get("where") {
                    s.push_str(&format!(" where {}", t(w)));
                }
                if let Some(r) = node.get("return").and_then(|r| r.get("expression")) {
                    s.push_str(&format!(" return {}", t(r)));
                }
                s
            }
            "Today" => "Today()".into(),
            "Now" => "Now()".into(),
            "Date" | "DateTime" | "Time" => {
                let parts: Vec<String> = [
                    "year",
                    "month",
                    "day",
                    "hour",
                    "minute",
                    "second",
                    "millisecond",
                ]
                .iter()
                .filter_map(|p| node.get(*p).map(t))
                .collect();
                format!("{k}({})", parts.join(", "))
            }
            "CalculateAge" | "CalculateAgeAt" => {
                let unit = precision(node).unwrap_or_else(|| "year".into());
                let args: Vec<String> = ops.iter().map(|o| t(o)).collect();
                let mut unit = unit;
                if let Some(first) = unit.get(..1) {
                    unit = format!("{}{}", first.to_ascii_uppercase(), &unit[1..]);
                }
                format!("AgeIn{unit}sAt({})", args.join(", "))
            }
            "DurationBetween" | "DifferenceBetween" => {
                let word = if k == "DurationBetween" {
                    "duration"
                } else {
                    "difference"
                };
                let p = precision(node).unwrap_or_default();
                let args: Vec<String> = ops.iter().map(|o| t(o)).collect();
                format!("{word} in {p}s between {}", args.join(" and "))
            }
            "Count" | "Sum" | "Min" | "Max" | "Avg" | "First" | "Last" | "AllTrue" | "AnyTrue"
            | "Median" | "Mode" => {
                let inner = node
                    .get("source")
                    .map(t)
                    .unwrap_or_else(|| ops.iter().map(|o| t(o)).collect::<Vec<_>>().join(", "));
                format!("{k}({inner})")
            }
            "" => "…".into(),
            other => {
                let args: Vec<String> = if ops.is_empty() {
                    node.get("source").map(t).into_iter().collect()
                } else {
                    ops.iter().map(|o| t(o)).collect()
                };
                format!("{other}({})", args.join(", "))
            }
        }
    }

    /// `[Observation: "Pap Test"]`.
    pub(crate) fn retrieve_label(&self, node: &Value) -> String {
        let dt = node
            .get("dataType")
            .and_then(Value::as_str)
            .map(short_type)
            .unwrap_or("?");
        match node.get("codes") {
            Some(codes) => {
                let prop = node
                    .get("codeProperty")
                    .and_then(Value::as_str)
                    .filter(|p| *p != "code")
                    .map(|p| format!("{p} in "))
                    .unwrap_or_default();
                format!("[{dt}: {prop}{}]", self.text_inner(codes, 1))
            }
            None => format!("[{dt}]"),
        }
    }
}

fn either(a: String, b: String) -> String {
    if a.is_empty() { b } else { a }
}

fn named_ref(node: Option<&Value>) -> String {
    node.map(named).unwrap_or_default()
}

/// The `source` clauses of a query.
pub(crate) fn query_sources(node: &Value) -> Vec<&Value> {
    match node.get("source") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        _ => Vec::new(),
    }
}

/// Stable id of a Retrieve's data-requirement node.
pub(crate) fn retrieve_id(ctx: &Ctx<'_>, node: &Value) -> String {
    format!("r:{}", ctx.retrieve_label(node))
}

// ---------------------------------------------------------------- tree

/// A reference a leaf uses, shown as a chip that jumps to its node.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct RefChip {
    pub(crate) label: String,
    pub(crate) target: String,
}

/// One node of a logic tree.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct LogicNode {
    /// `and`, `or`, `not`, `exists`, `if`, `case`, `when`, `query`,
    /// `source`, `union`, `intersect`, `except`, `op`, `retrieve`, `ref`,
    /// `call`, `expr`.
    pub(crate) kind: &'static str,
    /// The part this node plays in its parent (`if`, `then`, `else`,
    /// `where`, `return`, `from`, `with`, `without`, `such-that`, `let`,
    /// `when`, `sort`), when that is not obvious from the parent's kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) role: Option<&'static str>,
    /// Display text: CQL source for leaves where known.
    pub(crate) label: String,
    /// The graph node a click on this node selects.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<String>,
    /// Source lines (1-based, inclusive) this node spans.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) lines: Option<(u32, u32)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) refs: Vec<RefChip>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) children: Vec<LogicNode>,
}

/// Nodes one tree may hold before the rest is elided.
const TREE_BUDGET: usize = 1500;
const TREE_DEPTH: usize = 40;

fn structural(k: &str) -> bool {
    matches!(
        k,
        "And"
            | "Or"
            | "Not"
            | "Exists"
            | "Query"
            | "Retrieve"
            | "If"
            | "Case"
            | "Union"
            | "Intersect"
            | "Except"
    )
}

impl Ctx<'_> {
    /// The logic tree of an expression definition's body.
    pub(crate) fn tree(&self, expr: &Value) -> LogicNode {
        self.budget.set(TREE_BUDGET);
        self.node(expr, 0)
    }

    fn lines_of(node: &Value) -> Option<(u32, u32)> {
        locator(node).map(|l| (l.start_line, l.end_line))
    }

    fn label_of(&self, node: &Value) -> String {
        locator(node)
            .and_then(|l| self.snippet(l))
            .map(|s| truncate(&s, MAX_TEXT))
            .unwrap_or_else(|| self.text(node))
    }

    /// The target of an ExpressionRef/FunctionRef, `None` for a FHIRHelpers
    /// call or an unknown local name (a system function).
    pub(crate) fn ref_target(&self, node: &Value) -> Option<String> {
        let name = node.get("name").and_then(Value::as_str)?;
        match node.get("libraryName").and_then(Value::as_str) {
            Some(lib) if self.helpers.contains(lib) => None,
            Some(lib) => Some(external_id(lib, name)),
            None if self.locals.contains(name) => Some(define_id(name)),
            None => None,
        }
    }

    /// References used anywhere below `node`, for a leaf's chips.
    fn collect_refs(&self, node: &Value, out: &mut BTreeSet<RefChip>, depth: usize) {
        if depth > 30 || out.len() >= 12 {
            return;
        }
        match node {
            Value::Object(map) => {
                match kind(node) {
                    "ExpressionRef" | "FunctionRef" => {
                        if let Some(target) = self.ref_target(node) {
                            out.insert(RefChip {
                                label: named(node),
                                target,
                            });
                        }
                    }
                    "Retrieve" => {
                        out.insert(RefChip {
                            label: self.retrieve_label(node),
                            target: retrieve_id(self, node),
                        });
                    }
                    _ => {}
                }
                for (k, v) in map {
                    if k != "annotation" && k != "resultTypeSpecifier" && k != "signature" {
                        self.collect_refs(v, out, depth + 1);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|v| self.collect_refs(v, out, depth + 1)),
            _ => {}
        }
    }

    fn leaf(&self, kind: &'static str, node: &Value, target: Option<String>) -> LogicNode {
        let mut refs = BTreeSet::new();
        self.collect_refs(node, &mut refs, 0);
        if let Some(t) = &target {
            refs.retain(|r| &r.target != t);
        }
        LogicNode {
            kind,
            label: self.label_of(node),
            target,
            lines: Self::lines_of(node),
            refs: refs.into_iter().collect(),
            ..LogicNode::default()
        }
    }

    fn with_role(mut n: LogicNode, role: &'static str) -> LogicNode {
        n.role = Some(role);
        n
    }

    fn group(&self, kind: &'static str, node: &Value, children: Vec<LogicNode>) -> LogicNode {
        LogicNode {
            kind,
            label: String::new(),
            lines: Self::lines_of(node),
            children,
            ..LogicNode::default()
        }
    }

    /// Whether a binary And/Or is a link of a written `a and b and c`
    /// chain: its source ends where its last operand ends.
    fn is_chain(&self, node: &Value) -> bool {
        let (Some(own), Some(last)) = (
            locator(node),
            operands(node).last().and_then(|o| locator(o)),
        ) else {
            return true;
        };
        own.end_line == last.end_line && own.end_col == last.end_col
    }

    /// Flattens a chain of one associative operator.
    fn flatten<'v>(&self, node: &'v Value, k: &str, out: &mut Vec<&'v Value>) {
        for op in operands(node) {
            let op = self.unwrap(op);
            if kind(op) == k && (!matches!(k, "And" | "Or") || self.is_chain(op)) {
                self.flatten(op, k, out);
            } else {
                out.push(op);
            }
        }
    }

    fn node(&self, raw: &Value, depth: usize) -> LogicNode {
        let left = self.budget.get();
        if left == 0 || depth > TREE_DEPTH {
            return LogicNode {
                kind: "expr",
                label: "…".into(),
                ..LogicNode::default()
            };
        }
        self.budget.set(left - 1);
        let node = self.unwrap(raw);
        let k = kind(node);
        let ops = operands(node);
        let child = |v: &Value| self.node(v, depth + 1);
        match k {
            // An And/Or the translator synthesized for one CQL phrase (`X
            // ends 3 years or less on or before Y` is And(In, Not(IsNull)))
            // spans text its last operand does not end: keep it one leaf.
            "And" | "Or" if !self.is_chain(node) => self.leaf("expr", node, None),
            "And" | "Or" | "Union" | "Intersect" => {
                let mut flat = Vec::new();
                self.flatten(node, k, &mut flat);
                let kind = match k {
                    "And" => "and",
                    "Or" => "or",
                    "Union" => "union",
                    _ => "intersect",
                };
                let children = flat.into_iter().map(child).collect();
                self.group(kind, node, children)
            }
            "Except" => {
                let children = ops.iter().map(|o| child(o)).collect();
                self.group("except", node, children)
            }
            "Not" if ops.len() == 1 => {
                let children = vec![child(ops[0])];
                self.group("not", node, children)
            }
            "Exists" if ops.len() == 1 => {
                let children = vec![child(ops[0])];
                self.group("exists", node, children)
            }
            "If" => {
                let mut children = Vec::new();
                for (key, role) in [("condition", "if"), ("then", "then"), ("else", "else")] {
                    if let Some(v) = node.get(key) {
                        children.push(Self::with_role(child(v), role));
                    }
                }
                self.group("if", node, children)
            }
            "Case" => {
                let mut children = Vec::new();
                if let Some(c) = node.get("comparand") {
                    children.push(Self::with_role(child(c), "case"));
                }
                for item in node
                    .get("caseItem")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let mut parts = Vec::new();
                    if let Some(w) = item.get("when") {
                        parts.push(Self::with_role(child(w), "when"));
                    }
                    if let Some(t) = item.get("then") {
                        parts.push(Self::with_role(child(t), "then"));
                    }
                    children.push(self.group("when", item, parts));
                }
                if let Some(e) = node.get("else") {
                    children.push(Self::with_role(child(e), "else"));
                }
                self.group("case", node, children)
            }
            "Query" => self.query(node, depth),
            "Retrieve" => {
                let target = Some(retrieve_id(self, node));
                LogicNode {
                    kind: "retrieve",
                    label: self.retrieve_label(node),
                    target,
                    lines: Self::lines_of(node),
                    ..LogicNode::default()
                }
            }
            "ExpressionRef" => LogicNode {
                kind: "ref",
                label: named(node),
                target: self.ref_target(node),
                lines: Self::lines_of(node),
                ..LogicNode::default()
            },
            "FunctionRef" => {
                let target = self.ref_target(node);
                if ops.iter().any(|o| structural(kind(self.unwrap(o)))) {
                    let mut n = self.group("call", node, ops.iter().map(|o| child(o)).collect());
                    n.label = named(node);
                    n.target = target;
                    n
                } else {
                    self.leaf("call", node, target)
                }
            }
            "Count" | "Sum" | "Min" | "Max" | "Avg" | "First" | "Last" | "SingletonFrom"
            | "Distinct" | "Flatten" | "AllTrue" | "AnyTrue" | "Collapse" | "Expand" => {
                let inner = node.get("source").or_else(|| ops.first().copied());
                match inner {
                    Some(inner)
                        if structural(kind(self.unwrap(inner)))
                            || kind(self.unwrap(inner)) == "ExpressionRef" =>
                    {
                        let mut n = self.group("op", node, vec![child(inner)]);
                        n.label = k.to_string();
                        n
                    }
                    _ => self.leaf("expr", node, None),
                }
            }
            _ => self.leaf("expr", node, None),
        }
    }

    fn query(&self, node: &Value, depth: usize) -> LogicNode {
        let child = |v: &Value| self.node(v, depth + 1);
        let mut children = Vec::new();
        let mut aliases = Vec::new();
        for s in query_sources(node) {
            let alias = s.get("alias").and_then(Value::as_str).unwrap_or("");
            aliases.push(alias.to_string());
            if let Some(e) = s.get("expression") {
                let mut n = Self::with_role(child(e), "from");
                if !alias.is_empty() {
                    n.label = format!("{} {alias}", n.label);
                }
                children.push(n);
            }
        }
        for l in node
            .get("let")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(e) = l.get("expression") {
                let mut n = Self::with_role(child(e), "let");
                let id = l.get("identifier").and_then(Value::as_str).unwrap_or("?");
                n.label = format!("{id}: {}", n.label);
                children.push(n);
            }
        }
        for rel in node
            .get("relationship")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let role = if kind(rel) == "Without" {
                "without"
            } else {
                "with"
            };
            let alias = rel.get("alias").and_then(Value::as_str).unwrap_or("");
            let mut parts = Vec::new();
            if let Some(e) = rel.get("expression") {
                let mut n = Self::with_role(child(e), "from");
                if !alias.is_empty() {
                    n.label = format!("{} {alias}", n.label);
                }
                parts.push(n);
            }
            if let Some(st) = rel.get("suchThat") {
                parts.push(Self::with_role(child(st), "such-that"));
            }
            let mut g = self.group("source", rel, parts);
            g.role = Some(role);
            children.push(g);
        }
        if let Some(w) = node.get("where") {
            children.push(Self::with_role(child(w), "where"));
        }
        if let Some(r) = node.get("return").and_then(|r| r.get("expression")) {
            // `return X` where X is just the alias adds nothing.
            let trivial = kind(r) == "AliasRef"
                && r.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| aliases.iter().any(|a| a == n));
            if !trivial {
                children.push(Self::with_role(child(r), "return"));
            }
        }
        if let Some(sort) = node.get("sort") {
            let items = sort
                .get("by")
                .and_then(Value::as_array)
                .map(|by| {
                    by.iter()
                        .map(|b| {
                            let dir = b.get("direction").and_then(Value::as_str).unwrap_or("");
                            let what = b
                                .get("path")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .or_else(|| b.get("expression").map(|e| self.text(e)))
                                .unwrap_or_default();
                            format!("{what} {dir}").trim().to_string()
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            children.push(LogicNode {
                kind: "expr",
                role: Some("sort"),
                label: items,
                ..LogicNode::default()
            });
        }
        let mut q = self.group("query", node, children);
        q.label = aliases.join(", ");
        q
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ctx() -> Ctx<'static> {
        Ctx::new(
            None,
            ["FHIRHelpers".to_string()].into_iter().collect(),
            ["A".to_string(), "B".to_string()].into_iter().collect(),
        )
    }

    #[test]
    fn locators_parse() {
        let l = locator(&json!({"locator": "45:2-47:62"})).unwrap();
        assert_eq!(
            (l.start_line, l.start_col, l.end_line, l.end_col),
            (45, 2, 47, 62)
        );
        assert!(locator(&json!({"locator": "x"})).is_none());
    }

    #[test]
    fn helper_conversions_unwrap() {
        let c = ctx();
        let e = json!({"type": "FunctionRef", "libraryName": "FHIRHelpers", "name": "ToConcept",
            "operand": [{"type": "Property", "path": "code", "scope": "O"}]});
        assert_eq!(c.text(&e), "O.code");
        let e = json!({"type": "ToDateTime", "operand": {"type": "Property", "path": "birthDate", "source": {"type": "ExpressionRef", "name": "Patient"}}});
        assert_eq!(c.text(&e), "Patient.birthDate");
    }

    #[test]
    fn comparisons_and_intervals_render() {
        let c = ctx();
        let e = json!({"type": "In", "operand": [
            {"type": "Literal", "valueType": "{urn:hl7-org:elm-types:r1}Integer", "value": "30"},
            {"type": "Interval", "lowClosed": true, "highClosed": false,
             "low": {"type": "Literal", "value": "23", "valueType": "x}Integer"},
             "high": {"type": "Quantity", "value": 5, "unit": "years"}}]});
        assert_eq!(c.text(&e), "30 in Interval[23, 5 years)");
        let e = json!({"type": "SameOrBefore", "precision": "Day", "operand": [
            {"type": "End", "operand": {"type": "ParameterRef", "name": "Measurement Period"}},
            {"type": "Today"}]});
        assert_eq!(
            c.text(&e),
            "end of \"Measurement Period\" same or before day of Today()"
        );
    }

    #[test]
    fn and_chains_flatten_and_refs_target_nodes() {
        let c = ctx();
        let e = json!({"type": "And", "operand": [
            {"type": "And", "operand": [
                {"type": "ExpressionRef", "name": "A"},
                {"type": "Exists", "operand": {"type": "ExpressionRef", "name": "Q", "libraryName": "Lib"}}]},
            {"type": "Not", "operand": {"type": "ExpressionRef", "name": "B"}}]});
        let t = c.tree(&e);
        assert_eq!(t.kind, "and");
        assert_eq!(t.children.len(), 3);
        assert_eq!(t.children[0].target.as_deref(), Some("d:A"));
        assert_eq!(t.children[1].kind, "exists");
        assert_eq!(t.children[1].children[0].target.as_deref(), Some("x:Lib.Q"));
        assert_eq!(t.children[2].kind, "not");
    }

    #[test]
    fn queries_split_into_clauses() {
        let c = ctx();
        let e = json!({"type": "Query",
            "source": [{"alias": "O", "expression": {"type": "Retrieve", "dataType": "{http://hl7.org/fhir}Observation",
                "codeProperty": "code", "codes": {"type": "ValueSetRef", "name": "Pap Test"}}}],
            "relationship": [{"type": "Without", "alias": "E", "expression": {"type": "ExpressionRef", "name": "A"},
                "suchThat": {"type": "Overlaps", "operand": [{"type": "AliasRef", "name": "O"}, {"type": "AliasRef", "name": "E"}]}}],
            "where": {"type": "Equal", "operand": [{"type": "Property", "scope": "O", "path": "status"},
                {"type": "Literal", "valueType": "{urn:hl7-org:elm-types:r1}String", "value": "final"}]},
            "return": {"expression": {"type": "AliasRef", "name": "O"}}});
        let t = c.tree(&e);
        assert_eq!(t.kind, "query");
        let roles: Vec<_> = t.children.iter().map(|c| c.role.unwrap()).collect();
        assert_eq!(roles, vec!["from", "without", "where"]);
        assert_eq!(t.children[0].label, "[Observation: \"Pap Test\"] O");
        assert_eq!(
            t.children[0].target.as_deref(),
            Some("r:[Observation: \"Pap Test\"]")
        );
        assert_eq!(t.children[2].label, "O.status = 'final'");
    }

    #[test]
    fn snippets_come_from_the_source() {
        let src = "define X:\n  A.value > 3\n    and true";
        let c = Ctx::new(Some(src), HashSet::new(), HashSet::new());
        let l = Locator {
            start_line: 2,
            start_col: 3,
            end_line: 3,
            end_col: 12,
        };
        assert_eq!(c.snippet(l).as_deref(), Some("A.value > 3 and true"));
    }

    #[test]
    fn budget_bounds_huge_trees() {
        let c = ctx();
        let mut e = json!({"type": "ExpressionRef", "name": "A"});
        for _ in 0..200 {
            e = json!({"type": "Not", "operand": e});
        }
        let t = c.tree(&e);
        let mut depth = 0;
        let mut n = &t;
        while let Some(first) = n.children.first() {
            depth += 1;
            n = first;
        }
        assert!(depth <= TREE_DEPTH + 1);
        assert_eq!(n.label, "…");
    }
}
