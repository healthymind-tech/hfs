//! ELM → define dependency graph and per-define logic trees.
//!
//! Nodes are the library's `define` statements and functions, the
//! definitions of included libraries it references (external nodes), and
//! one data-requirement node per distinct Retrieve. Edges run from a
//! definition to what it references (ExpressionRef / FunctionRef /
//! Retrieve). FHIRHelpers is left out: every FHIR library calls it and it
//! carries no logic of interest.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;
use serde_json::Value;

use super::layout;
use super::logic::{
    Ctx, LogicNode, define_id, external_id, kind, locator, operands, retrieve_id, short_type,
};
use super::source::Outline;
use super::{code_href, valueset_href};

/// A labelled fact of a node, shown in the details panel.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct MetaItem {
    /// `dataType`, `profile`, `codePath`, `valueSet`, `code`, `library`,
    /// `context`: the page localizes the label.
    pub(crate) key: &'static str,
    pub(crate) value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) href: Option<String>,
}

/// A node of a laid-out graph.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct GraphNode {
    pub(crate) id: String,
    pub(crate) label: String,
    /// `define`, `function`, `external`, `retrieve` (define graph);
    /// `Library`, `Measure`, `PlanDefinition`, `ActivityDefinition`,
    /// `missing` (content map).
    pub(crate) kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) lines: Option<(u32, u32)>,
    pub(crate) layer: u32,
    pub(crate) order: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) meta: Vec<MetaItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) href: Option<String>,
}

/// An edge from a node to one it depends on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct GraphEdge {
    pub(crate) from: String,
    pub(crate) to: String,
}

/// A laid-out graph.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct Graph {
    pub(crate) nodes: Vec<GraphNode>,
    pub(crate) edges: Vec<GraphEdge>,
    pub(crate) layers: u32,
}

impl Graph {
    /// Lays out `nodes` (layer/order are overwritten) along `edges`.
    pub(crate) fn laid_out(mut nodes: Vec<GraphNode>, mut edges: Vec<GraphEdge>) -> Self {
        edges.sort();
        edges.dedup();
        let index: HashMap<&str, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.as_str(), i))
            .collect();
        let pairs: Vec<(usize, usize)> = edges
            .iter()
            .filter_map(|e| Some((*index.get(e.from.as_str())?, *index.get(e.to.as_str())?)))
            .collect();
        let (pos, layers) = layout::layered(nodes.len(), &pairs);
        for (n, (layer, order)) in nodes.iter_mut().zip(pos) {
            n.layer = layer;
            n.order = order;
        }
        let ids: HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
        edges.retain(|e| ids.contains(e.from.as_str()) && ids.contains(e.to.as_str()));
        Self {
            nodes,
            edges,
            layers,
        }
    }
}

/// One definition of the library.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct DefineInfo {
    pub(crate) id: String,
    pub(crate) name: String,
    /// `define` or `function`.
    pub(crate) kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) context: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) lines: Option<(u32, u32)>,
    pub(crate) tree: LogicNode,
}

/// The whole analysis of one library's ELM.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct Analysis {
    pub(crate) graph: Graph,
    pub(crate) defines: Vec<DefineInfo>,
    /// Whether the define lines come from ELM locators (else from the
    /// source outline).
    pub(crate) locators: bool,
}

fn defs<'a>(lib: &'a Value, key: &str) -> &'a [Value] {
    lib.get(key)
        .and_then(|v| v.get("def"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn name_of(v: &Value) -> Option<&str> {
    v.get("name").and_then(Value::as_str)
}

/// The library object of an ELM document (`{"library": {...}}`).
pub(crate) fn library_of(elm: &Value) -> Option<&Value> {
    elm.get("library").filter(|l| l.is_object())
}

/// Aliases of the includes that name FHIRHelpers.
fn helper_aliases(lib: &Value) -> HashSet<String> {
    defs(lib, "includes")
        .iter()
        .filter(|i| {
            i.get("path")
                .and_then(Value::as_str)
                .is_some_and(|p| p.rsplit('/').next() == Some("FHIRHelpers"))
        })
        .filter_map(|i| i.get("localIdentifier").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

struct Terms {
    valuesets: HashMap<String, String>,
    codes: HashMap<String, (String, Option<String>)>,
}

fn terms(lib: &Value) -> Terms {
    let systems: HashMap<&str, &str> = defs(lib, "codeSystems")
        .iter()
        .filter_map(|c| Some((name_of(c)?, c.get("id")?.as_str()?)))
        .collect();
    Terms {
        valuesets: defs(lib, "valueSets")
            .iter()
            .filter_map(|v| Some((name_of(v)?.to_string(), v.get("id")?.as_str()?.to_string())))
            .collect(),
        codes: defs(lib, "codes")
            .iter()
            .filter_map(|c| {
                let system = c
                    .get("codeSystem")
                    .and_then(name_of)
                    .and_then(|n| systems.get(n))
                    .map(|s| s.to_string());
                Some((
                    name_of(c)?.to_string(),
                    (c.get("id")?.as_str()?.to_string(), system),
                ))
            })
            .collect(),
    }
}

fn retrieve_meta(ctx: &Ctx<'_>, terms: &Terms, node: &Value) -> Vec<MetaItem> {
    let mut meta = Vec::new();
    if let Some(dt) = node.get("dataType").and_then(Value::as_str) {
        meta.push(MetaItem {
            key: "dataType",
            value: short_type(dt).to_string(),
            href: None,
        });
    }
    if let Some(t) = node.get("templateId").and_then(Value::as_str) {
        meta.push(MetaItem {
            key: "profile",
            value: t.to_string(),
            href: None,
        });
    }
    if let Some(codes) = node.get("codes") {
        if let Some(p) = node.get("codeProperty").and_then(Value::as_str) {
            meta.push(MetaItem {
                key: "codePath",
                value: p.to_string(),
                href: None,
            });
        }
        let mut refs = Vec::new();
        collect_terms(ctx.unwrap(codes), &mut refs, 0);
        for r in refs {
            let local = r.get("libraryName").is_none();
            let name = name_of(r).unwrap_or("?").to_string();
            match kind(r) {
                "ValueSetRef" => {
                    let url = local.then(|| terms.valuesets.get(&name)).flatten();
                    meta.push(MetaItem {
                        key: "valueSet",
                        value: match url {
                            Some(u) => format!("{name} ({u})"),
                            None => name.clone(),
                        },
                        href: url.and_then(|u| valueset_href(u)),
                    });
                }
                "CodeRef" => {
                    let code = local.then(|| terms.codes.get(&name)).flatten();
                    meta.push(MetaItem {
                        key: "code",
                        value: match code {
                            Some((c, Some(s))) => format!("{name} ({s}|{c})"),
                            Some((c, None)) => format!("{name} ({c})"),
                            None => name.clone(),
                        },
                        href: code.and_then(|(c, s)| s.as_deref().and_then(|s| code_href(s, c))),
                    });
                }
                _ => {}
            }
        }
        if !meta.iter().any(|m| matches!(m.key, "valueSet" | "code")) {
            meta.push(MetaItem {
                key: "code",
                value: ctx.text(codes),
                href: None,
            });
        }
    }
    meta
}

fn collect_terms<'v>(node: &'v Value, out: &mut Vec<&'v Value>, depth: usize) {
    if depth > 8 {
        return;
    }
    match kind(node) {
        "ValueSetRef" | "CodeRef" => out.push(node),
        "List" => {
            for e in node
                .get("element")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                collect_terms(e, out, depth + 1);
            }
        }
        _ => {
            for o in operands(node) {
                collect_terms(o, out, depth + 1);
            }
        }
    }
}

struct Walk<'c, 'a> {
    ctx: &'c Ctx<'a>,
    terms: Terms,
    includes: HashMap<String, String>,
    nodes: BTreeMap<String, GraphNode>,
    edges: Vec<GraphEdge>,
}

impl Walk<'_, '_> {
    fn visit(&mut self, from: &str, node: &Value, depth: usize) {
        if depth > 200 {
            return;
        }
        match node {
            Value::Object(map) => {
                match kind(node) {
                    "ExpressionRef" | "FunctionRef" => self.reference(from, node),
                    "Retrieve" => self.retrieve(from, node),
                    _ => {}
                }
                for (k, v) in map {
                    if !matches!(
                        k.as_str(),
                        "annotation" | "resultTypeSpecifier" | "signature"
                    ) {
                        self.visit(from, v, depth + 1);
                    }
                }
            }
            Value::Array(items) => {
                for v in items {
                    self.visit(from, v, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn reference(&mut self, from: &str, node: &Value) {
        let Some(target) = self.ctx.ref_target(node) else {
            return;
        };
        if let (Some(lib), Some(name)) = (
            node.get("libraryName").and_then(Value::as_str),
            name_of(node),
        ) {
            let external = external_id(lib, name);
            let include = self.includes.get(lib).cloned();
            self.nodes
                .entry(external.clone())
                .or_insert_with(|| GraphNode {
                    id: external,
                    label: format!("{lib}.{name}"),
                    kind: "external".into(),
                    lines: None,
                    layer: 0,
                    order: 0,
                    meta: include
                        .map(|path| MetaItem {
                            key: "library",
                            value: path,
                            href: None,
                        })
                        .into_iter()
                        .collect(),
                    href: None,
                });
        }
        if target != from {
            self.edges.push(GraphEdge {
                from: from.to_string(),
                to: target,
            });
        }
    }

    fn retrieve(&mut self, from: &str, node: &Value) {
        let id = retrieve_id(self.ctx, node);
        if !self.nodes.contains_key(&id) {
            let meta = retrieve_meta(self.ctx, &self.terms, node);
            self.nodes.insert(
                id.clone(),
                GraphNode {
                    id: id.clone(),
                    label: self.ctx.retrieve_label(node),
                    kind: "retrieve".into(),
                    lines: None,
                    layer: 0,
                    order: 0,
                    meta,
                    href: None,
                },
            );
        }
        self.edges.push(GraphEdge {
            from: from.to_string(),
            to: id,
        });
    }
}

/// Analyses an ELM document. `source` is the library's CQL (for leaf labels
/// and, without locators, define lines via `outline`).
pub(crate) fn analyse(elm: &Value, source: Option<&str>, outline: Option<&Outline>) -> Analysis {
    let Some(lib) = library_of(elm) else {
        return Analysis::default();
    };
    let statements = defs(lib, "statements");
    let locals: HashSet<String> = statements
        .iter()
        .filter_map(name_of)
        .map(str::to_string)
        .collect();
    let ctx = Ctx::new(source, helper_aliases(lib), locals);
    let includes: HashMap<String, String> = defs(lib, "includes")
        .iter()
        .filter_map(|i| {
            let alias = i.get("localIdentifier")?.as_str()?.to_string();
            let path = i.get("path")?.as_str()?;
            let version = i.get("version").and_then(Value::as_str);
            Some((
                alias,
                match version {
                    Some(v) => format!("{path}|{v}"),
                    None => path.to_string(),
                },
            ))
        })
        .collect();
    let mut walk = Walk {
        ctx: &ctx,
        terms: terms(lib),
        includes,
        nodes: BTreeMap::new(),
        edges: Vec::new(),
    };
    let mut defines: Vec<DefineInfo> = Vec::new();
    let mut any_locator = false;
    for st in statements {
        let Some(name) = name_of(st) else { continue };
        let function = kind(st) == "FunctionDef";
        let id = define_id(name);
        let elm_lines = locator(st).map(|l| (l.start_line, l.end_line));
        any_locator |= elm_lines.is_some();
        let lines = elm_lines.or_else(|| {
            outline
                .and_then(|o| o.define(name))
                .map(|d| (d.start, d.end))
        });
        let context = st
            .get("context")
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(expr) = st.get("expression") {
            walk.visit(&id, expr, 0);
        }
        // An overloaded function is one node; its first overload's tree.
        if defines.iter().any(|d| d.id == id) {
            continue;
        }
        let tree = st
            .get("expression")
            .map(|e| ctx.tree(e))
            .unwrap_or_default();
        let kind_str = if function { "function" } else { "define" };
        walk.nodes.insert(
            id.clone(),
            GraphNode {
                id: id.clone(),
                label: name.to_string(),
                kind: kind_str.into(),
                lines,
                layer: 0,
                order: 0,
                meta: context
                    .iter()
                    .map(|c| MetaItem {
                        key: "context",
                        value: c.clone(),
                        href: None,
                    })
                    .collect(),
                href: None,
            },
        );
        defines.push(DefineInfo {
            id,
            name: name.to_string(),
            kind: kind_str,
            context,
            lines,
            tree,
        });
    }
    // Keep source order for the define list; the graph's node order is the
    // layout's.
    let nodes: Vec<GraphNode> = walk.nodes.into_values().collect();
    let graph = Graph::laid_out(nodes, walk.edges);
    Analysis {
        graph,
        defines,
        locators: any_locator,
    }
}

/// ELM compile errors worth showing (`severity` Error), as text.
pub(crate) fn elm_errors(elm: &Value) -> Vec<String> {
    library_of(elm)
        .and_then(|l| l.get("annotation"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|a| kind(a) == "CqlToElmError")
        .filter(|a| {
            a.get("errorSeverity")
                .and_then(Value::as_str)
                .is_none_or(|s| s.eq_ignore_ascii_case("error"))
        })
        .filter_map(|a| {
            let msg = a.get("message").and_then(Value::as_str)?;
            Some(match a.get("startLine").and_then(Value::as_u64) {
                Some(line) => format!("{line}: {msg}"),
                None => msg.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cql::source::outline;

    fn fixture(name: &str) -> Value {
        let text = match name {
            "exm124" => include_str!("../../tests/fixtures/cql/exm124.elm.json"),
            "cpg" => include_str!("../../tests/fixtures/cql/cpg-recommendimmunization.elm.json"),
            "who" => include_str!("../../tests/fixtures/cql/who-bcg.elm.json"),
            _ => unreachable!(),
        };
        serde_json::from_str(text).unwrap()
    }

    const EXM124_CQL: &str = include_str!("../../tests/fixtures/cql/exm124.cql");
    const WHO_CQL: &str = include_str!("../../tests/fixtures/cql/who-bcg.cql");
    const CPG_CQL: &str = include_str!("../../tests/fixtures/cql/cpg-recommendimmunization.cql");

    fn node<'a>(a: &'a Analysis, id: &str) -> &'a GraphNode {
        a.graph
            .nodes
            .iter()
            .find(|n| n.id == id)
            .unwrap_or_else(|| panic!("no node {id}"))
    }

    fn has_edge(a: &Analysis, from: &str, to: &str) -> bool {
        a.graph.edges.iter().any(|e| e.from == from && e.to == to)
    }

    #[test]
    fn measure_library_graph_has_defines_externals_and_retrieves() {
        let o = outline(EXM124_CQL);
        let a = analyse(&fixture("exm124"), Some(EXM124_CQL), Some(&o));
        assert!(a.locators);
        assert_eq!(node(&a, "d:Initial Population").lines, Some((44, 47)));
        assert!(has_edge(&a, "d:Denominator", "d:Initial Population"));
        assert!(has_edge(
            &a,
            "d:Numerator",
            "d:Cervical Cytology Within 3 Years"
        ));
        assert!(has_edge(
            &a,
            "d:Initial Population",
            "x:AdultOutpatientEncounters.Qualifying Encounters"
        ));
        assert!(has_edge(
            &a,
            "d:Initial Population",
            "x:Global.CalendarAgeInYearsAt"
        ));
        // FHIRHelpers never shows up.
        assert!(!a.graph.nodes.iter().any(|n| n.id.contains("FHIRHelpers")));
        let pap = node(&a, "r:[Observation: \"Pap Test\"]");
        assert_eq!(pap.kind, "retrieve");
        let vs = pap.meta.iter().find(|m| m.key == "valueSet").unwrap();
        assert!(
            vs.value
                .contains("2.16.840.1.113883.3.464.1003.108.12.1017")
        );
        assert!(has_edge(&a, "d:Cervical Cytology Within 3 Years", &pap.id));
        // Users sit in a higher layer than what they use.
        assert!(node(&a, "d:Denominator").layer > node(&a, "d:Initial Population").layer);
        let codes = node(
            &a,
            "r:[Condition: \"Congenital absence of cervix (disorder)\"]",
        );
        let code = codes.meta.iter().find(|m| m.key == "code").unwrap();
        assert!(
            code.value.contains("http://snomed.info/sct|37687000"),
            "{code:?}"
        );
    }

    #[test]
    fn logic_trees_read_like_the_source() {
        let o = outline(EXM124_CQL);
        let a = analyse(&fixture("exm124"), Some(EXM124_CQL), Some(&o));
        let ip = a
            .defines
            .iter()
            .find(|d| d.name == "Initial Population")
            .unwrap();
        assert_eq!(ip.tree.kind, "and");
        assert_eq!(ip.tree.children.len(), 3);
        assert_eq!(ip.tree.children[0].label, "Patient.gender = 'female'");
        assert_eq!(ip.tree.children[2].kind, "exists");
        let num = a.defines.iter().find(|d| d.name == "Numerator").unwrap();
        assert_eq!(num.tree.kind, "or");
        assert_eq!(num.tree.children[0].kind, "exists");
        assert_eq!(
            num.tree.children[0].children[0].target.as_deref(),
            Some("d:Cervical Cytology Within 3 Years")
        );
        let ccs = a
            .defines
            .iter()
            .find(|d| d.name == "Cervical Cytology Within 3 Years")
            .unwrap();
        assert_eq!(ccs.tree.kind, "query");
        let where_ = ccs
            .tree
            .children
            .iter()
            .find(|c| c.role == Some("where"))
            .unwrap();
        assert_eq!(where_.kind, "and");
        assert!(
            where_
                .children
                .iter()
                .any(|c| c.label.contains("ends 3 years or less on or before"))
        );
        let absence = a
            .defines
            .iter()
            .find(|d| d.name == "Absence of Cervix")
            .unwrap();
        assert_eq!(absence.tree.kind, "union");
        assert_eq!(absence.tree.children.len(), 2);
    }

    #[test]
    fn engine_elm_without_locators_uses_outline_lines_and_text() {
        let o = outline(WHO_CQL);
        let a = analyse(&fixture("who"), Some(WHO_CQL), Some(&o));
        assert!(!a.locators);
        let d = a
            .defines
            .iter()
            .find(|d| d.name == "Bacille Calmette–Guérin (BCG) dose 1")
            .unwrap();
        assert_eq!(d.lines, o.define(&d.name).map(|r| (r.start, r.end)));
        assert_eq!(d.tree.kind, "not");
        let create = a
            .defines
            .iter()
            .find(|d| d.name == "Bacille Calmette–Guérin (BCG) dose 1 Create")
            .unwrap();
        assert_eq!(create.tree.kind, "if");
        assert_eq!(create.tree.children[0].role, Some("if"));
        assert!(a.graph.nodes.iter().any(|n| n.kind == "external"));
        assert!(!a.graph.nodes.iter().any(|n| n.id.contains("FHIRHelpers")));
    }

    #[test]
    fn cpg_library_analyses() {
        let o = outline(CPG_CQL);
        let a = analyse(&fixture("cpg"), Some(CPG_CQL), Some(&o));
        assert!(!a.defines.is_empty());
        assert!(a.graph.nodes.iter().any(|n| n.kind == "retrieve"));
        assert!(a.graph.layers >= 2);
        // Every edge connects known nodes.
        let ids: HashSet<&str> = a.graph.nodes.iter().map(|n| n.id.as_str()).collect();
        assert!(
            a.graph
                .edges
                .iter()
                .all(|e| ids.contains(e.from.as_str()) && ids.contains(e.to.as_str()))
        );
        let json = serde_json::to_string(&a).unwrap();
        assert!(json.contains("\"defines\""));
    }

    #[test]
    fn non_elm_json_is_an_empty_analysis() {
        let a = analyse(&serde_json::json!({"x": 1}), None, None);
        assert!(a.defines.is_empty());
        assert!(a.graph.nodes.is_empty());
    }
}
