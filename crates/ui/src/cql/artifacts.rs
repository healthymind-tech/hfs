//! Knowledge artifacts of an endpoint — Library, Measure, PlanDefinition,
//! ActivityDefinition — summarized for the content map, their relationship
//! graph, and the Measure and PlanDefinition views.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::elm::{Graph, GraphEdge, GraphNode, MetaItem};
use super::source::truncate;

/// The artifact types the console reads, in display order.
pub(crate) const TYPES: [&str; 4] = ["Library", "Measure", "PlanDefinition", "ActivityDefinition"];

/// `_elements` asked for when listing artifacts: everything the map and the
/// relationship graph need, never `Library.content`.
pub(crate) const LIST_ELEMENTS: &str =
    "url,version,name,title,status,type,relatedArtifact,library,action,description";

/// Nodes beyond which the content map shows no graph.
pub(crate) const MAX_GRAPH_NODES: usize = 250;

/// Whether `id` is a valid FHIR logical id.
pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// `url|version` split.
pub(crate) fn split_canonical(c: &str) -> (&str, Option<&str>) {
    match c.split_once('|') {
        Some((u, v)) if !v.is_empty() => (u, Some(v)),
        Some((u, _)) => (u, None),
        None => (c, None),
    }
}

/// The console page of an artifact.
pub(crate) fn artifact_href(resource_type: &str, id: &str) -> String {
    match resource_type {
        "Library" => format!("/ui/cql/library/{id}"),
        "Measure" => format!("/ui/cql/measure/{id}"),
        "PlanDefinition" => format!("/ui/cql/plan/{id}"),
        _ => format!("/ui/editor?type={resource_type}&id={id}"),
    }
}

/// How one artifact depends on another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DepKind {
    /// Library → Library (`relatedArtifact` depends-on).
    Includes,
    /// Measure / PlanDefinition / ActivityDefinition → Library.
    Library,
    /// PlanDefinition action → ActivityDefinition / PlanDefinition.
    Action,
}

/// One artifact of the content map.
#[derive(Clone, Debug)]
pub(crate) struct Artifact {
    pub(crate) resource_type: &'static str,
    pub(crate) id: String,
    pub(crate) url: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) name: String,
    pub(crate) title: Option<String>,
    pub(crate) status: String,
    pub(crate) kind_code: Option<String>,
    pub(crate) href: String,
    pub(crate) deps: Vec<(DepKind, String)>,
}

impl Artifact {
    /// `url|version`, or the id when the artifact has no url.
    pub(crate) fn canonical(&self) -> String {
        match (&self.url, &self.version) {
            (Some(u), Some(v)) => format!("{u}|{v}"),
            (Some(u), None) => u.clone(),
            _ => format!("{}/{}", self.resource_type, self.id),
        }
    }

    pub(crate) fn node_id(&self) -> String {
        format!("{}/{}", self.resource_type, self.id)
    }

    fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || [
                Some(self.name.as_str()),
                self.title.as_deref(),
                self.url.as_deref(),
                Some(self.id.as_str()),
            ]
            .into_iter()
            .flatten()
            .any(|s| s.to_lowercase().contains(needle))
    }
}

fn action_canonicals(actions: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 12 {
        return;
    }
    for a in actions.as_array().into_iter().flatten() {
        if let Some(c) = str_of(a, "definitionCanonical") {
            out.push(c.to_string());
        }
        if let Some(sub) = a.get("action") {
            action_canonicals(sub, out, depth + 1);
        }
    }
}

/// Summarizes one resource of `resource_type`; `None` without a valid id.
pub(crate) fn summarize(resource_type: &'static str, r: &Value) -> Option<Artifact> {
    let id = str_of(r, "id").filter(|id| valid_id(id))?.to_string();
    let mut deps = Vec::new();
    match resource_type {
        "Library" => {
            for ra in r
                .get("relatedArtifact")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if str_of(ra, "type") == Some("depends-on")
                    && let Some(res) = str_of(ra, "resource")
                    && res.contains("/Library/")
                {
                    deps.push((DepKind::Includes, res.to_string()));
                }
            }
        }
        _ => {
            for l in r
                .get("library")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(c) = l.as_str() {
                    deps.push((DepKind::Library, c.to_string()));
                }
            }
            if resource_type == "PlanDefinition"
                && let Some(actions) = r.get("action")
            {
                let mut cs = Vec::new();
                action_canonicals(actions, &mut cs, 0);
                deps.extend(cs.into_iter().map(|c| (DepKind::Action, c)));
            }
        }
    }
    let name = str_of(r, "name")
        .or_else(|| str_of(r, "title"))
        .unwrap_or(&id)
        .to_string();
    let kind_code = r
        .get("type")
        .and_then(|t| t.get("coding"))
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| str_of(c, "code"))
        .map(str::to_string);
    Some(Artifact {
        resource_type,
        href: artifact_href(resource_type, &id),
        id,
        url: str_of(r, "url").map(str::to_string),
        version: str_of(r, "version").map(str::to_string),
        name,
        title: str_of(r, "title").map(str::to_string),
        status: str_of(r, "status").unwrap_or("").to_string(),
        kind_code,
        deps,
    })
}

/// Finds artifacts by canonical: exact `url|version` first, then by url.
pub(crate) struct Resolver<'a> {
    by_url: HashMap<&'a str, Vec<&'a Artifact>>,
}

impl<'a> Resolver<'a> {
    pub(crate) fn new(all: &'a [Artifact]) -> Self {
        let mut by_url: HashMap<&str, Vec<&Artifact>> = HashMap::new();
        for a in all {
            if let Some(u) = &a.url {
                by_url.entry(u.as_str()).or_default().push(a);
            }
        }
        Self { by_url }
    }

    pub(crate) fn resolve(&self, canonical: &str) -> Option<&'a Artifact> {
        let (url, version) = split_canonical(canonical);
        let found = self.by_url.get(url)?;
        version
            .and_then(|v| found.iter().find(|a| a.version.as_deref() == Some(v)))
            .or_else(|| found.first())
            .copied()
    }
}

/// The content-map filter.
#[derive(Clone, Debug, Default)]
pub(crate) struct Filter {
    pub(crate) q: String,
    pub(crate) resource_type: Option<String>,
    /// Canonicals (`url` and `url|version`) and `Type/id` keys of the
    /// selected package's resources, when filtering by package.
    pub(crate) package: Option<BTreeSet<String>>,
}

impl Filter {
    pub(crate) fn keeps(&self, a: &Artifact) -> bool {
        let needle = self.q.trim().to_lowercase();
        if !a.matches(&needle) {
            return false;
        }
        if let Some(t) = &self.resource_type
            && t != a.resource_type
        {
            return false;
        }
        if let Some(set) = &self.package {
            let by_url = a
                .url
                .as_ref()
                .is_some_and(|u| set.contains(u) || set.contains(&a.canonical()));
            if !by_url && !set.contains(&a.node_id()) {
                return false;
            }
        }
        true
    }
}

/// The relationship graph of `shown` (resolved against `all`); targets
/// outside `shown` are added once, unresolved ones as `missing` nodes.
/// `None` when it would exceed [`MAX_GRAPH_NODES`].
pub(crate) fn relationship_graph(shown: &[&Artifact], all: &[Artifact]) -> Option<Graph> {
    let resolver = Resolver::new(all);
    let mut nodes: Vec<GraphNode> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut edges = Vec::new();
    let mut push = |nodes: &mut Vec<GraphNode>, a: &Artifact| {
        if seen.insert(a.node_id()) {
            nodes.push(GraphNode {
                id: a.node_id(),
                label: a.title.clone().unwrap_or_else(|| a.name.clone()),
                kind: a.resource_type.to_string(),
                lines: None,
                layer: 0,
                order: 0,
                meta: a
                    .url
                    .iter()
                    .map(|u| MetaItem {
                        key: "url",
                        value: match &a.version {
                            Some(v) => format!("{u}|{v}"),
                            None => u.clone(),
                        },
                        href: None,
                    })
                    .collect(),
                href: Some(a.href.clone()),
            });
        }
    };
    for a in shown {
        push(&mut nodes, a);
    }
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for a in shown {
        for (_, c) in &a.deps {
            let to = match resolver.resolve(c) {
                Some(t) => {
                    push(&mut nodes, t);
                    t.node_id()
                }
                None => {
                    let id = format!("missing:{c}");
                    missing.insert(c.clone());
                    id
                }
            };
            edges.push(GraphEdge {
                from: a.node_id(),
                to,
            });
        }
        if nodes.len() + missing.len() > MAX_GRAPH_NODES {
            return None;
        }
    }
    for c in missing {
        let (url, _) = split_canonical(&c);
        nodes.push(GraphNode {
            id: format!("missing:{c}"),
            label: url.rsplit('/').next().unwrap_or(url).to_string(),
            kind: "missing".into(),
            lines: None,
            layer: 0,
            order: 0,
            meta: vec![MetaItem {
                key: "url",
                value: c.clone(),
                href: None,
            }],
            href: None,
        });
    }
    Some(Graph::laid_out(nodes, edges))
}

// ---------------------------------------------------------------- views

/// A canonical reference and, when it resolves on this endpoint, its page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Linked {
    pub(crate) canonical: String,
    pub(crate) label: String,
    pub(crate) href: Option<String>,
}

pub(crate) fn link(canonical: &str, resolver: &Resolver<'_>) -> Linked {
    let found = resolver.resolve(canonical);
    Linked {
        canonical: canonical.to_string(),
        label: found
            .map(|a| a.title.clone().unwrap_or_else(|| a.name.clone()))
            .unwrap_or_else(|| {
                let (u, _) = split_canonical(canonical);
                u.rsplit('/').next().unwrap_or(u).to_string()
            }),
        href: found.map(|a| a.href.clone()),
    }
}

/// An `Expression` (criteria, condition, dynamic value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExprView {
    pub(crate) expression: String,
    pub(crate) language: String,
    pub(crate) description: Option<String>,
    /// The define this expression names, on the library page.
    pub(crate) href: Option<String>,
}

fn is_identifier_language(language: &str) -> bool {
    let l = language.split(';').next().unwrap_or("").trim();
    l == "text/cql-identifier" || l == "text/cql.identifier"
}

/// An Expression; `library_href` is the page of the artifact's primary
/// library, which a `text/cql-identifier` expression names a define of.
pub(crate) fn expr_view(e: &Value, library_href: Option<&str>) -> Option<ExprView> {
    let expression = str_of(e, "expression")
        .map(str::to_string)
        .or_else(|| str_of(e, "reference").map(str::to_string))?;
    let language = str_of(e, "language").unwrap_or("").to_string();
    // `text/cql` with a bare name is also a define reference in practice.
    let names_define = is_identifier_language(&language)
        || (language.starts_with("text/cql")
            && !language.contains("expression")
            && !expression.contains(['(', '\n', '.', '=']));
    let href = library_href.filter(|_| names_define).map(|lib| {
        let q: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("define", &expression)
            .finish();
        format!("{lib}?{q}#cql-graph")
    });
    Some(ExprView {
        expression,
        language,
        description: str_of(e, "description").map(str::to_string),
        href,
    })
}

fn concept_text(c: &Value) -> Option<String> {
    str_of(c, "text").map(str::to_string).or_else(|| {
        c.get("coding")
            .and_then(Value::as_array)?
            .iter()
            .find_map(|cd| str_of(cd, "display").or_else(|| str_of(cd, "code")))
            .map(str::to_string)
    })
}

fn concept_code(c: &Value) -> Option<String> {
    c.get("coding")
        .and_then(Value::as_array)?
        .iter()
        .find_map(|cd| str_of(cd, "code"))
        .map(str::to_string)
}

/// Shared header facts of an artifact page.
#[derive(Clone, Debug, Default)]
pub(crate) struct Header {
    pub(crate) name: String,
    pub(crate) title: Option<String>,
    pub(crate) url: Option<String>,
    pub(crate) version: Option<String>,
    pub(crate) status: String,
    pub(crate) description: Option<String>,
    pub(crate) libraries: Vec<Linked>,
}

pub(crate) fn header(r: &Value, resolver: &Resolver<'_>) -> Header {
    let id = str_of(r, "id").unwrap_or("").to_string();
    Header {
        name: str_of(r, "name")
            .or_else(|| str_of(r, "title"))
            .unwrap_or(&id)
            .to_string(),
        title: str_of(r, "title").map(str::to_string),
        url: str_of(r, "url").map(str::to_string),
        version: str_of(r, "version").map(str::to_string),
        status: str_of(r, "status").unwrap_or("").to_string(),
        description: str_of(r, "description").map(|d| truncate(d, 1200)),
        libraries: r
            .get("library")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|c| link(c, resolver))
            .collect(),
    }
}

/// One population (or stratifier / supplemental data element).
#[derive(Clone, Debug)]
pub(crate) struct PopulationView {
    pub(crate) code: String,
    pub(crate) display: String,
    pub(crate) description: Option<String>,
    pub(crate) criteria: Option<ExprView>,
}

#[derive(Clone, Debug)]
pub(crate) struct GroupView {
    pub(crate) label: String,
    pub(crate) description: Option<String>,
    pub(crate) scoring: Option<String>,
    pub(crate) populations: Vec<PopulationView>,
    pub(crate) stratifiers: Vec<PopulationView>,
}

#[derive(Clone, Debug)]
pub(crate) struct MeasureView {
    pub(crate) header: Header,
    pub(crate) scoring: Option<String>,
    pub(crate) improvement: Option<String>,
    pub(crate) types: Vec<String>,
    pub(crate) groups: Vec<GroupView>,
    pub(crate) supplemental: Vec<PopulationView>,
}

fn population(p: &Value, lib: Option<&str>) -> PopulationView {
    let code = p.get("code");
    let criteria = p.get("criteria").and_then(|c| expr_view(c, lib));
    PopulationView {
        code: code.and_then(concept_code).unwrap_or_default(),
        display: code
            .and_then(concept_text)
            .or_else(|| str_of(p, "id").map(str::to_string))
            .or_else(|| criteria.as_ref().map(|c| c.expression.clone()))
            .unwrap_or_default(),
        description: str_of(p, "description").map(|d| truncate(d, 600)),
        criteria,
    }
}

pub(crate) fn measure_view(m: &Value, resolver: &Resolver<'_>) -> MeasureView {
    let header = header(m, resolver);
    let lib = header.libraries.first().and_then(|l| l.href.clone());
    let lib = lib.as_deref();
    let groups = m
        .get("group")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, g)| GroupView {
            label: str_of(g, "id")
                .map(str::to_string)
                .or_else(|| g.get("code").and_then(concept_text))
                .unwrap_or_else(|| format!("{}", i + 1)),
            description: str_of(g, "description").map(|d| truncate(d, 800)),
            scoring: g.get("scoring").and_then(concept_text),
            populations: g
                .get("population")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|p| population(p, lib))
                .collect(),
            stratifiers: g
                .get("stratifier")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|p| population(p, lib))
                .collect(),
        })
        .collect();
    MeasureView {
        scoring: m.get("scoring").and_then(concept_text),
        improvement: m.get("improvementNotation").and_then(concept_text),
        types: m
            .get("type")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(concept_text)
            .collect(),
        groups,
        supplemental: m
            .get("supplementalData")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|p| population(p, lib))
            .collect(),
        header,
    }
}

/// One action of a PlanDefinition, flattened with its depth.
#[derive(Clone, Debug)]
pub(crate) struct ActionRow {
    /// Nesting depth, capped at 6 (a CSS class per level).
    pub(crate) depth: usize,
    pub(crate) title: String,
    pub(crate) description: Option<String>,
    pub(crate) conditions: Vec<(String, ExprView)>,
    pub(crate) dynamic_values: Vec<(String, ExprView)>,
    pub(crate) definition: Option<Linked>,
    pub(crate) selection: Option<String>,
    pub(crate) triggers: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct PlanView {
    pub(crate) header: Header,
    pub(crate) plan_type: Option<String>,
    pub(crate) actions: Vec<ActionRow>,
    /// Actions beyond the cap that were not listed.
    pub(crate) truncated: bool,
}

const MAX_ACTIONS: usize = 400;

fn actions(
    list: &Value,
    depth: usize,
    lib: Option<&str>,
    resolver: &Resolver<'_>,
    out: &mut Vec<ActionRow>,
) -> bool {
    for a in list.as_array().into_iter().flatten() {
        if out.len() >= MAX_ACTIONS {
            return true;
        }
        let conditions = a
            .get("condition")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| {
                let kind = str_of(c, "kind").unwrap_or("applicability").to_string();
                Some((kind, expr_view(c.get("expression")?, lib)?))
            })
            .collect();
        let dynamic_values = a
            .get("dynamicValue")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| {
                let path = str_of(d, "path").unwrap_or("").to_string();
                Some((path, expr_view(d.get("expression")?, lib)?))
            })
            .collect();
        let title = str_of(a, "title")
            .map(str::to_string)
            .or_else(|| {
                a.get("code")
                    .and_then(|c| c.as_array()?.first().and_then(concept_text))
            })
            .or_else(|| str_of(a, "id").map(str::to_string))
            .unwrap_or_default();
        out.push(ActionRow {
            depth: depth.min(6),
            title,
            description: str_of(a, "description").map(|d| truncate(d, 400)),
            conditions,
            dynamic_values,
            definition: str_of(a, "definitionCanonical").map(|c| link(c, resolver)),
            selection: str_of(a, "selectionBehavior").map(str::to_string),
            triggers: a
                .get("trigger")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|t| {
                    str_of(t, "name")
                        .or_else(|| str_of(t, "type"))
                        .map(str::to_string)
                })
                .collect(),
        });
        if let Some(sub) = a.get("action")
            && actions(sub, depth + 1, lib, resolver, out)
        {
            return true;
        }
    }
    false
}

pub(crate) fn plan_view(p: &Value, resolver: &Resolver<'_>) -> PlanView {
    let header = header(p, resolver);
    let lib = header.libraries.first().and_then(|l| l.href.clone());
    let mut rows = Vec::new();
    let truncated = p
        .get("action")
        .is_some_and(|a| actions(a, 0, lib.as_deref(), resolver, &mut rows));
    PlanView {
        plan_type: p.get("type").and_then(concept_text),
        actions: rows,
        truncated,
        header,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn measure() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/cql/measure-exm124.json")).unwrap()
    }

    fn plan() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/cql/plandefinition-who-bcg.json"
        ))
        .unwrap()
    }

    fn lib(id: &str, url: &str, version: Option<&str>) -> Artifact {
        let mut r = json!({"resourceType": "Library", "id": id, "url": url, "name": id, "status": "active"});
        if let Some(v) = version {
            r["version"] = json!(v);
        }
        summarize("Library", &r).unwrap()
    }

    #[test]
    fn summaries_collect_dependencies() {
        let m = summarize("Measure", &measure()).unwrap();
        assert_eq!(m.href, "/ui/cql/measure/EXM124-FHIR");
        assert_eq!(
            m.deps,
            vec![(
                DepKind::Library,
                "http://hl7.org/fhir/us/cqfmeasures/Library/EXM124-FHIR".to_string()
            )]
        );
        let p = summarize("PlanDefinition", &plan()).unwrap();
        assert!(p.deps.contains(&(
            DepKind::Action,
            "http://smart.who.int/immunizations/ActivityDefinition/IMMZD2DTCR".to_string()
        )));
        let l = summarize(
            "Library",
            &json!({"id": "L", "relatedArtifact": [
                {"type": "depends-on", "resource": "http://x/Library/FHIRHelpers|4.0.1"},
                {"type": "depends-on", "resource": "http://loinc.org"},
                {"type": "documentation", "resource": "http://x/Library/Doc"}]}),
        )
        .unwrap();
        assert_eq!(l.deps.len(), 1);
        assert!(summarize("Library", &json!({"id": "bad id"})).is_none());
    }

    #[test]
    fn resolver_prefers_the_exact_version() {
        let all = vec![
            lib("a", "http://x/Library/A", Some("1")),
            lib("b", "http://x/Library/A", Some("2")),
        ];
        let r = Resolver::new(&all);
        assert_eq!(r.resolve("http://x/Library/A|2").unwrap().id, "b");
        assert_eq!(r.resolve("http://x/Library/A").unwrap().id, "a");
        assert_eq!(r.resolve("http://x/Library/A|9").unwrap().id, "a");
        assert!(r.resolve("http://x/Library/B").is_none());
    }

    #[test]
    fn filter_matches_text_type_and_package() {
        let a = lib(
            "chf",
            "http://hl7.org/fhir/uv/cpg/Library/CHF",
            Some("2.0.0"),
        );
        let mut f = Filter {
            q: "cpg/library".into(),
            ..Filter::default()
        };
        assert!(f.keeps(&a));
        f.resource_type = Some("Measure".into());
        assert!(!f.keeps(&a));
        f.resource_type = None;
        f.package = Some(["http://hl7.org/fhir/uv/cpg/Library/CHF|2.0.0".to_string()].into());
        assert!(f.keeps(&a));
        f.package = Some(BTreeSet::new());
        assert!(!f.keeps(&a));
    }

    #[test]
    fn relationship_graph_adds_targets_and_missing_nodes() {
        let all = vec![
            summarize("Measure", &measure()).unwrap(),
            lib(
                "EXM124-FHIR",
                "http://hl7.org/fhir/us/cqfmeasures/Library/EXM124-FHIR",
                Some("9.0.000"),
            ),
            summarize("PlanDefinition", &plan()).unwrap(),
        ];
        let shown: Vec<&Artifact> = vec![&all[0], &all[2]];
        let g = relationship_graph(&shown, &all).unwrap();
        assert!(g.nodes.iter().any(|n| n.id == "Library/EXM124-FHIR"));
        assert!(
            g.edges
                .iter()
                .any(|e| e.from == "Measure/EXM124-FHIR" && e.to == "Library/EXM124-FHIR")
        );
        assert!(
            g.nodes
                .iter()
                .any(|n| n.kind == "missing" && n.label == "IMMZD2DTCR")
        );
        let m = g
            .nodes
            .iter()
            .find(|n| n.id == "Measure/EXM124-FHIR")
            .unwrap();
        let l = g
            .nodes
            .iter()
            .find(|n| n.id == "Library/EXM124-FHIR")
            .unwrap();
        assert!(m.layer > l.layer);
    }

    #[test]
    fn measure_view_links_criteria_to_defines() {
        let all = vec![lib(
            "EXM124-FHIR",
            "http://hl7.org/fhir/us/cqfmeasures/Library/EXM124-FHIR",
            None,
        )];
        let v = measure_view(&measure(), &Resolver::new(&all));
        assert_eq!(v.scoring.as_deref(), Some("Proportion"));
        assert_eq!(
            v.improvement.as_deref(),
            Some("Increased score indicates improvement")
        );
        assert_eq!(
            v.header.libraries[0].href.as_deref(),
            Some("/ui/cql/library/EXM124-FHIR")
        );
        let ip = &v.groups[0].populations[0];
        assert_eq!(ip.code, "initial-population");
        let c = ip.criteria.as_ref().unwrap();
        assert_eq!(c.expression, "Initial Population");
        assert_eq!(
            c.href.as_deref(),
            Some("/ui/cql/library/EXM124-FHIR?define=Initial+Population#cql-graph")
        );
        assert!(!v.supplemental.is_empty());
    }

    #[test]
    fn plan_view_flattens_actions_with_conditions_and_dynamic_values() {
        let all = vec![lib(
            "IMMZD18SBCGLogic",
            "http://smart.who.int/immunizations/Library/IMMZD18SBCGLogic",
            None,
        )];
        let v = plan_view(&plan(), &Resolver::new(&all));
        let a = &v.actions[0];
        assert_eq!(a.depth, 0);
        assert!(a.title.starts_with("Bacille"));
        let (kind, cond) = &a.conditions[0];
        assert_eq!(kind, "applicability");
        assert!(
            cond.href
                .as_deref()
                .unwrap()
                .starts_with("/ui/cql/library/IMMZD18SBCGLogic?define=Bacille")
        );
        // A cql-expression is shown, not linked.
        let status = a
            .dynamic_values
            .iter()
            .find(|(p, _)| p == "status")
            .unwrap();
        assert_eq!(status.1.expression, "'active'");
        assert!(status.1.href.is_none());
        let def = a.definition.as_ref().unwrap();
        assert!(def.href.is_none());
        assert_eq!(def.label, "IMMZD2DTCR");
    }
}
