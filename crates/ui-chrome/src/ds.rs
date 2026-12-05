//! View models for the design-system macros (`templates/ds/macros.html`).
//!
//! The macros are the component library both consoles compose pages from
//! (`DESIGN.md` at the repository root is the rulebook). Most macros take
//! plain strings and booleans; the ones that render a *list* — tabs,
//! breadcrumbs, select options, table columns, summary rows, wizard steps —
//! take a slice of the small structs below, so a handler builds the list in
//! Rust and the template never computes anything.
//!
//! Askama macros are expanded at the call site, so these types are only a
//! convention: any struct with the same field names works. Using these keeps
//! both products on one spelling.
//!
//! The templates live in this crate and reach the two consoles through
//! symlinks (`crates/ui/templates/ds`, `crates/hts-ui/templates/ds`), the
//! same arrangement `crates/hts-ui/ui-assets` uses for the stylesheet.

/// One tab of a route-tab strip, an in-page tab bar or a segmented control.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tab {
    /// Where the tab navigates. Tabs are links: they work without JS.
    pub href: String,
    /// Already-localized label.
    pub label: String,
    /// Marks the current tab (`aria-current`).
    pub current: bool,
    /// Optional count badge (already formatted for the locale).
    pub count: Option<String>,
}

impl Tab {
    /// A tab that is not current and has no count.
    pub fn new(href: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            href: href.into(),
            label: label.into(),
            ..Self::default()
        }
    }

    /// Marks this tab current when `current` is true.
    pub fn current(mut self, current: bool) -> Self {
        self.current = current;
        self
    }

    /// Adds a count badge.
    pub fn count(mut self, count: impl Into<String>) -> Self {
        self.count = Some(count.into());
        self
    }
}

/// One breadcrumb. The last crumb (the current page) has no `href`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Crumb {
    /// Link target; `None` for the current page.
    pub href: Option<String>,
    /// Already-localized label.
    pub label: String,
}

impl Crumb {
    /// A linked crumb.
    pub fn link(href: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            href: Some(href.into()),
            label: label.into(),
        }
    }

    /// The current page (unlinked).
    pub fn here(label: impl Into<String>) -> Self {
        Self {
            href: None,
            label: label.into(),
        }
    }
}

/// One option of a select, radio-card group or filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opt {
    /// Submitted value.
    pub value: String,
    /// Already-localized label.
    pub label: String,
    /// Optional description (radio cards show it under the title).
    pub desc: String,
    /// Pre-selected / checked.
    pub selected: bool,
    /// Not selectable.
    pub disabled: bool,
}

impl Opt {
    /// An unselected, enabled option.
    pub fn new(value: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            label: label.into(),
            ..Self::default()
        }
    }

    /// Adds a description line.
    pub fn desc(mut self, desc: impl Into<String>) -> Self {
        self.desc = desc.into();
        self
    }

    /// Marks the option selected when `selected` is true.
    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    /// Marks the option disabled when `disabled` is true.
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// Column sort state for a data-table header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Sort {
    /// Not sortable.
    #[default]
    None,
    /// Sortable, not the active sort.
    Sortable,
    /// Active, ascending.
    Asc,
    /// Active, descending.
    Desc,
}

impl Sort {
    /// The `aria-sort` value, or empty when the column is not the active sort.
    pub fn aria(&self) -> &'static str {
        match self {
            Sort::Asc => "ascending",
            Sort::Desc => "descending",
            Sort::None | Sort::Sortable => "",
        }
    }

    /// Whether the header renders as a sort link.
    pub fn is_sortable(&self) -> bool {
        !matches!(self, Sort::None)
    }
}

/// One data-table column header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Col {
    /// Already-localized header text.
    pub label: String,
    /// Numeric column: right-aligned, tabular figures.
    pub num: bool,
    /// Sort state.
    pub sort: Sort,
    /// Sort link (used when `sort` is sortable).
    pub sort_href: String,
    /// Visually hidden header (e.g. an actions column); still read by AT.
    pub hidden_label: bool,
}

impl Col {
    /// A plain text column.
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            ..Self::default()
        }
    }

    /// A numeric (right-aligned) column.
    pub fn num(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            num: true,
            ..Self::default()
        }
    }

    /// An actions column whose header is only read by assistive tech.
    pub fn actions(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            hidden_label: true,
            ..Self::default()
        }
    }

    /// Makes the header a sort link with the given state.
    pub fn sorted(mut self, sort: Sort, href: impl Into<String>) -> Self {
        self.sort = sort;
        self.sort_href = href.into();
        self
    }
}

/// One row of a definition list / summary panel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row {
    /// Already-localized term.
    pub term: String,
    /// Value text.
    pub value: String,
    /// Render the value in the monospace face (ids, URLs, hashes).
    pub mono: bool,
}

impl Row {
    /// A plain row.
    pub fn new(term: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            term: term.into(),
            value: value.into(),
            mono: false,
        }
    }

    /// A row whose value is monospace.
    pub fn mono(term: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            term: term.into(),
            value: value.into(),
            mono: true,
        }
    }
}

/// One wizard step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Step {
    /// Already-localized label.
    pub label: String,
    /// `done`, `current` or `todo`.
    pub state: &'static str,
}

impl Step {
    /// A step in the given state (`done`, `current`, `todo`).
    pub fn new(label: impl Into<String>, state: &'static str) -> Self {
        Self {
            label: label.into(),
            state,
        }
    }
}

/// The `id` a form-field macro gives its control: the explicit `id` when one
/// is passed, else `f-{name}` (the convention the manager forms already use).
pub fn field_id(id: &str, name: &str) -> String {
    if id.is_empty() {
        format!("f-{name}")
    } else {
        id.to_string()
    }
}

/// The tones the pill, tag, alert and KPI macros accept. Anything else is a
/// review error; [`is_tone`] is what the gallery test checks against.
pub const TONES: [&str; 6] = ["ok", "warn", "danger", "info", "accent", "muted"];

/// Whether `tone` is one of [`TONES`].
pub fn is_tone(tone: &str) -> bool {
    TONES.contains(&tone)
}

/// The icon names `ds::icon` knows (`templates/ds/icons/*.svg`).
pub const ICONS: [&str; 14] = [
    "alert",
    "arrow-right",
    "check",
    "check-circle",
    "chevron-down",
    "chevron-left",
    "external",
    "info",
    "plus",
    "search",
    "sliders",
    "trash",
    "x",
    "x-circle",
];
