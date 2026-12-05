//! The shared design-system macros (crates/ui-chrome/templates/ds, linked in
//! as `templates/ds`) compile and render inside the terminology console's own
//! template tree, so HTS pages can compose the same components as HFS.

use askama::Template;
use helios_ui_chrome::ds::{Col, Tab};

#[derive(Template)]
#[template(
    ext = "html",
    source = r#"{% import "ds/macros.html" as ds %}
{%- call ds::page_head("CodeSystems", "Loaded code systems.") %}{% endcall %}
{%- call ds::segmented(tabs, "Views") %}{% endcall %}
{%- call ds::table(cols, "Code systems", true) %}<tr><td>SNOMED CT</td>{% call ds::td_num("358,000") %}{% endcall %}</tr>{% endcall %}"#
)]
struct Smoke {
    tabs: Vec<Tab>,
    cols: Vec<Col>,
}

#[test]
fn ds_macros_render_in_the_hts_template_tree() {
    let html = Smoke {
        tabs: vec![Tab::new("?tab=all", "All").current(true)],
        cols: vec![Col::new("Name"), Col::num("Concepts")],
    }
    .render()
    .unwrap();
    assert!(html.contains(r#"<h1 class="page-head__title ds-page-head__title">CodeSystems</h1>"#));
    assert!(html.contains(r#"class="data-table ds-table ds-table--dense""#));
    assert!(html.contains(r#"<td class="num ds-num">358,000</td>"#));
}
