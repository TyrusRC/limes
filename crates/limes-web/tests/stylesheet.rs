//! Layout rules that no handler test can see: the stylesheet has to keep up with the templates.

use std::{collections::BTreeSet, fs, path::Path};

const CSS: &str = include_str!("../static/app.css");

#[test]
fn every_kind_of_typed_field_in_a_template_is_styled() {
    let field_rule = CSS
        .lines()
        .find(|line| line.starts_with("input[type=\"text\"]"))
        .expect("the rule that draws form fields");
    let mut used = BTreeSet::new();
    let templates = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    for entry in fs::read_dir(templates).unwrap() {
        let html = fs::read_to_string(entry.unwrap().path()).unwrap();
        for tag in html.split("<input").skip(1) {
            if let Some(value) = tag.split("type=\"").nth(1) {
                used.insert(value.split('"').next().unwrap().to_owned());
            }
        }
    }
    for kind in used {
        if kind == "hidden" || kind == "checkbox" {
            continue;
        }
        assert!(
            field_rule.contains(&format!("input[type=\"{kind}\"]")),
            "{kind}"
        );
    }
}

#[test]
fn a_form_in_a_table_cell_may_wrap() {
    // Without it the Users table was wider than a 1366 pixel window.
    assert!(CSS.contains("td .inline-form { flex-wrap: wrap; }"));
    assert!(CSS.contains("table:has(.row-actions) tbody th:first-child { min-width: 8rem; }"));
}
