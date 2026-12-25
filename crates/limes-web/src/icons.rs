//! The icons of the pages: `icons.svg` is compiled in, and each icon is written into the page as inline SVG, so no
//! request is needed to draw one.

use std::{collections::HashMap, fmt::Display, sync::LazyLock};

use askama::filters::HtmlSafeOutput;

const SPRITE: &str = include_str!("icons.svg");

/// The shapes of every icon by its name.
static SHAPES: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    SPRITE
        .split("<symbol id=\"")
        .skip(1)
        .filter_map(|symbol| {
            let (name, rest) = symbol.split_once('"')?;
            let (_, shapes) = rest.split_once('>')?;
            Some((name, shapes.split_once("</symbol>")?.0))
        })
        .collect()
});

fn svg(name: &str) -> String {
    let shapes = SHAPES.get(name).copied();
    debug_assert!(shapes.is_some(), "there is no icon {name:?}");
    format!(
        "<svg class=\"icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\">{}</svg>",
        shapes.unwrap_or_default()
    )
}

/// The icon called `name`, which templates write as it is: it holds only what is in `icons.svg`, never the name itself.
pub fn icon(name: impl Display) -> HtmlSafeOutput<String> {
    HtmlSafeOutput(svg(&name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_has_shapes_and_nothing_that_runs() {
        assert_eq!(SHAPES.len(), SPRITE.matches("<symbol ").count());
        for (name, shapes) in SHAPES.iter() {
            assert!(shapes.starts_with('<'), "{name}");
            assert!(!shapes.contains("script") && !shapes.contains("style="));
        }
        assert!(svg("check").contains("M20 6 9 17l-5-5"));
    }
}
