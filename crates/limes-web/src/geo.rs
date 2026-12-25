//! Where an address is (see `limes_checks::geo`) and the outlines the map of the IPs view draws.

pub use limes_checks::geo::{Attribution, GeoIp, Location};

/// The outlines of the countries, from Natural Earth 1:110m (public domain): `(alpha-2 code, SVG path)` in a
/// 720 by 360 equirectangular plane. Small states have no outline at this scale; the table beside the map has them.
pub fn outlines() -> impl Iterator<Item = (&'static str, &'static str)> {
    include_str!("world_map.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_outline_has_a_path() {
        assert!(outlines().count() > 150);
        assert!(outlines().all(|(code, path)| code.len() <= 2 && path.starts_with('M')));
    }
}
