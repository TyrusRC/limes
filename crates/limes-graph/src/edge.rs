//! Edge and node kinds. A kind is a closed set mirrored by a `CHECK` in the migration, so no free text from a
//! rule file or a request ever reaches SQL as a kind.

use std::str::FromStr;

macro_rules! kind_enum {
    ($(#[$meta:meta])* $name:ident, $label:literal, { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl FromStr for $name {
            type Err = crate::GraphError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value { $($text => Ok(Self::$variant),)+ _ => Err(crate::GraphError::Unknown($label)) }
            }
        }
    };
}

kind_enum!(
    EdgeKind, "edge kind", {
        ResolvesTo => "resolves_to", Cname => "cname", Ns => "ns", Mx => "mx", InCidr => "in_cidr",
        InAsn => "in_asn", Serves => "serves", Runs => "runs", PresentsCert => "presents_cert",
        CertCovers => "cert_covers", FrontedBy => "fronted_by", ReferencesBackend => "references_backend",
        SharesCert => "shares_cert", Favicon => "favicon", Registrant => "registrant",
    }
);

impl EdgeKind {
    /// Whether blast radius follows this kind. Attribution-only kinds say who owns something, not what a
    /// compromise reaches.
    pub fn propagates(self) -> bool {
        !matches!(self, Self::SharesCert | Self::Favicon | Self::Registrant)
    }

    pub fn propagating() -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|kind| kind.propagates())
            .collect()
    }
}

kind_enum!(
    NodeKind, "node kind", {
        Asset => "asset", Service => "service", Tech => "tech", External => "external",
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_and_attribution_kinds_do_not_propagate() {
        for kind in EdgeKind::ALL {
            assert_eq!(kind.as_str().parse::<EdgeKind>().ok(), Some(*kind));
        }
        assert!("nope".parse::<EdgeKind>().is_err());
        assert!(EdgeKind::ResolvesTo.propagates());
        assert!(!EdgeKind::SharesCert.propagates() && !EdgeKind::Favicon.propagates());
        assert_eq!(EdgeKind::propagating().len(), EdgeKind::ALL.len() - 3);
    }
}
