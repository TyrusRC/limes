//! The scope a parser must keep observations inside: root domains (with all their subdomains) and exact IPs.

use std::net::IpAddr;

use crate::error::ParseError;
use crate::sanitize::{MAX_URL_CHARS, clean_text};
use crate::target::{Hostname, IpAddress, url_host};

#[derive(Debug, Clone, Default)]
pub struct Scope {
    root_domains: Vec<Hostname>,
    addresses: Vec<IpAddr>,
    any_name: bool,
    /// Only the listed names themselves, not the names below them.
    exact_names: bool,
}

impl Scope {
    pub fn new(root_domains: Vec<Hostname>, addresses: Vec<IpAddr>) -> Self {
        Self {
            root_domains,
            addresses,
            any_name: false,
            exact_names: false,
        }
    }

    /// Only these names themselves, for hosts whose subdomains belong to someone else.
    pub fn exact(names: Vec<Hostname>, addresses: Vec<IpAddr>) -> Self {
        Self {
            exact_names: true,
            ..Self::new(names, addresses)
        }
    }

    /// Admits every well-formed hostname. Only for passive discovery output, where the names are data to be sorted
    /// into owned hosts and candidates by the inventory's scope gate; never for a scanner that contacts hosts.
    pub fn any_name() -> Self {
        Self {
            any_name: true,
            ..Self::default()
        }
    }

    /// True for a root domain itself and for any label sequence ending in `.<root>`, so `evil-example.com` is
    /// never inside `example.com`.
    pub fn contains_name(&self, name: &Hostname) -> bool {
        self.any_name
            || self.root_domains.iter().any(|root| {
                name == root
                    || (!self.exact_names
                        && name
                            .as_str()
                            .strip_suffix(root.as_str())
                            .is_some_and(|prefix| prefix.ends_with('.')))
            })
    }

    pub fn contains_address(&self, address: IpAddr) -> bool {
        self.addresses.contains(&address)
    }

    /// Normalises a hostname; `Ok(None)` when it is valid but outside the scope.
    pub(crate) fn admit_name(&self, raw: &str) -> Result<Option<Hostname>, ParseError> {
        let name = Hostname::parse(raw).map_err(|_| ParseError::InvalidValue("hostname"))?;
        Ok(self.contains_name(&name).then_some(name))
    }

    /// Normalises a hostname or IP address; `Ok(None)` when it is valid but outside the scope.
    pub(crate) fn admit_host(&self, raw: &str) -> Result<Option<String>, ParseError> {
        if let Ok(address) = IpAddress::parse(raw) {
            return Ok(self
                .contains_address(address.as_ip())
                .then(|| address.to_string()));
        }
        Ok(self.admit_name(raw)?.map(|name| name.to_string()))
    }

    /// The cleaned URL if its real host is inside the scope. Cleaning comes first so what is checked is what is
    /// stored.
    pub(crate) fn admit_url(&self, raw: &str) -> Option<String> {
        let url = clean_text(raw, MAX_URL_CHARS);
        let host = url_host(&url)?;
        let is_inside = match IpAddress::parse(host) {
            Ok(address) => self.contains_address(address.as_ip()),
            Err(_) => Hostname::parse(host).is_ok_and(|name| self.contains_name(&name)),
        };
        is_inside.then_some(url)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn example_scope() -> Scope {
        Scope::new(
            vec![Hostname::parse("example.com").unwrap()],
            vec!["198.51.100.7".parse().unwrap()],
        )
    }

    #[test]
    fn subdomains_and_root_are_inside_lookalikes_are_not() {
        let scope = example_scope();
        for inside in ["example.com", "WWW.Example.com", "a.b.example.com"] {
            assert!(
                scope.contains_name(&Hostname::parse(inside).unwrap()),
                "{inside}"
            );
        }
        for outside in [
            "evil-example.com",
            "notexample.com",
            "example.com.evil.com",
            "com",
        ] {
            assert!(
                !scope.contains_name(&Hostname::parse(outside).unwrap()),
                "{outside}"
            );
        }
    }

    #[test]
    fn an_exact_scope_leaves_the_names_below_out() {
        let scope = Scope::exact(vec![Hostname::parse("demo.vercel.app").unwrap()], vec![]);
        assert!(scope.admit_url("https://demo.vercel.app/a").is_some());
        for outside in ["x.demo.vercel.app", "vercel.app", "other.vercel.app"] {
            assert_eq!(scope.admit_host(outside).unwrap(), None, "{outside}");
        }
    }

    #[test]
    fn any_name_admits_every_valid_hostname_but_no_address() {
        let scope = Scope::any_name();
        assert!(scope.contains_name(&Hostname::parse("evil-example.com").unwrap()));
        assert_eq!(
            scope.admit_host("a.example.org").unwrap().as_deref(),
            Some("a.example.org")
        );
        assert!(scope.admit_host("bad host").is_err());
        assert!(!scope.contains_address("198.51.100.7".parse().unwrap()));
    }

    #[test]
    fn urls_are_checked_on_their_real_host() {
        let scope = example_scope();
        assert!(scope.admit_url("https://app.example.com:8443/x").is_some());
        assert!(scope.admit_url("http://198.51.100.7/").is_some());
        for outside in [
            "https://evil-example.com/",
            "https://example.com@evil.com/",
            "https://evil.com/?u=https://example.com",
            "http://198.51.100.8/",
            "ftp://example.com/",
        ] {
            assert!(scope.admit_url(outside).is_none(), "{outside}");
        }
    }

    #[test]
    fn admit_host_separates_invalid_from_out_of_scope() {
        let scope = example_scope();
        assert_eq!(
            scope.admit_host("API.example.com").unwrap().as_deref(),
            Some("api.example.com")
        );
        assert_eq!(scope.admit_host("evil.com").unwrap(), None);
        assert!(scope.admit_host("bad host").is_err());
    }
}
