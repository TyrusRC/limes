use crate::NetError;
use limes_core::ip::is_public_ip;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// A DNS resolver; a trait so the vetting rules can be tested without the network.
pub trait Resolve {
    fn lookup(&self, host: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;

    /// TXT, MX, CNAME, NS and name-existence queries for the `dns` stage. Resolvers that cannot answer them keep
    /// this default, which fails closed: no answer, so no fact.
    fn records(
        &self,
        _name: &str,
        _kind: crate::RecordKind,
    ) -> impl Future<Output = io::Result<crate::RecordAnswer>> + Send {
        async { Err(io::Error::from(io::ErrorKind::Unsupported)) }
    }
}

/// The operating system's resolver (A and AAAA), plus record queries through the system's DNS servers.
pub struct SystemResolver;

impl Resolve for SystemResolver {
    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let addresses = tokio::net::lookup_host((host, 0)).await?;
        Ok(addresses.map(|address| address.ip()).collect())
    }

    async fn records(
        &self,
        name: &str,
        kind: crate::RecordKind,
    ) -> io::Result<crate::RecordAnswer> {
        static RESOLVER: std::sync::OnceLock<io::Result<crate::SystemRecordResolver>> =
            std::sync::OnceLock::new();
        match RESOLVER.get_or_init(crate::SystemRecordResolver::new) {
            Ok(resolver) => resolver.query(name, kind).await,
            Err(error) => Err(io::Error::new(
                error.kind(),
                "the DNS resolver is not available",
            )),
        }
    }
}

/// Resolves `host` and returns its addresses only if **every** one is public. A lookup failure, a timeout and an
/// empty answer are all refusals, so a name that resolves to a mix of public and internal addresses (DNS rebinding
/// setups) is refused as a whole.
pub async fn resolve_vetted<R: Resolve>(resolver: &R, host: &str) -> Result<Vec<IpAddr>, NetError> {
    let addresses = tokio::time::timeout(DNS_TIMEOUT, resolver.lookup(host))
        .await
        .map_err(|_| NetError::DnsFailure)?
        .map_err(|_| NetError::DnsFailure)?;
    if addresses.is_empty() {
        return Err(NetError::DnsFailure);
    }
    if addresses.iter().any(|address| !is_public_ip(*address)) {
        return Err(NetError::HostRefused("resolves to a non-public address"));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(io::Result<Vec<IpAddr>>);

    impl Resolve for Fake {
        async fn lookup(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            match &self.0 {
                Ok(addresses) => Ok(addresses.clone()),
                Err(error) => Err(io::Error::new(error.kind(), "fake")),
            }
        }
    }

    fn answer(addresses: &[&str]) -> Fake {
        Fake(Ok(addresses
            .iter()
            .map(|text| text.parse().unwrap())
            .collect()))
    }

    #[tokio::test]
    async fn all_public_answers_pass() {
        let result = resolve_vetted(
            &answer(&["93.184.216.34", "2606:2800:220:1::1"]),
            "example.com",
        )
        .await;
        assert_eq!(result.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn one_internal_address_among_public_ones_refuses_the_name() {
        for internal in [
            "127.0.0.1",
            "10.0.0.5",
            "169.254.169.254",
            "::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            let result = resolve_vetted(&answer(&["93.184.216.34", internal]), "example.com").await;
            assert!(
                matches!(result, Err(NetError::HostRefused(_))),
                "{internal}"
            );
        }
    }

    #[tokio::test]
    async fn failures_and_empty_answers_are_refusals() {
        let failed = Fake(Err(io::Error::from(io::ErrorKind::NotFound)));
        assert!(matches!(
            resolve_vetted(&failed, "nope.example").await,
            Err(NetError::DnsFailure)
        ));
        assert!(matches!(
            resolve_vetted(&answer(&[]), "empty.example").await,
            Err(NetError::DnsFailure)
        ));
    }
}
