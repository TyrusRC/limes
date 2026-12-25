//! The definition catalogue as data: every id a check can emit, with the wording a person reads. The pipeline seeds
//! these into `finding_definitions`; a test asserts that every emitted id is listed here.

use limes_core::finding::{Category, Label, Severity};

#[derive(Debug, Clone, Copy)]
pub struct Definition {
    pub id: &'static str,
    pub category: Category,
    pub labels: &'static [Label],
    pub title: &'static str,
    pub description: &'static str,
    pub why_it_matters: &'static str,
    pub remediation: &'static str,
    pub default_severity: Severity,
}

/// Looks a definition up by id.
pub fn definition(id: &str) -> Option<&'static Definition> {
    DEFINITIONS.iter().find(|definition| definition.id == id)
}

macro_rules! exposed_service {
    ($id:literal, $label:expr, $severity:expr, $service:literal) => {
        Definition {
            id: concat!("network.exposed_", $id),
            category: Category::Network,
            labels: &[$label],
            title: concat!($service, " is reachable from the internet"),
            description: concat!(
                $service,
                " answers on its standard port on an address of this asset."
            ),
            why_it_matters: "Database and remote-administration services are a leading path to compromise: they \
                are probed constantly, often have weak or default credentials, and their software has a long \
                history of remotely exploitable bugs.",
            remediation: "Close the port to the internet with a firewall or security group, or reach the service \
                through a VPN or an SSH tunnel.",
            default_severity: $severity,
        }
    };
}

use Label::{DatabaseService, ManagementService};
use Severity::{Critical, High, Info, Low, Medium};

pub static DEFINITIONS: &[Definition] = &[
    Definition {
        id: crate::page::PAGE_CHANGED,
        category: Category::Website,
        labels: &[],
        title: "The page was replaced (possible defacement or compromise)",
        description: "Both the title and most of the content of this web page differ from the version accepted \
            earlier. Ordinary edits do not change that much at once.",
        why_it_matters: "A page replaced without your doing can mean the server, the content system or the DNS \
            name is in someone else's hands.",
        remediation: "Look at the page. If the change is yours, accept the new version on this finding. If not, \
            treat it as an incident: take the page offline, restore it from a clean copy and find how it was \
            changed.",
        default_severity: High,
    },
    Definition {
        id: "tls.expired_cert",
        category: Category::Encryption,
        labels: &[Label::InvalidCert],
        title: "The TLS certificate has expired",
        description: "The certificate presented on this port is past its not-after date.",
        why_it_matters: "Browsers and clients refuse or warn about the site, users learn to click through \
            warnings, and automated integrations fail.",
        remediation: "Renew the certificate and deploy it, ideally with automatic renewal.",
        default_severity: High,
    },
    Definition {
        id: "tls.expiring_cert",
        category: Category::Encryption,
        labels: &[],
        title: "The TLS certificate expires within 30 days",
        description: "The certificate presented on this port expires within the next 30 days.",
        why_it_matters: "An unnoticed expiry takes the service offline for clients that validate certificates.",
        remediation: "Renew the certificate before it expires and set up automatic renewal with monitoring.",
        default_severity: Medium,
    },
    Definition {
        id: "tls.weak_protocol",
        category: Category::Encryption,
        labels: &[Label::WeakTls],
        title: "The server accepts an obsolete TLS or SSL protocol",
        description: "SSLv2, SSLv3, TLS 1.0 or TLS 1.1 is accepted on this port.",
        why_it_matters: "These protocol versions have known weaknesses and are deprecated by current standards \
            and by payment-card rules.",
        remediation: "Disable SSLv2, SSLv3, TLS 1.0 and TLS 1.1 and allow only TLS 1.2 or newer.",
        default_severity: Medium,
    },
    Definition {
        id: "tls.self_signed_cert",
        category: Category::Encryption,
        labels: &[Label::InvalidCert],
        title: "The TLS certificate is self-signed",
        description: "The certificate was issued by the same name it certifies, so no public authority vouches for it.",
        why_it_matters: "Clients cannot tell the real server from an impostor, and users are trained to accept \
            certificate warnings.",
        remediation: "Install a certificate from a trusted certificate authority, including the intermediate chain.",
        default_severity: High,
    },
    Definition {
        id: "tls.hostname_mismatch",
        category: Category::Encryption,
        labels: &[Label::InvalidCert],
        title: "The TLS certificate does not cover the hostname",
        description: "None of the names in the certificate match the name of this asset.",
        why_it_matters: "Clients reject the connection, and a certificate for another name can indicate a \
            misrouted or hijacked host.",
        remediation: "Issue a certificate that lists this hostname, or a wildcard that covers it.",
        default_severity: High,
    },
    Definition {
        id: "email.spf_missing",
        category: Category::Email,
        labels: &[Label::EmailSpoofable],
        title: "The domain has no SPF record",
        description: "No TXT record starting with v=spf1 was found.",
        why_it_matters: "Without SPF, receivers cannot tell which servers may send mail for the domain, which \
            makes spoofing and phishing in its name easier.",
        remediation: "Publish an SPF TXT record that lists the servers allowed to send mail for the domain.",
        default_severity: Medium,
    },
    Definition {
        id: "email.spf_permissive",
        category: Category::Email,
        labels: &[Label::EmailSpoofable],
        title: "The SPF record allows any sender",
        description: "The SPF record ends with +all, ?all or a bare all.",
        why_it_matters: "A record that accepts every sender gives no protection against spoofed mail.",
        remediation: "End the SPF record with -all, or ~all while the sender list is still being verified.",
        default_severity: Medium,
    },
    Definition {
        id: "email.dmarc_missing",
        category: Category::Email,
        labels: &[Label::EmailSpoofable],
        title: "The domain has no DMARC record",
        description: "No TXT record starting with v=DMARC1 was found at _dmarc.",
        why_it_matters: "Without DMARC the domain owner gets no reports and cannot tell receivers to reject spoofed mail.",
        remediation: "Publish a DMARC TXT record at _dmarc.<domain>, starting with p=none and reports, then tighten.",
        default_severity: Medium,
    },
    Definition {
        id: "email.dmarc_none",
        category: Category::Email,
        labels: &[Label::EmailSpoofable],
        title: "The DMARC policy is p=none",
        description: "The DMARC record asks receivers to take no action on mail that fails authentication.",
        why_it_matters: "Spoofed mail is still delivered; the policy only produces reports.",
        remediation: "Move the policy to quarantine and then reject once the reports show only legitimate senders.",
        default_severity: Low,
    },
    Definition {
        id: "dns.dangling_cname",
        category: Category::Dns,
        labels: &[Label::DanglingDns],
        title: "A CNAME points at a name that does not exist",
        description: "The target of this hostname's CNAME record no longer resolves (NXDOMAIN).",
        why_it_matters: "A stale record is clutter at best; if the target name can be registered by someone else \
            they can serve content on this hostname.",
        remediation: "Delete the DNS record, or restore the target it points to.",
        default_severity: Medium,
    },
    Definition {
        id: "dns.dangling_ns",
        category: Category::Dns,
        labels: &[Label::DanglingDns],
        title: "A name server of the domain does not exist",
        description: "An NS record points at a name that does not resolve (NXDOMAIN).",
        why_it_matters: "Whoever can register that name answers DNS for the whole domain, and with it web, mail \
            and certificates.",
        remediation: "Remove the NS record at the registrar and in the zone, or restore the name server.",
        default_severity: High,
    },
    Definition {
        id: "dns.dangling_mx",
        category: Category::Dns,
        labels: &[Label::DanglingDns],
        title: "A mail server of the domain does not exist",
        description: "An MX record points at a name that does not resolve (NXDOMAIN).",
        why_it_matters: "Whoever can register that name receives mail sent to the domain, including password \
            resets.",
        remediation: "Remove the MX record or point it at a mail server that exists.",
        default_severity: Medium,
    },
    Definition {
        id: "dns.dangling_spf_include",
        category: Category::Dns,
        labels: &[Label::DanglingDns, Label::EmailSpoofable],
        title: "The SPF record includes a domain that does not exist",
        description: "An include or redirect in the SPF record names a domain that does not resolve (NXDOMAIN).",
        why_it_matters: "Whoever can register that domain decides which servers may send mail as yours.",
        remediation: "Remove the include from the SPF record, or restore the domain.",
        default_severity: Medium,
    },
    Definition {
        id: "dns.caa_missing",
        category: Category::Dns,
        labels: &[],
        title: "No CAA record limits who may issue certificates",
        description: "The root zone publishes no CAA record.",
        why_it_matters: "Any certificate authority may issue certificates for the domain, so a weakness in one of \
            them is enough to obtain one.",
        remediation: "Publish CAA records that name the certificate authorities you use.",
        default_severity: Info,
    },
    Definition {
        id: "dns.dnssec_missing",
        category: Category::Dns,
        labels: &[],
        title: "The zone is not signed with DNSSEC",
        description: "The parent zone holds no DS record for the root domain.",
        why_it_matters: "Resolvers cannot detect forged answers for names in the zone.",
        remediation: "Enable DNSSEC signing at the DNS provider and publish the DS record through the registrar.",
        default_severity: Info,
    },
    Definition {
        id: "dns.takeover_candidate",
        category: Category::Dns,
        labels: &[Label::DanglingDns, Label::TakeoverCapable],
        title: "A CNAME points at a claimable cloud resource that no longer exists",
        description: "The CNAME target belongs to a provider where unclaimed names can be registered by anyone, \
            and nothing is there: the name no longer resolves, or the provider answers that it does not exist.",
        why_it_matters: "An attacker can claim the resource and serve content, steal cookies or send mail as \
            this hostname.",
        remediation: "Delete the DNS record, or recreate the resource at the provider so the name is yours again.",
        default_severity: High,
    },
    Definition {
        id: "web.https_missing",
        category: Category::Website,
        labels: &[Label::PlaintextHttp],
        title: "The site answers over HTTP but not over HTTPS",
        description: "A plain HTTP service responds and no HTTPS service was found for this host.",
        why_it_matters: "Traffic, sessions and credentials cross the network in clear text and can be read or altered.",
        remediation: "Serve the site over HTTPS with a valid certificate and redirect HTTP to it.",
        default_severity: High,
    },
    Definition {
        id: "web.http_no_redirect",
        category: Category::Website,
        labels: &[Label::PlaintextHttp],
        title: "HTTP requests are not redirected to HTTPS",
        description: "The plain HTTP service answers without redirecting to an https:// address.",
        why_it_matters: "Users who type the bare name or follow an old link stay on an unencrypted connection.",
        remediation: "Redirect every HTTP request to the HTTPS version of the same host.",
        default_severity: Medium,
    },
    Definition {
        id: "web.hsts_missing",
        category: Category::Website,
        labels: &[Label::MissingSecurityHeader],
        title: "The HTTPS site does not send Strict-Transport-Security",
        description: "Responses on this HTTPS service carry no Strict-Transport-Security header.",
        why_it_matters: "Browsers keep accepting plain HTTP for the site, which allows downgrade and \
            stripping attacks on a hostile network.",
        remediation: "Send Strict-Transport-Security with a long max-age on all HTTPS responses.",
        default_severity: Medium,
    },
    Definition {
        id: "web.csp_missing",
        category: Category::Website,
        labels: &[Label::MissingSecurityHeader],
        title: "The site does not send a Content-Security-Policy",
        description: "Responses carry no Content-Security-Policy header.",
        why_it_matters: "A policy limits the damage of a cross-site scripting bug by restricting where \
            scripts and other content may load from.",
        remediation: "Define a Content-Security-Policy that allows only the sources the site needs.",
        default_severity: Low,
    },
    Definition {
        id: "web.frame_options_missing",
        category: Category::Website,
        labels: &[Label::MissingSecurityHeader],
        title: "The site can be framed by other sites",
        description: "Responses carry neither X-Frame-Options nor a CSP frame-ancestors directive.",
        why_it_matters: "Another site can embed the pages invisibly and trick users into clicking (clickjacking).",
        remediation: "Send X-Frame-Options or a Content-Security-Policy frame-ancestors directive.",
        default_severity: Low,
    },
    Definition {
        id: "web.content_type_options_missing",
        category: Category::Website,
        labels: &[Label::MissingSecurityHeader],
        title: "The site does not send X-Content-Type-Options: nosniff",
        description: "Responses lack the X-Content-Type-Options header set to nosniff.",
        why_it_matters: "Browsers may guess a content type and run an uploaded file as a script.",
        remediation: "Send X-Content-Type-Options: nosniff on all responses.",
        default_severity: Low,
    },
    Definition {
        id: "web.hsts_weak",
        category: Category::Website,
        labels: &[],
        title: "The Strict-Transport-Security header protects for too short a time",
        description: "The max-age of the header is missing, invalid or shorter than 180 days.",
        why_it_matters: "Browsers forget the rule quickly or ignore it, so a later visit can again start over plain HTTP and be intercepted.",
        remediation: "Send Strict-Transport-Security with max-age of at least 15552000 seconds; a year is usual.",
        default_severity: Low,
    },
    Definition {
        id: "web.csp_weak",
        category: Category::Website,
        labels: &[],
        title: "The Content-Security-Policy does not limit scripts",
        description: "The policy has no script-src or default-src, or it allows inline script or script from any host.",
        why_it_matters: "An injected script would still run, so the policy does not contain a cross-site scripting bug.",
        remediation: "Set script-src to your own sources and use nonces or hashes instead of 'unsafe-inline' and wildcards.",
        default_severity: Low,
    },
    Definition {
        id: "web.referrer_policy_unsafe",
        category: Category::Website,
        labels: &[],
        title: "Full page addresses are sent to other sites",
        description: "Referrer-Policy is unsafe-url.",
        why_it_matters: "Addresses can carry tokens or private identifiers, and every linked or embedded site receives them, also over plain HTTP.",
        remediation: "Use strict-origin-when-cross-origin or a stricter policy.",
        default_severity: Low,
    },
    Definition {
        id: "web.version_disclosed",
        category: Category::Website,
        labels: &[],
        title: "The server tells which software version it runs",
        description: "The Server or X-Powered-By header names a product with its version number.",
        why_it_matters: "An attacker can look up known weaknesses of that version without probing for them.",
        remediation: "Remove the version from the Server header and do not send X-Powered-By.",
        default_severity: Info,
    },
    Definition {
        id: "web.cookie_no_secure",
        category: Category::Website,
        labels: &[],
        title: "A cookie from an HTTPS page lacks the Secure flag",
        description: "The HTTPS service sets a cookie without the Secure attribute.",
        why_it_matters: "The browser also sends the cookie over plain HTTP, where it can be read or replaced on the way.",
        remediation: "Add the Secure attribute to every cookie set over HTTPS.",
        default_severity: Low,
    },
    Definition {
        id: "web.cookie_no_httponly",
        category: Category::Website,
        labels: &[],
        title: "A session cookie can be read by scripts",
        description: "A cookie that by its name holds a session or login lacks the HttpOnly attribute.",
        why_it_matters: "A cross-site scripting bug could read the cookie and take over the session.",
        remediation: "Add the HttpOnly attribute to session and login cookies.",
        default_severity: Low,
    },
    Definition {
        id: "web.admin_panel",
        category: Category::Website,
        labels: &[Label::AdminPanel],
        title: "An administration interface is reachable from the internet",
        description: "The page reached on this service is an administration panel, judged from its address and title.",
        why_it_matters: "Admin interfaces are high-value targets for password guessing and for exploits of the \
            software behind them, and they rarely need to be public.",
        remediation: "Restrict the interface by network or VPN, or put it behind single sign-on with multi-factor authentication.",
        default_severity: Low,
    },
    Definition {
        id: "web.login_surface",
        category: Category::Website,
        labels: &[Label::LoginSurface],
        title: "A login page is exposed",
        description: "The page reached on this service is a login form, judged from its address and title.",
        why_it_matters: "A login page is where credentials are entered; on its own it is expected, but it makes any weakness of the host more serious.",
        remediation: "Nothing to fix by itself; keep the page on a valid certificate and protect it against password guessing.",
        default_severity: Info,
    },
    exposed_service!("ftp", ManagementService, Medium, "FTP"),
    exposed_service!("telnet", ManagementService, High, "Telnet"),
    exposed_service!("smb", ManagementService, High, "SMB"),
    exposed_service!("rdp", ManagementService, High, "Remote Desktop (RDP)"),
    exposed_service!("vnc", ManagementService, High, "VNC"),
    exposed_service!("docker", ManagementService, Critical, "The Docker API"),
    exposed_service!("mssql", DatabaseService, High, "Microsoft SQL Server"),
    exposed_service!("oracle", DatabaseService, High, "Oracle Database"),
    exposed_service!("mysql", DatabaseService, High, "MySQL"),
    exposed_service!("postgres", DatabaseService, High, "PostgreSQL"),
    exposed_service!("redis", DatabaseService, High, "Redis"),
    exposed_service!("elasticsearch", DatabaseService, High, "Elasticsearch"),
    exposed_service!("memcached", DatabaseService, High, "Memcached"),
    exposed_service!("mongodb", DatabaseService, High, "MongoDB"),
];
