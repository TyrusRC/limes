//! The inventory views: how facts are joined and counted, filters, project scope and facts of an unexpected shape.

use limes_core::asset::AssetKind;
use limes_db::inventory::{
    self, AddressFilter, CertificateFilter, PortFilter, ServiceFilter, Slice, TechnologyFilter,
};
use limes_db::users::{self, NewUser};
use limes_db::{assets, projects};
use serde_json::{Value, json};
use sqlx::PgPool;

const ALL: Slice = Slice {
    limit: 100,
    offset: 0,
};

struct Lab {
    pool: PgPool,
    user: i64,
    alpha: i64,
    beta: i64,
}

impl Lab {
    async fn new(pool: PgPool) -> Self {
        let user = users::create(
            &pool,
            &NewUser {
                username: "u",
                email: None,
                password_hash: None,
                is_global_admin: false,
            },
        )
        .await
        .unwrap()
        .id;
        let alpha = projects::create(&pool, "alpha", "Alpha", user)
            .await
            .unwrap()
            .id;
        let beta = projects::create(&pool, "beta", "Beta", user)
            .await
            .unwrap()
            .id;
        for project in [alpha, beta] {
            assets::add_manual(&pool, project, AssetKind::RootDomain, "example.com", user)
                .await
                .unwrap();
        }
        Self {
            pool,
            user,
            alpha,
            beta,
        }
    }

    async fn host(&self, project: i64, name: &str) -> i64 {
        assets::add_manual(&self.pool, project, AssetKind::Hostname, name, self.user)
            .await
            .unwrap()
            .id
    }

    async fn fact(&self, project: i64, asset: i64, kind: &str, key: &str, value: Value) {
        let mut connection = self.pool.acquire().await.unwrap();
        assets::record_fact(&mut connection, project, asset, kind, key, &value, "test")
            .await
            .unwrap();
    }

    /// `days` from now as a certificate date.
    async fn date(&self, days: i32) -> String {
        sqlx::query_scalar(
            "SELECT to_char((now() + make_interval(days => $1)) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
        )
        .bind(days)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn services(&self, filter: ServiceFilter) -> Vec<(String, i32)> {
        inventory::services(&self.pool, self.alpha, &filter, ALL)
            .await
            .unwrap()
            .into_iter()
            .map(|service| (service.host, service.port))
            .collect()
    }
}

fn web(title: &str, technologies: &[&str]) -> Value {
    json!({ "status": 200, "title": title, "technologies": technologies })
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_service_joins_its_web_port_and_certificate_facts(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let a = lab.host(lab.alpha, "a.example.com").await;
    lab.fact(
        lab.alpha,
        a,
        "http",
        "https:443",
        web("Home 100%", &["Nginx:1.24.0", "React"]),
    )
    .await;
    let port = json!({ "address": "198.51.100.7", "service": "http", "product": "nginx", "version": "1.24" });
    lab.fact(lab.alpha, a, "ports", "tcp:443", port).await;
    let ends = lab.date(10).await;
    lab.fact(
        lab.alpha,
        a,
        "tls",
        "443",
        json!({ "subject_cn": "a.example.com", "issuer_cn": "R3", "not_after": ends }),
    )
    .await;
    lab.fact(
        lab.alpha,
        a,
        "ports",
        "tcp:22",
        json!({ "address": "198.51.100.7", "service": "ssh", "product": "OpenSSH", "version": "9.6" }),
    )
    .await;
    lab.fact(
        lab.alpha,
        a,
        "ports",
        "udp:443",
        json!({ "address": "198.51.100.7" }),
    )
    .await;
    // Crawled URLs are not services.
    lab.fact(lab.alpha, a, "http", "url:abc", json!({ "url": "x" }))
        .await;

    let rows = inventory::services(&lab.pool, lab.alpha, &ServiceFilter::default(), ALL)
        .await
        .unwrap();
    let keys: Vec<_> = rows
        .iter()
        .map(|row| (row.port, row.protocol.as_str(), row.service.as_deref()))
        .collect();
    assert_eq!(
        keys,
        [
            (22, "tcp", Some("ssh")),
            (443, "tcp", Some("https")),
            (443, "udp", None)
        ]
    );
    let https = &rows[1];
    assert_eq!(https.asset_id, a);
    assert_eq!(https.status.as_deref(), Some("200"));
    assert_eq!(https.title.as_deref(), Some("Home 100%"));
    assert_eq!(https.technologies, ["Nginx 1.24.0", "React", "nginx 1.24"]);
    assert_eq!(https.certificate_state.as_deref(), Some("30_days"));
    assert_eq!(https.certificate_ends.as_deref(), Some(&ends[..10]));
    assert_eq!(rows[0].certificate_state, None);
    assert_eq!(
        rows[2].certificate_state, None,
        "TLS belongs to the TCP port"
    );

    let text = |text: &str| ServiceFilter {
        search: Some(text.to_owned()),
        ..ServiceFilter::default()
    };
    assert_eq!(lab.services(text("openssh")).await.len(), 1);
    assert_eq!(lab.services(text("0%")).await.len(), 1);
    assert_eq!(lab.services(text("_ome")).await.len(), 0, "no wildcards");
    for (technology, expected) in [("NGINX", 1), ("react", 1), ("ngin", 0), ("openssh", 1)] {
        let filter = ServiceFilter {
            technology: Some(technology.to_owned()),
            ..ServiceFilter::default()
        };
        assert_eq!(lab.services(filter).await.len(), expected, "{technology}");
    }
    let expiring = ServiceFilter {
        certificate: Some("30_days".to_owned()),
        ..ServiceFilter::default()
    };
    assert_eq!(lab.services(expiring).await.len(), 1);
    let other = ServiceFilter {
        is_web: Some(false),
        protocol: Some("udp".to_owned()),
        port: Some(443),
        ..ServiceFilter::default()
    };
    assert_eq!(lab.services(other).await.len(), 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn ports_and_technologies_count_hosts_once(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let a = lab.host(lab.alpha, "a.example.com").await;
    let b = lab.host(lab.alpha, "b.example.com").await;
    // `a` answers on 443 for both tools, `b` was only probed.
    lab.fact(
        lab.alpha,
        a,
        "ports",
        "tcp:443",
        json!({ "address": "198.51.100.7", "service": "http", "product": "nginx" }),
    )
    .await;
    lab.fact(
        lab.alpha,
        a,
        "http",
        "https:443",
        web("", &["Nginx:1.24.0"]),
    )
    .await;
    lab.fact(
        lab.alpha,
        b,
        "http",
        "https:443",
        web("", &["nginx:1.18.0", ":", "Vue.js"]),
    )
    .await;
    lab.fact(lab.alpha, b, "http", "http:80", web("", &["nginx:1.18.0"]))
        .await;
    lab.fact(
        lab.alpha,
        b,
        "cdn",
        "cloudflare",
        json!({ "name": "Cloudflare" }),
    )
    .await;
    lab.fact(
        lab.alpha,
        a,
        "tech",
        "linux-5.x",
        json!({ "kind": "os", "name": "Linux 5.x" }),
    )
    .await;

    let ports = inventory::ports(&lab.pool, lab.alpha, &PortFilter::default(), ALL)
        .await
        .unwrap();
    let counts: Vec<_> = ports.iter().map(|row| (row.port, row.host_count)).collect();
    assert_eq!(counts, [(443, 2), (80, 1)]);
    assert_eq!(ports[0].services, ["https", "https (nginx)"]);
    let nginx = PortFilter {
        search: Some("NGINX".to_owned()),
        ..PortFilter::default()
    };
    let found = inventory::ports(&lab.pool, lab.alpha, &nginx, ALL)
        .await
        .unwrap();
    assert_eq!(
        (found.len(), found[0].host_count),
        (1, 2),
        "the search picks ports, it does not change their count"
    );

    let rows = inventory::technologies(&lab.pool, lab.alpha, &TechnologyFilter::default(), ALL)
        .await
        .unwrap();
    let counts: Vec<_> = rows
        .iter()
        .map(|row| (row.name.to_lowercase(), row.host_count))
        .collect();
    assert_eq!(
        counts,
        [
            ("nginx".to_owned(), 2),
            ("cloudflare".to_owned(), 1),
            ("linux 5.x".to_owned(), 1),
            ("vue.js".to_owned(), 1)
        ]
    );
    assert_eq!(rows[0].versions, ["1.18.0", "1.24.0"]);
    assert_eq!(rows[0].sources, ["service", "web"]);
    let ids: Vec<i64> = rows[0].hosts.iter().map(|host| host.id).collect();
    assert_eq!(ids, [a, b]);
    let os = TechnologyFilter {
        source: Some("os".to_owned()),
        ..TechnologyFilter::default()
    };
    let rows = inventory::technologies(&lab.pool, lab.alpha, &os, ALL)
        .await
        .unwrap();
    assert_eq!((rows.len(), rows[0].name.as_str()), (1, "Linux 5.x"));
    // The link from a host-wide technology leads to the services of its hosts.
    let behind = ServiceFilter {
        technology: Some("Cloudflare".to_owned()),
        ..ServiceFilter::default()
    };
    assert_eq!(lab.services(behind).await.len(), 2);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn certificates_are_sorted_by_expiry_and_bad_dates_are_unknown(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let a = lab.host(lab.alpha, "a.example.com").await;
    for (port, days) in [("443", 200), ("444", 60), ("445", 5), ("446", -5)] {
        let ends = lab.date(days).await;
        let value = json!({ "subject_cn": "a", "issuer_cn": port, "not_after": ends, "self_signed": port == "446" });
        lab.fact(lab.alpha, a, "tls", port, value).await;
    }
    // Dates that look right or not at all must neither fail the query nor count as valid.
    for (port, date) in [
        ("8443", json!("2026-13-45T00:00:00Z")),
        ("8444", json!("infinity")),
        ("8445", json!({ "x": 1 })),
        ("8446", Value::Null),
    ] {
        lab.fact(lab.alpha, a, "tls", port, json!({ "not_after": date }))
            .await;
    }
    let rows = inventory::certificates(&lab.pool, lab.alpha, &CertificateFilter::default(), ALL)
        .await
        .unwrap();
    let states: Vec<_> = rows
        .iter()
        .map(|row| (row.port, row.state.as_str()))
        .collect();
    assert_eq!(
        states,
        [
            (446, "expired"),
            (445, "30_days"),
            (444, "90_days"),
            (443, "later"),
            (8443, "unknown"),
            (8444, "unknown"),
            (8445, "unknown"),
            (8446, "unknown")
        ]
    );
    let filter = CertificateFilter {
        state: Some("expired".to_owned()),
        self_signed_only: true,
        search: Some("446".to_owned()),
        ..CertificateFilter::default()
    };
    let rows = inventory::certificates(&lab.pool, lab.alpha, &filter, ALL)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].self_signed && rows[0].days_left < Some(0));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn certificates_show_the_tls_version_and_the_start_of_validity(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let a = lab.host(lab.alpha, "a.example.com").await;
    let starts = lab.date(-30).await;
    let ends = lab.date(200).await;
    lab.fact(
        lab.alpha,
        a,
        "tls",
        "443",
        json!({ "protocol": "tls12", "not_before": starts, "not_after": ends }),
    )
    .await;
    // A date that does not parse must leave the field unknown rather than fail the query.
    lab.fact(
        lab.alpha,
        a,
        "tls",
        "444",
        json!({ "protocol": "tls10", "not_before": "not a date", "not_after": ends }),
    )
    .await;
    let rows = inventory::certificates(&lab.pool, lab.alpha, &CertificateFilter::default(), ALL)
        .await
        .unwrap();
    let by_port: std::collections::HashMap<i32, _> =
        rows.into_iter().map(|row| (row.port, row)).collect();
    assert_eq!(by_port[&443].tls_version.as_deref(), Some("tls12"));
    assert_eq!(by_port[&443].starts.as_deref(), Some(&starts[..10]));
    assert_eq!(by_port[&444].tls_version.as_deref(), Some("tls10"));
    assert_eq!(by_port[&444].starts, None);

    let by_tls_version = CertificateFilter {
        sort: Some("tls_version".to_owned()),
        ..CertificateFilter::default()
    };
    let rows = inventory::certificates(&lab.pool, lab.alpha, &by_tls_version, ALL)
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|row| row.port).collect::<Vec<_>>(),
        [444, 443],
        "tls10 sorts before tls12"
    );
    let by_starts = CertificateFilter {
        sort: Some("starts".to_owned()),
        ..CertificateFilter::default()
    };
    let rows = inventory::certificates(&lab.pool, lab.alpha, &by_starts, ALL)
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|row| row.port).collect::<Vec<_>>(),
        [443, 444],
        "a known start date sorts before an unreadable one, whichever direction"
    );
    // A key no column of this view offers is ignored, not an error: the default order still applies.
    let foreign = CertificateFilter {
        sort: Some("hosts".to_owned()),
        ..CertificateFilter::default()
    };
    assert_eq!(
        inventory::certificates(&lab.pool, lab.alpha, &foreign, ALL)
            .await
            .unwrap()
            .len(),
        2
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn ports_and_technologies_sort_by_the_chosen_column(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let a = lab.host(lab.alpha, "a.example.com").await;
    let b = lab.host(lab.alpha, "b.example.com").await;
    for (asset, key) in [(a, "tcp:443"), (a, "tcp:80"), (b, "tcp:443")] {
        lab.fact(
            lab.alpha,
            asset,
            "ports",
            key,
            json!({ "address": "198.51.100.7" }),
        )
        .await;
    }
    let default = inventory::ports(&lab.pool, lab.alpha, &PortFilter::default(), ALL)
        .await
        .unwrap();
    assert_eq!(
        default.iter().map(|row| row.port).collect::<Vec<_>>(),
        [443, 80],
        "busiest port first by default"
    );
    let by_port = PortFilter {
        sort: Some("port".to_owned()),
        ..PortFilter::default()
    };
    let sorted = inventory::ports(&lab.pool, lab.alpha, &by_port, ALL)
        .await
        .unwrap();
    assert_eq!(
        sorted.iter().map(|row| row.port).collect::<Vec<_>>(),
        [80, 443],
        "lowest port first when sorted by port"
    );
    // A key that belongs to another pivot is ignored, not an error.
    let foreign = PortFilter {
        sort: Some("host".to_owned()),
        ..PortFilter::default()
    };
    assert_eq!(
        inventory::ports(&lab.pool, lab.alpha, &foreign, ALL)
            .await
            .unwrap()
            .len(),
        2
    );

    lab.fact(lab.alpha, a, "tech", "apache", json!({ "name": "Apache" }))
        .await;
    lab.fact(lab.alpha, b, "tech", "nginx", json!({ "name": "Nginx" }))
        .await;
    let by_name = TechnologyFilter {
        sort: Some("name".to_owned()),
        ..TechnologyFilter::default()
    };
    let rows = inventory::technologies(&lab.pool, lab.alpha, &by_name, ALL)
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(),
        ["Apache", "Nginx"],
        "alphabetical, not by host count, when sorted by name"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn addresses_gather_hosts_and_ports_in_every_spelling(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let a = lab.host(lab.alpha, "a.example.com").await;
    let b = lab.host(lab.alpha, "b.example.com").await;
    lab.fact(
        lab.alpha,
        a,
        "dns",
        "resolution",
        json!({ "addresses": ["198.51.100.7", "nope"], "cnames": [] }),
    )
    .await;
    lab.fact(
        lab.alpha,
        b,
        "dns",
        "addresses",
        json!({ "a": ["198.51.100.7"], "aaaa": ["2001:DB8:0::1"] }),
    )
    .await;
    for port in ["tcp:443", "tcp:8080", "tcp:22"] {
        lab.fact(
            lab.alpha,
            a,
            "ports",
            port,
            json!({ "address": "198.51.100.7" }),
        )
        .await;
    }
    let ip = assets::add_manual(&lab.pool, lab.alpha, AssetKind::Ip, "9.9.9.9", lab.user)
        .await
        .unwrap()
        .id;
    let rows = inventory::addresses(&lab.pool, lab.alpha, &AddressFilter::default(), ALL)
        .await
        .unwrap();
    let addresses: Vec<_> = rows
        .iter()
        .map(|row| (row.address.as_str(), row.host_count))
        .collect();
    assert_eq!(
        addresses,
        [("9.9.9.9", 1), ("198.51.100.7", 2), ("2001:db8::1", 1)]
    );
    assert_eq!(rows[0].hosts[0].id, ip);
    assert_eq!(rows[1].ports, ["22/tcp", "443/tcp", "8080/tcp"]);

    for (filter, expected) in [
        (
            AddressFilter {
                search: Some("B.example".to_owned()),
                ..AddressFilter::default()
            },
            vec!["198.51.100.7", "2001:db8::1"],
        ),
        (
            AddressFilter {
                family: Some(6),
                ..AddressFilter::default()
            },
            vec!["2001:db8::1"],
        ),
        (
            AddressFilter {
                port: Some(22),
                ..AddressFilter::default()
            },
            vec!["198.51.100.7"],
        ),
    ] {
        let rows = inventory::addresses(&lab.pool, lab.alpha, &filter, ALL)
            .await
            .unwrap();
        let found: Vec<_> = rows.iter().map(|row| row.address.as_str()).collect();
        assert_eq!(found, expected, "{filter:?}");
    }

    let by_hosts = AddressFilter {
        sort: Some("hosts".to_owned()),
        ..AddressFilter::default()
    };
    let rows = inventory::addresses(&lab.pool, lab.alpha, &by_hosts, ALL)
        .await
        .unwrap();
    let found: Vec<_> = rows.iter().map(|row| row.address.as_str()).collect();
    assert_eq!(
        found,
        ["198.51.100.7", "9.9.9.9", "2001:db8::1"],
        "the busiest address first, by-address order breaking the tie"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn other_projects_undecided_and_retired_assets_never_show(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let foreign = lab.host(lab.beta, "foreign.example.com").await;
    let candidate = lab.host(lab.alpha, "cand.other.org").await;
    let retired = lab.host(lab.alpha, "old.example.com").await;
    sqlx::query("UPDATE assets SET state = 'retired' WHERE id = $1")
        .bind(retired)
        .execute(&lab.pool)
        .await
        .unwrap();
    for (project, asset) in [
        (lab.beta, foreign),
        (lab.alpha, candidate),
        (lab.alpha, retired),
    ] {
        lab.fact(project, asset, "http", "https:443", web("x", &["Nginx"]))
            .await;
        lab.fact(project, asset, "tls", "443", json!({ "issuer_cn": "R3" }))
            .await;
        lab.fact(
            project,
            asset,
            "ports",
            "tcp:22",
            json!({ "address": "198.51.100.7" }),
        )
        .await;
    }
    let (pool, alpha) = (&lab.pool, lab.alpha);
    let counts = [
        inventory::services(pool, alpha, &ServiceFilter::default(), ALL)
            .await
            .unwrap()
            .len(),
        inventory::ports(pool, alpha, &PortFilter::default(), ALL)
            .await
            .unwrap()
            .len(),
        inventory::technologies(pool, alpha, &TechnologyFilter::default(), ALL)
            .await
            .unwrap()
            .len(),
        inventory::certificates(pool, alpha, &CertificateFilter::default(), ALL)
            .await
            .unwrap()
            .len(),
        inventory::addresses(pool, alpha, &AddressFilter::default(), ALL)
            .await
            .unwrap()
            .len(),
    ];
    assert_eq!(counts, [0; 5]);
    let beta = inventory::services(pool, lab.beta, &ServiceFilter::default(), ALL)
        .await
        .unwrap();
    assert_eq!(beta.len(), 2);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn facts_of_an_unexpected_shape_do_not_break_a_view(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let a = lab.host(lab.alpha, "a.example.com").await;
    for (kind, key, value) in [
        ("http", "https:443", json!([1, 2])),
        (
            "http",
            "https:444",
            json!({ "technologies": "x", "title": 5 }),
        ),
        (
            "http",
            "https:445",
            json!({ "technologies": [null, 3, { "a": 1 }] }),
        ),
        ("http", "https:notaport", json!({})),
        ("ports", "tcp:99999999999", json!({})),
        ("ports", "tcp:25", json!("text")),
        ("tls", "x", json!({})),
        ("tls", "443", json!(null)),
        ("dns", "resolution", json!({ "addresses": { "a": 1 } })),
        ("dns", "addresses", json!("text")),
    ] {
        lab.fact(lab.alpha, a, kind, key, value).await;
    }
    let (pool, alpha) = (&lab.pool, lab.alpha);
    assert_eq!(lab.services(ServiceFilter::default()).await.len(), 4);
    inventory::ports(pool, alpha, &PortFilter::default(), ALL)
        .await
        .unwrap();
    inventory::technologies(pool, alpha, &TechnologyFilter::default(), ALL)
        .await
        .unwrap();
    inventory::certificates(pool, alpha, &CertificateFilter::default(), ALL)
        .await
        .unwrap();
    let addresses = inventory::addresses(pool, alpha, &AddressFilter::default(), ALL)
        .await
        .unwrap();
    assert!(addresses.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_expiry_summary_counts_what_the_certificates_view_lists(pool: PgPool) {
    let lab = Lab::new(pool).await;
    for (name, days) in [("a", -1), ("b", 10), ("c", 60), ("d", 200)] {
        let host = lab.host(lab.alpha, &format!("{name}.example.com")).await;
        let ends = lab.date(days).await;
        lab.fact(lab.alpha, host, "tls", "443", json!({ "not_after": ends }))
            .await;
    }
    let summary = inventory::certificate_expiry(&lab.pool, lab.alpha)
        .await
        .unwrap();
    assert_eq!(
        (
            summary.expired,
            summary.within_30_days,
            summary.within_90_days,
            summary.later
        ),
        (1, 1, 1, 1)
    );
    let other = inventory::certificate_expiry(&lab.pool, lab.beta)
        .await
        .unwrap();
    assert_eq!(other.expired + other.later, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn target_counts_stay_inside_the_project_and_skip_undecided_targets(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let add = async |project: i64, kind: &str, value: &str, tier: &str| -> i64 {
        sqlx::query_scalar(
            "INSERT INTO assets (project_id, kind, value, scope_tier) VALUES ($1, $2, $3, $4)
             ON CONFLICT (project_id, kind, value) DO UPDATE SET scope_tier = excluded.scope_tier
             RETURNING id",
        )
        .bind(project)
        .bind(kind)
        .bind(value)
        .bind(tier)
        .fetch_one(&lab.pool)
        .await
        .unwrap()
    };
    let root = add(lab.alpha, "root_domain", "example.com", "owned_root").await;
    let network = add(lab.alpha, "cidr", "198.51.100.0/24", "owned_host").await;
    let host = lab.host(lab.alpha, "a.example.com").await;
    let address = add(lab.alpha, "ip", "198.51.100.7", "owned_host").await;
    for (asset, port) in [(host, "tcp:22"), (host, "tcp:25"), (address, "tcp:80")] {
        lab.fact(lab.alpha, asset, "ports", port, json!({})).await;
    }
    let ids = [root, network];
    let count = async || {
        let totals = limes_db::targets::totals(&lab.pool, lab.alpha, &ids)
            .await
            .unwrap();
        let services = inventory::services_per_target(&lab.pool, lab.alpha, &ids)
            .await
            .unwrap();
        ids.map(|id| (totals[&id].assets, services[&id]))
    };
    assert_eq!(count().await, [(2, 2), (2, 1)]);

    // The same names, addresses and services in another project.
    add(lab.beta, "cidr", "198.51.100.0/24", "owned_host").await;
    let twin = lab.host(lab.beta, "a.example.com").await;
    let other = lab.host(lab.beta, "b.example.com").await;
    let twin_address = add(lab.beta, "ip", "198.51.100.7", "owned_host").await;
    for asset in [twin, other, twin_address] {
        lab.fact(lab.beta, asset, "ports", "tcp:443", json!({}))
            .await;
    }
    assert_eq!(count().await, [(2, 2), (2, 1)]);

    // One target alone is counted as it is in a list of several.
    for (id, expected) in [(root, 2), (network, 1)] {
        let services = inventory::services_per_target(&lab.pool, lab.alpha, &[id])
            .await
            .unwrap();
        assert_eq!(services[&id], expected);
    }

    let undecided_root = add(lab.alpha, "root_domain", "example.org", "candidate").await;
    let undecided_network = add(lab.alpha, "cidr", "203.0.113.0/24", "rejected").await;
    add(lab.alpha, "hostname", "a.example.org", "owned_host").await;
    add(lab.alpha, "ip", "203.0.113.7", "owned_host").await;
    for id in [undecided_root, undecided_network] {
        for ids in [vec![id], vec![id, root]] {
            let totals = limes_db::targets::totals(&lab.pool, lab.alpha, &ids)
                .await
                .unwrap();
            assert!(!totals.contains_key(&id), "{ids:?}");
        }
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn safe_casts_give_null_for_invalid_text(pool: PgPool) {
    let valid: (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT limes_try_inet('2001:db8::1') IS NOT NULL, limes_try_inet('999.1.1.1') IS NULL,
                limes_try_timestamptz('2026-02-28T00:00:00Z') IS NOT NULL,
                limes_try_timestamptz('2026-02-30T00:00:00Z') IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(valid, (true, true, true, true));
}
