//! Shared fixtures for the graph tests.
#![allow(dead_code)]

use limes_core::asset::AssetKind;
use limes_core::finding::{Category, Confidence, Severity, Source};
use limes_db::findings::{self, NewDefinition, Observation};
use limes_db::users::{self, NewUser};
use limes_db::{assets, projects};
use serde_json::{Value, json};
use sqlx::PgPool;

pub struct Scene {
    pub pool: PgPool,
    pub project: i64,
    pub user: i64,
}

impl Scene {
    pub async fn new(pool: PgPool, name: &str) -> Self {
        let user = users::create(
            &pool,
            &NewUser {
                username: name,
                email: None,
                password_hash: None,
                is_global_admin: false,
            },
        )
        .await
        .unwrap()
        .id;
        let project = projects::create(&pool, name, name, user).await.unwrap().id;
        Self {
            pool,
            project,
            user,
        }
    }

    /// A second project in the same database.
    pub async fn sibling(&self, name: &str) -> Self {
        Self::new(self.pool.clone(), name).await
    }

    pub async fn host(&self, value: &str) -> i64 {
        let created = assets::add_manual(
            &self.pool,
            self.project,
            AssetKind::Hostname,
            value,
            self.user,
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE assets SET scope_tier = 'owned_host', active_authorized = true WHERE id = $1",
        )
        .bind(created.id)
        .execute(&self.pool)
        .await
        .unwrap();
        created.id
    }

    pub async fn bucket(&self, value: &str) -> i64 {
        sqlx::query_scalar(
            "INSERT INTO assets (project_id, kind, value, scope_tier, active_authorized)
             VALUES ($1, 'storage_bucket', $2, 'owned_host', true) RETURNING id",
        )
        .bind(self.project)
        .bind(value)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    pub async fn fact(&self, asset: i64, kind: &str, key: &str, value: Value) {
        let mut connection = self.pool.acquire().await.unwrap();
        assets::record_fact(
            &mut connection,
            self.project,
            asset,
            kind,
            key,
            &value,
            "test",
        )
        .await
        .unwrap();
    }

    /// An open finding of a definition that carries `labels`; returns the finding id.
    pub async fn finding(
        &self,
        asset: i64,
        definition: &str,
        labels: &[&str],
        evidence: Value,
    ) -> i64 {
        let labels: Vec<String> = labels.iter().map(|label| (*label).to_owned()).collect();
        let no_text: &[String] = &[];
        let mut connection = self.pool.acquire().await.unwrap();
        findings::upsert_definition(
            &mut connection,
            &NewDefinition {
                id: definition,
                source: Source::Check,
                category: Category::Website,
                labels: &labels,
                title: definition,
                description: "",
                why_it_matters: "",
                remediation: "",
                default_severity: Severity::Medium,
                scored: true,
                provisional: false,
                informational: false,
                cwe: no_text,
                cve: no_text,
                version: 1,
            },
        )
        .await
        .unwrap();
        findings::record_finding(
            &mut connection,
            self.project,
            &Observation {
                asset_id: asset,
                definition_id: definition,
                location: "tcp:443",
                severity: Severity::Medium,
                confidence: Confidence::Verified,
                evidence: &evidence,
                run_id: None,
            },
        )
        .await
        .unwrap()
        .id
    }

    pub async fn cve(&self, finding: i64, cve: &str, kev: bool, epss: f32) {
        sqlx::query(
            "INSERT INTO cve_intel (cve, kev, epss) VALUES ($1, $2, $3)
             ON CONFLICT (cve) DO UPDATE SET kev = excluded.kev, epss = excluded.epss",
        )
        .bind(cve)
        .bind(kev)
        .bind(epss)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO finding_cves (project_id, finding_id, cve) VALUES ($1, $2, $3)")
            .bind(self.project)
            .bind(finding)
            .bind(cve)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    pub async fn derive_and_evaluate(&self, assets: &[i64]) -> limes_graph::EvaluateStats {
        limes_graph::derive_edges(&self.pool, self.project, assets, None)
            .await
            .unwrap();
        limes_graph::evaluate_combinations(&self.pool, self.project, assets)
            .await
            .unwrap()
    }

    /// (status, severity) of the combination finding of a rule on an asset, if any.
    pub async fn combination(&self, asset: i64, rule: &str) -> Option<(String, i16)> {
        sqlx::query_as("SELECT status, severity FROM findings WHERE project_id = $1 AND asset_id = $2 AND definition_id = $3")
            .bind(self.project)
            .bind(asset)
            .bind(rule)
            .fetch_optional(&self.pool)
            .await
            .unwrap()
    }

    pub async fn node_of(&self, asset: i64) -> i64 {
        sqlx::query_scalar("INSERT INTO graph_nodes (project_id, kind, asset_id) VALUES ($1, 'asset', $2)
                            ON CONFLICT (project_id, asset_id) WHERE kind = 'asset' DO UPDATE SET kind = 'asset' RETURNING id")
            .bind(self.project)
            .bind(asset)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn edge(&self, from_asset: i64, to_asset: i64, kind: &str) -> i64 {
        let from = self.node_of(from_asset).await;
        let to = self.node_of(to_asset).await;
        sqlx::query_scalar(
            "INSERT INTO graph_edges (project_id, src_node_id, dst_node_id, kind, source) VALUES ($1, $2, $3, $4, 'test') RETURNING id",
        )
        .bind(self.project)
        .bind(from)
        .bind(to)
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    pub async fn attack_path(
        &self,
        asset: i64,
        rule: &str,
    ) -> Option<(Vec<i64>, Vec<i64>, Vec<i64>)> {
        sqlx::query_as(
            "SELECT p.node_ids, p.edge_ids, p.contributing_finding_ids FROM attack_paths p
             JOIN findings f ON f.project_id = p.project_id AND f.id = p.finding_id
             WHERE p.project_id = $1 AND f.asset_id = $2 AND p.rule_id = $3",
        )
        .bind(self.project)
        .bind(asset)
        .bind(rule)
        .fetch_optional(&self.pool)
        .await
        .unwrap()
    }
}

pub fn dangling_facts() -> Value {
    json!({ "addresses": [], "cnames": ["acme.github.io"] })
}
