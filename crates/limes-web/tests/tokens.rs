//! The `/settings/tokens` page: creation shows the secret once, the list never shows secrets, and a user can only
//! touch their own tokens.

mod support;

use axum::http::StatusCode;
use limes_auth::api_tokens::{self, TokenScope, TokenVerifier};
use sqlx::PgPool;
use support::*;

async fn create(
    app: &TestApp,
    client: &Client,
    name: &str,
    scope: &str,
    days: &str,
) -> axum::http::Response<axum::body::Body> {
    app.post(
        client,
        "/settings/tokens",
        &[("name", name), ("scope", scope), ("lifetime_days", days)],
    )
    .await
}

/// The text inside `<code class="secret">`.
fn secret_of(html: &str) -> String {
    let marker = "<code class=\"secret\">";
    let start = html.find(marker).expect("the secret is shown") + marker.len();
    html[start..].split('<').next().unwrap().to_owned()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_secret_is_shown_once_and_never_listed_again(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    let app = app(pool.clone());
    let client = app.signed_in(alice).await;

    let response = create(&app, &client, "ci <b>pipeline</b>", "read_write", "90").await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = text(response).await;
    let secret = secret_of(&html);
    assert!(secret.starts_with("lmk_") && secret.len() == 56);
    assert!(html.contains("shown only once"));
    assert!(
        html.contains("ci &#60;b&#62;pipeline&#60;/b&#62;"),
        "the name is escaped"
    );

    let listed = text(app.get(&client, "/settings/tokens").await).await;
    assert!(!listed.contains(&secret), "the list never shows the secret");
    assert!(!listed.contains(&secret[13..]), "nor any part of it");
    assert!(listed.contains(&format!("lmk_{}", &secret[4..12])) && listed.contains("read_write"));

    // The token works, and only its hash is in the database.
    TokenVerifier::default()
        .verify(&pool, &secret)
        .await
        .unwrap();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT sha256 FROM api_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, limes_crypto::hash_token_bytes(&secret).to_vec());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn bad_input_is_refused_and_creates_nothing(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    let app = app(pool.clone());
    let client = app.signed_in(alice).await;
    for (name, scope, days) in [
        ("", "read", "30"),
        ("ok", "admin", "30"),
        ("ok", "read", "7"),
        ("ok", "read", "soon"),
        ("a\nb", "read", "30"),
    ] {
        let response = create(&app, &client, name, scope, days).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name:?} {scope} {days}"
        );
        assert!(!text(response).await.contains("lmk_"));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn revoking_works_for_the_owner_and_is_a_no_op_for_anyone_else(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    let bob = user_without_password(&pool, "bob", false).await;
    let app = app(pool.clone());
    let (alice_client, bob_client) = (app.signed_in(alice).await, app.signed_in(bob).await);
    let token = api_tokens::create(&pool, alice, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    let path = format!("/settings/tokens/{}/revoke", token.summary.id);

    let by_bob = app.post(&bob_client, &path, &[]).await;
    assert_eq!(by_bob.status(), StatusCode::SEE_OTHER);
    TokenVerifier::default()
        .verify(&pool, &token.secret)
        .await
        .unwrap();
    // Bob sees none of Alice's tokens.
    assert!(
        !text(app.get(&bob_client, "/settings/tokens").await)
            .await
            .contains(&token.summary.public_id)
    );

    assert_eq!(
        app.post(&alice_client, &path, &[]).await.status(),
        StatusCode::SEE_OTHER
    );
    assert!(
        TokenVerifier::default()
            .verify(&pool, &token.secret)
            .await
            .is_err()
    );
    let html = text(app.get(&alice_client, "/settings/tokens").await).await;
    assert!(html.contains("revoked") && !html.contains("action=\"/settings/tokens/1/revoke\""));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn creating_a_token_needs_a_session_and_the_csrf_token(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    let app = app(pool.clone());
    let mut client = app.signed_in(alice).await;
    client.csrf = Some("wrong".into());
    assert_eq!(
        create(&app, &client, "ci", "read", "30").await.status(),
        StatusCode::FORBIDDEN
    );
    let anonymous = app.anonymous().await;
    assert_eq!(
        create(&app, &anonymous, "ci", "read", "30").await.status(),
        StatusCode::FORBIDDEN
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn connection_snippets_appear_once_with_scope_help(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    let app = app(pool.clone());
    let client = app.signed_in(alice).await;
    let page = text(app.get(&client, "/settings/tokens").await).await;
    assert!(page.contains("read_write") && page.contains("never change anything"));
    assert!(!page.contains("claude mcp add"));

    let html = text(create(&app, &client, "claude", "read", "30").await).await;
    let secret = secret_of(&html);
    let html = html.replace("&#34;", "\"");
    assert!(html.contains(&format!(
        "claude mcp add --transport http limes http://{HOST}/mcp --header \"Authorization: Bearer {secret}\""
    )));
    assert!(html.contains(&format!(
        "claude mcp add limes --env LIMES_MCP_TOKEN={secret} -- limes mcp"
    )));
    assert!(html.contains("/api/v1/projects"));

    let listed = text(app.get(&client, "/settings/tokens").await).await;
    assert!(!listed.contains(&secret) && !listed.contains("claude mcp add"));
}
