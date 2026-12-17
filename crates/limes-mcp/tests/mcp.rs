use std::{net::SocketAddr, sync::Arc};

use limes_mcp::{InMemoryVerifier, MAX_BODY_BYTES, Principal, Project, router};
use rmcp::{
    ServiceExt,
    model::{CallToolRequestParams, ClientConfig},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};

const TOKEN_A: &str = "token-for-project-1";
const TOKEN_B: &str = "token-for-project-2";

async fn spawn_server() -> SocketAddr {
    let verifier = InMemoryVerifier::default()
        .with_token(
            TOKEN_A,
            Principal {
                project_ids: vec![1],
            },
        )
        .with_token(
            TOKEN_B,
            Principal {
                project_ids: vec![2],
            },
        );
    let projects = vec![
        Project {
            id: 1,
            name: "alpha".into(),
        },
        Project {
            id: 2,
            name: "beta".into(),
        },
    ];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(Arc::new(verifier), projects);
    tokio::spawn(async move { axum::serve(listener, app).await });
    addr
}

async fn post_initialize(
    addr: SocketAddr,
    bearer: Option<&str>,
    body: String,
) -> reqwest::StatusCode {
    let mut request = reqwest::Client::new()
        .post(format!("http://{addr}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(body);
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    request.send().await.unwrap().status()
}

fn initialize_body() -> String {
    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#.into()
}

async fn visible_projects(addr: SocketAddr, token: &str) -> String {
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"))
            .auth_header(token),
    );
    let client = ClientConfig::default().serve(transport).await.unwrap();
    let result = client
        .call_tool(CallToolRequestParams::new("list_projects"))
        .await
        .unwrap();
    let _ = client.cancel().await;
    serde_json::to_value(&result).unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn missing_token_is_rejected() {
    let addr = spawn_server().await;
    assert_eq!(post_initialize(addr, None, initialize_body()).await, 401);
}

#[tokio::test]
async fn wrong_token_is_rejected() {
    let addr = spawn_server().await;
    assert_eq!(
        post_initialize(addr, Some("nope"), initialize_body()).await,
        401
    );
}

#[tokio::test]
async fn valid_token_initializes() {
    let addr = spawn_server().await;
    assert_eq!(
        post_initialize(addr, Some(TOKEN_A), initialize_body()).await,
        200
    );
}

#[tokio::test]
async fn each_token_sees_only_its_own_project() {
    let addr = spawn_server().await;
    let for_a = visible_projects(addr, TOKEN_A).await;
    let for_b = visible_projects(addr, TOKEN_B).await;
    assert_eq!(for_a, r#"[{"id":1,"name":"alpha"}]"#);
    assert_eq!(for_b, r#"[{"id":2,"name":"beta"}]"#);
}

#[tokio::test]
async fn oversized_body_is_rejected() {
    let addr = spawn_server().await;
    let body = " ".repeat(MAX_BODY_BYTES + 1);
    assert_eq!(post_initialize(addr, Some(TOKEN_A), body).await, 413);
}
