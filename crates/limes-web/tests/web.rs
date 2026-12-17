use axum::{
    Router,
    body::Body,
    http::{Request, Response, StatusCode, header},
};
use http_body_util::BodyExt;
use limes_web::{CONTENT_SECURITY_POLICY, WebConfig, router};
use tower::ServiceExt;

const HOST: &str = "limes.example.com";

fn app() -> Router {
    router(WebConfig {
        allowed_hosts: vec![HOST.to_owned()],
    })
}

async fn get(uri: &str, host: &str) -> Response<Body> {
    let request = Request::get(uri)
        .header(header::HOST, host)
        .body(Body::empty())
        .unwrap();
    app().oneshot(request).await.unwrap()
}

async fn body_text(response: Response<Body>) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn header_value<'a>(response: &'a Response<Body>, name: &str) -> &'a str {
    response
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("missing header {name}"))
        .to_str()
        .unwrap()
}

fn assert_security_headers(response: &Response<Body>) {
    assert_eq!(
        header_value(response, "content-security-policy"),
        CONTENT_SECURITY_POLICY
    );
    assert_eq!(header_value(response, "x-content-type-options"), "nosniff");
    assert_eq!(header_value(response, "referrer-policy"), "no-referrer");
    assert_eq!(
        header_value(response, "cross-origin-opener-policy"),
        "same-origin"
    );
    assert!(header_value(response, "permissions-policy").contains("camera=()"));
    assert_eq!(header_value(response, "cache-control"), "no-store");
}

#[test]
fn csp_is_exactly_the_specified_policy() {
    assert_eq!(
        CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; \
base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
}

#[tokio::test]
async fn page_and_fragment_carry_security_headers() {
    for uri in ["/", "/fragments/greeting"] {
        let response = get(uri, HOST).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_security_headers(&response);
    }
}

#[tokio::test]
async fn static_assets_are_served_with_security_headers_and_cacheable() {
    let response = get("/static/app.css", HOST).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_value(&response, "content-security-policy"),
        CONTENT_SECURITY_POLICY
    );
    assert_eq!(header_value(&response, "x-content-type-options"), "nosniff");
    assert!(response.headers().get("cache-control").is_none());
}

#[tokio::test]
async fn page_has_no_inline_script_or_style() {
    let html = body_text(get("/", HOST).await).await.to_ascii_lowercase();
    for script in html.split("<script").skip(1) {
        let tag = script.split('>').next().unwrap();
        assert!(tag.contains("src="), "inline script: <script{tag}>");
    }
    assert!(html.contains("<script src=\"/static/htmx.min.js\""));
    assert!(!html.contains("<style"));
    assert!(!html.contains("style="));
    assert!(!html.contains("javascript:"));
    for attribute in html
        .split_whitespace()
        .filter(|word| word.starts_with("on"))
    {
        assert!(
            !attribute.contains('='),
            "inline event handler: {attribute}"
        );
    }
}

#[tokio::test]
async fn fragment_route_returns_a_fragment_not_a_document() {
    let body = body_text(get("/fragments/greeting?name=Limes", HOST).await).await;
    assert!(body.contains("Hello, Limes."));
    assert!(!body.to_ascii_lowercase().contains("<html"));
}

#[tokio::test]
async fn disallowed_or_malformed_host_is_rejected() {
    let foreign = get("/", "evil.example.org").await;
    assert_eq!(foreign.status(), StatusCode::MISDIRECTED_REQUEST);
    assert_security_headers_present_on_rejection(&foreign);

    let request = Request::get("/").body(Body::empty()).unwrap();
    let missing = app().oneshot(request).await.unwrap();
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);

    assert_eq!(
        get("/", "*").await.status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(get("/", "bad host").await.status(), StatusCode::BAD_REQUEST);
}

fn assert_security_headers_present_on_rejection(response: &Response<Body>) {
    assert_eq!(
        header_value(response, "content-security-policy"),
        CONTENT_SECURITY_POLICY
    );
}

#[tokio::test]
async fn host_match_ignores_case_and_port() {
    assert_eq!(
        get("/", "LIMES.example.com:8443").await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn hostile_query_value_is_escaped_in_the_fragment() {
    let body = body_text(
        get(
            "/fragments/greeting?name=%3Cscript%3Ealert(1)%3C/script%3E%22%27",
            HOST,
        )
        .await,
    )
    .await;
    assert!(!body.contains("<script>"));
    assert!(body.contains("&#60;script&#62;alert(1)&#60;/script&#62;&#34;&#39;"));
}

#[tokio::test]
async fn overlong_name_is_rejected() {
    let uri = format!("/fragments/greeting?name={}", "a".repeat(65));
    assert_eq!(get(&uri, HOST).await.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oversized_request_body_is_rejected() {
    let request = Request::post("/")
        .header(header::HOST, HOST)
        .header(header::CONTENT_LENGTH, 10 * 1024 * 1024)
        .body(Body::empty())
        .unwrap();
    let response = app().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
