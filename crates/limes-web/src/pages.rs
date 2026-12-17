//! The placeholder Overview page and its htmx fragment.

use askama::Template;
use axum::{
    Router,
    extract::Query,
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;

const MAX_NAME_CHARS: usize = 64;
const DEFAULT_NAME: &str = "world";

#[derive(Template)]
#[template(path = "overview.html")]
struct Overview;

#[derive(Template)]
#[template(path = "greeting.html")]
struct Greeting<'a> {
    name: &'a str,
}

#[derive(Deserialize)]
struct GreetingParams {
    name: Option<String>,
}

pub fn routes() -> Router {
    Router::new()
        .route("/", get(overview))
        .route("/fragments/greeting", get(greeting))
}

async fn overview() -> Response {
    render(&Overview)
}

async fn greeting(Query(params): Query<GreetingParams>) -> Response {
    let name = params.name.as_deref().unwrap_or(DEFAULT_NAME);
    if name.chars().count() > MAX_NAME_CHARS {
        return StatusCode::BAD_REQUEST.into_response();
    }
    render(&Greeting { name })
}

fn render(template: &impl Template) -> Response {
    match template.render() {
        Ok(body) => Html(body).into_response(),
        Err(error) => {
            tracing::error!(%error, "template rendering failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn askama_escapes_hostile_input() {
        let hostile = r#"<script>alert("x")</script>' onmouseover='boom"#;
        let html = Greeting { name: hostile }.render().expect("render");
        assert!(!html.contains("<script>"));
        assert!(html.contains(
            "&#60;script&#62;alert(&#34;x&#34;)&#60;/script&#62;&#39; onmouseover=&#39;boom"
        ));
    }
}
