//! The router wrapper that makes a policy-less route impossible: the only way to add a route is
//! [`PolicyRouter::get`] / [`PolicyRouter::post`] with a [`Policy`], and every route is recorded in a table that
//! tests walk. `docs/ARCHITECTURE-PLAN.md` section 7, invariant 1.

use axum::{
    Router,
    handler::Handler,
    middleware,
    routing::{get as get_method, post as post_method},
};
use tower_http::services::ServeDir;

use crate::{
    AppState,
    policy::{Guard, Policy, enforce},
};

/// One registered route.
#[derive(Clone, Debug)]
pub struct RouteInfo {
    pub method: &'static str,
    pub path: String,
    pub policy: Policy,
}

pub struct PolicyRouter {
    router: Router<AppState>,
    routes: Vec<RouteInfo>,
    state: AppState,
}

impl PolicyRouter {
    pub fn new(state: AppState) -> Self {
        Self {
            router: Router::new(),
            routes: Vec::new(),
            state,
        }
    }

    fn guard(&self, policy: Policy) -> Guard {
        Guard {
            policy,
            state: self.state.clone(),
        }
    }

    fn record(&mut self, method: &'static str, path: &str, policy: Policy) {
        self.routes.push(RouteInfo {
            method,
            path: path.to_owned(),
            policy,
        });
    }

    pub fn get<H, T>(mut self, path: &str, policy: Policy, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        let layer = middleware::from_fn_with_state(self.guard(policy), enforce);
        self.router = self.router.route(path, get_method(handler).layer(layer));
        self.record("GET", path, policy);
        self
    }

    pub fn post<H, T>(mut self, path: &str, policy: Policy, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        let layer = middleware::from_fn_with_state(self.guard(policy), enforce);
        self.router = self.router.route(path, post_method(handler).layer(layer));
        self.record("POST", path, policy);
        self
    }

    /// Serves a directory of static files, which are public by nature.
    pub fn public_static_files(mut self, url_prefix: &str, directory: &str) -> Self {
        self.router = self
            .router
            .nest_service(url_prefix, ServeDir::new(directory));
        self.record("GET", &format!("{url_prefix}/{{file}}"), Policy::Public);
        self
    }

    pub fn finish(self) -> (Router, Vec<RouteInfo>) {
        (self.router.with_state(self.state), self.routes)
    }
}
