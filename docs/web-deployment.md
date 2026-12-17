# Deploying the web server

- **Plain HTTP is for loopback only.** Without `LIMES_COOKIE_SECURE` the server uses a plain `limes_session` cookie
  only when it is bound to a loopback address. Any other bind turns on the `Secure`, `__Host-` prefixed cookie and
  HSTS; terminate TLS in front of it. Never expose a plain-HTTP listener to a network.
- **A reverse proxy is required in production.** `limes serve` sets a request timeout (30 s), a body-read timeout and
  a body size limit, but it does not set a header-read timeout or a connection cap (axum's `serve` does not expose
  them). Put it behind a proxy (nginx, Caddy, a cloud load balancer) that enforces header and idle timeouts and
  limits connections per client, and list that proxy in `LIMES_TRUSTED_PROXIES` so `X-Real-IP` is believed only
  from it.
- `Origin` checks assume the scheme the cookie profile implies (`https` when Secure is on), so the proxy must pass
  the original `Host` header unchanged.
- Expired sessions are deleted every 10 minutes by a task inside `limes serve`.
