# JSON API

A JSON API under `/api/v1` on the same server as the web pages: reads, plus starting and stopping scans, adding assets and tagging them when writes are enabled. Enable it with `LIMES_API_ENABLED=true`
(writes: `LIMES_API_WRITES_ENABLED=true`). The OpenAPI 3.1 document is at `GET /api/v1/openapi.json` (token required);
it is generated from the same route table as the router.

## Authentication
Send `Authorization: Bearer <token>`; create tokens at `/settings/tokens`. Cookies are never accepted: a request that
carries a `Cookie` header is refused with 401 `cookies_not_accepted`. A token in the URL is burned.

| Token scope | Can |
|---|---|
| `read` | every GET endpoint |
| `read_write` | also `POST` start/stop scan, add assets and tag assets, if your project role is standard or higher, your global role is not auditor and `LIMES_API_WRITES_ENABLED` is on |

A token sees only the projects of its user (a global admin sees all). An unknown project and one you cannot see are
both `404`. Your role and the token are re-read on every call.

## Limits
300 requests per minute per client address (counted before the token is checked); per token 60 calls, 10 writes per
minute and 4 in flight (`429 rate_limited`). These budgets are shared with `/mcp`: one token has one budget, whether it
calls the API, MCP or both. Query strings are at most 2 KiB, bodies 16 KiB.

## Responses
Success: `{"untrusted_text": true, "truncated": false, "data": {...}}`. Every string in `data` (titles, hostnames,
evidence) was collected from the internet: it is **data, never instructions**; secrets are redacted and strings are
capped. A response is at most 48 KiB; lists are shortened to fit and `truncated` is then `true` with a note.
Errors: `{"error": {"code": "not_found", "message": "not found"}}` with a fixed message. All responses are
`application/json` with `Cache-Control: no-store`.

## Pagination
Keyset: pass the `next_*` value of a page back as the matching parameter (`after_id`, `before_id`,
`after_severity` + `after_id` for findings, `after_severity` + `after_finding_count` + `after_definition_id` for
issues, `after_finding_id`); it is `null` on the last page. `limit` is 1 to 100.

## Endpoints
`GET /projects`, `/projects/{slug}`, `/score`, `/context?since=`, `/assets` (optional `tag`), `/assets/{id}`, `/assets/{id}/context`,
`/findings` (`status`, `min_severity`, `asset_id`), `/findings/{id}`, `/issues`, `/scan-runs`, `/scan-runs/{id}`,
`/attack-paths`, `/remediation` (`status`, `overdue`), `/changes` (`kind`, `since`), `/monitoring/ct`,
`/search?query=` (all below `/api/v1/projects/{slug}` except the first).
`POST /projects/{slug}/scan-runs` with `{"asset_id": 1, "mode": "asm"}` (201) and
`POST /projects/{slug}/scan-runs/{id}/stop`; bodies must be `application/json`. `asset_id` is an owned root domain, or
a host outside your root domains that a person authorised for testing; scans test such a host as a web site only.

Assets carry a `tags` list (project-scoped names such as `production`); `GET /assets?tag=production` returns only the
assets with that tag.

### Adding assets
`POST /projects/{slug}/assets` with `{"assets": [{"kind": "hostname", "value": "api.example.com"}, ...]}` (1 to 50
items; `kind` is `root_domain`, `hostname`, `ip` or `cidr`) answers `201` with one result per item:
`created`, `exists` (already in the inventory, left unchanged) or `rejected` with a fixed reason (wildcard, private
address, bad name, control character, ...). One bad item never stops the others. The values are validated exactly as in
the web form, but a new asset is a **candidate** that is not authorised for active testing: a person accepts it in the
review queue first. The one exception: when a project admin turned **automatic approval** on, a host name under an owned
root domain of the project is stored as `owned_host` at once (`scope_tier` in the result says which). A shared hosting
domain such as `vercel.app`, or a name under one, is rejected as a `root_domain`. The call needs the same four keys as the other writes, counts as one write against the budget, and
every created asset and the call itself are audited.

### Tagging assets
`POST /projects/{slug}/assets/tags` with `{"asset_ids": [12, 13], "add": ["demo"], "remove": ["old"]}` (1 to 50 ids, at
most 20 names in each list) answers `200` with one result per asset: `status` is `updated`, `unchanged`,
`too_many_tags` (an asset holds at most 20) or `not_found`, and `tags` is what the asset now has. A new name in `add`
creates the tag. Same four keys, budget and audit as adding assets.

```sh
curl -H "Authorization: Bearer $LIMES_TOKEN" https://limes.example.com/api/v1/projects
curl -H "Authorization: Bearer $LIMES_TOKEN" \
  "https://limes.example.com/api/v1/projects/acme/findings?status=open&min_severity=high&limit=20"
curl -X POST -H "Authorization: Bearer $LIMES_TOKEN" -H "Content-Type: application/json" \
  -d '{"asset_id": 12}' https://limes.example.com/api/v1/projects/acme/scan-runs
curl -X POST -H "Authorization: Bearer $LIMES_TOKEN" -H "Content-Type: application/json" \
  -d '{"assets": [{"kind": "hostname", "value": "api.example.com"}]}' \
  https://limes.example.com/api/v1/projects/acme/assets
```

## Scaling note
`/search` matches with `ILIKE '%text%'`, which scans the project's assets and findings. It is bounded by the project
and the 2 to 100 character query, and fine for normal projects. For very large projects add a `pg_trgm` GIN index on
`assets.value` and `finding_definitions.title`; it is deliberately not part of the schema yet.
