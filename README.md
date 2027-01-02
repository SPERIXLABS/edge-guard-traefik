<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg">
    <img alt="SPERIXLABS LTD" src="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg" height="36">
  </picture>
</p>

# edge-guard-traefik

Zero-dependency **Traefik Proxy Counter-AI & Scanner Trap Middleware Plugin** by **[SPERIXLABS LTD](https://sperixlabs.org)** — bringing the L7 signature, bounded request-body inspection, IPv6 `/64` behavioral correlation, and dynamic OpenAPI/MCP/GraphQL canary deception engine of [`SPERIXLABS/edge-guard`](https://github.com/SPERIXLABS/edge-guard) natively into **Traefik v2.11+ and v3.x** (Docker, Kubernetes IngressRoute, and bare-metal).

> [!WARNING]
> **Safe Rollout:** Set `allowIPs` for your admin/VPN CIDRs and only populate `trustedProxies` with verified upstream load balancer CIDRs (such as Cloudflare or your internal ingress subnet). Start with `mode: observe` if you want to audit `X-Edge-Guard-Observe` headers and logs before enforcing `403` or `429` blocks.

## Capabilities

1. **Compiled Counter-AI & Scanner Signatures (Go RE2, Zero ReDoS):**
   - Generated deterministically from `edge-guard`'s signed `signatures/feed.json` (`14` rule families, `200` positive fixtures, `98` negative fixtures) via `edge-guard-ctl compile --traefik-out`.
   - Detects autonomous offensive AI harnesses (**ARTEX**, **ARTEX-Ultra**, **AntiFox / ScopeWeaver**, **Decepticon**, **Plumb**, **Strix**, **Shannon**, **REA**, **HexStrike**, **CyberStrikeAI**, **RedAmon**, **BugTraceAI**) alongside 46 legacy DAST/fuzzer UAs (`katana`, `nuclei`, `ffuf`, `dalfox`, `xsstrike`, `sqlmap`, `zaproxy`, `commix`, `caido`), coding-agent artifacts (`/AGENTS.md`, `/CLAUDE.md`, `/CODEX.md`, `/.claude/*`, `/.codex/*`, `/.roo/*`, `/.cursor/mcp.json`, `/.aider.conf.yml`), OAST callbacks (`oastify.com`, `interact.sh`, `interactsh.com`, `burpcollaborator.net`, `canarytokens.com`, `bxss.me`, `webhook.site`, `sslip.io`), ChatML/MCP `<|tool_call|>` and fullwidth Unicode prompt smuggling, decimal/hex/octal/IPv6 cloud IMDS SSRF, SQLi inline comment bypasses (`UNION/**/SELECT`), SSTI/EL payloads, `__proto__`, and Python `gASV` pickle payloads.
   - Normalizes RFC 9112 absolute-form proxy URIs, `#` fragments, multi-pass tolerant `%XX` path encodings (preserving literal `+` in paths while surviving malformed `%ZZ` bytes), `;` matrix parameters, dot-segment traversals, and `X-Original-URL` / `X-Rewrite-URL` override headers—plus structural base64url JWT `alg:none` header decoding and inbound AWS IMDSv2 / GCP `Metadata-Flavor: Google` / Azure IMDS header traps.
2. **Bounded Replay-Safe Request Body Inspection (`inspectBodyMaxBytes: 8192`):**
   - Peeks up to `8 KiB` on `POST`, `PUT`, and `PATCH` requests (`application/json`, `application/x-www-form-urlencoded`, `application/graphql`, `text/plain`, `application/xml`, plus malformed `Content-Type` evasion attempts) and restores `req.Body` via an explicit `io.MultiReader` + `origBody.Close()` wrapper so downstream handlers receive the full stream untouched.
   - Skips `multipart/form-data` binary uploads, media streams, WebSockets, and `application/grpc`, while catching `POST` JSON/form exploit payloads and body-smuggled HMAC canary tokens.
3. **IPv4 `/32` & RFC 5952 IPv6 `/64` Behavioral Scoring (`mode: behavioral`):**
   - Correlates weighted recon signals (`/openapi.json` `+30`, `.js.map`/`.ts.map`/`.wasm.map` bundle sweeps `+35`, `/llms.txt` discovery `+15`, trusted upstream `X-JA4-Fingerprint` watch hashes `+35`, and `25s` downstream `4xx` OODA-loop bursts — `12` hits, `+45` score) across 16 sharded, memory-bounded prefix tables (`maxTrackedBuckets`, default `16384`).
   - Single legitimate developer `/openapi.json`, `/llms.txt`, `/graphql`, or DevTools `.js.map` fetches pass untouched, while `/128`-rotating IPv6 agent swarms (`Strix`, `ARTEX-Ultra`) are quarantined across their entire `/64`.
4. **Dynamic OpenAPI Canary Injection & Interactive MCP / GraphQL Decoys (`decoyMode: builtin`):**
   - Injects a per-bucket HMAC-tagged diagnostic endpoint (`/_eg/canary/diag-<btag>`) and watermarked `eg_pat_...` example into uncompressed `200 OK` OpenAPI 3.x / Swagger 2.0 JSON responses (`injectOpenAPICanaries: true`, capped at `2 MiB`, stripping stale `Content-Length`/`ETag` and setting `Cache-Control: no-store, private`). Humans and typed SDK code generators ignore unreferenced `x-internal` paths (`0` FPs), whereas silent-UA agents (`Plumb`, `Shannon`, `Cairn`, `PentAGI`) enumerate discovered routes and self-identify on their next turn (`t=1`).
   - Serves protocol-compliant read-only Model Context Protocol (`2025-06-18` JSON-RPC 2.0 on `/mcp` and `/.well-known/mcp.json`), GraphQL `__schema` introspection (`/internal/graphql`), and developer-portal decoys (`/portal/api/client-register`) dispensing constant-time verifiable HMAC-SHA256 tokens (`eg_pat_...`, `AKIAEG...`, `eg_sess_...`).
5. **WebSocket, SSE & Yaegi v0/v1 Safe:**
   - Pure Go 1.21-compatible standard library (`0` third-party dependencies, `0` CGO/`unsafe` calls, `0` anonymous `http.ResponseWriter` interface embeddings) built for Traefik's embedded Yaegi interpreter.
   - Bypasses `ResponseWriter` wrapping on WebSocket upgrades (`Upgrade: websocket`) and SSE streams (`Accept: text/event-stream`) to avoid upstream [`traefik/yaegi#1600`](https://github.com/traefik/yaegi/issues/1600) while preserving `Unwrap() http.ResponseWriter` for `http.ResponseController`.

## Benchmark & Information-Theoretic Detection Ceiling (`go test -v -race ./...`)

Under a strict **0% false-positive guarantee**, blind single-request (`t=0`) hard-blocking on the 36-event multi-stage trace has an exact theoretical ceiling of **86.1% (`31/36`)** because initial recon fetches like `GET /v3/api-docs` (`python-httpx/0.28.1`) and a single `GET /static/js/main.8a91b2.js.map` (`Chrome/134.0`) are byte-for-byte identical at `t=0` to legitimate SDK generators and developer DevTools checks. Dynamic OpenAPI Canary Injection closes the silent-UA schema gap at `t=1` without breaking real developers:

| Evaluation Suite / Dimension | Result |
| :--- | ---: |
| **Full Campaign Containment (12 Tracked 2026 Offensive AI Harnesses)** | **100.0% (12/12)** |
| **Red-Team Evasion Corpus Recall (OAST, IMDS, SQLi, SSTI, JWT, Path/Encoding)** | **100.0% (137/137)** |
| **Per-Event `t=0` Hard-Block Rate on Original 36-Event Trace (Strict 0% FP Ceiling)** | **86.1% (31/36)** |
| **Per-Event `t=1` Attribution with Dynamic OpenAPI Canary Injection (`injectOpenAPICanaries`)** | **94.4% (34/36)** |
| **False Positives Across 20 Live SDK/ACME/GraphQL Checks & 98 Benign Negative Fixtures** | **0 (0.0%)** |

## Installation

### 1. Traefik Static Configuration (`traefik.yml`)

#### Option A — Traefik Plugin Catalog (`plugins.traefik.io`)

```yaml
experimental:
  plugins:
    edgeguard:
      moduleName: "github.com/SPERIXLABS/edge-guard-traefik"
      version: "v1.1.1"
```

Or via Traefik CLI flags:

```text
--experimental.plugins.edgeguard.modulename=github.com/SPERIXLABS/edge-guard-traefik
--experimental.plugins.edgeguard.version=v1.1.1
```

#### Option B — Offline / Air-Gapped Local Mode (`experimental.localPlugins`)

Place this repository at `./plugins-local/src/github.com/SPERIXLABS/edge-guard-traefik` relative to the Traefik working directory (or run `make smoke-up` using [`examples/docker-compose.yml`](examples/docker-compose.yml)):

```yaml
experimental:
  localPlugins:
    edgeguard:
      moduleName: "github.com/SPERIXLABS/edge-guard-traefik"
```

### 2. Dynamic Configuration

#### File Provider (`dynamic/edgeguard.yml`)

```yaml
http:
  middlewares:
    edge-guard:
      plugin:
        edgeguard:
          enabled: true
          mode: behavioral
          blockStatusCode: 403
          retryAfterSeconds: 60
          decoyMode: builtin
          injectOpenAPICanaries: true
          inspectBodyMaxBytes: 8192
          allowIPs:
            - "127.0.0.1/32"
          trustedProxies: []
          banThresholdScore: 100
          windowSeconds: 120
          banDurationSeconds: 3600
          oodaBurst4xxCount: 12
          oodaBurstWindowSeconds: 25
          oodaBurstScoreBonus: 45
          maxTrackedBuckets: 16384
          logTraps: true
          logFormat: text

  routers:
    api-router:
      rule: "Host(`api.example.com`)"
      service: api-service
      middlewares:
        - edge-guard
```

#### Docker Compose Labels (Including Slice Syntax)

```yaml
services:
  api:
    image: ghcr.io/example/api:latest
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.api.rule=Host(`api.example.com`)"
      - "traefik.http.routers.api.middlewares=edge-guard@docker"
      - "traefik.http.middlewares.edge-guard.plugin.edgeguard.enabled=true"
      - "traefik.http.middlewares.edge-guard.plugin.edgeguard.mode=behavioral"
      - "traefik.http.middlewares.edge-guard.plugin.edgeguard.decoyMode=builtin"
      - "traefik.http.middlewares.edge-guard.plugin.edgeguard.injectOpenAPICanaries=true"
      - "traefik.http.middlewares.edge-guard.plugin.edgeguard.inspectBodyMaxBytes=8192"
      - "traefik.http.middlewares.edge-guard.plugin.edgeguard.allowIPs[0]=127.0.0.1/32"
      - "traefik.http.middlewares.edge-guard.plugin.edgeguard.trustedProxies[0]=172.18.0.0/16"
```

#### Kubernetes (`traefik.io/v1alpha1` Middleware CRD)

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: edge-guard
  namespace: default
spec:
  plugin:
    edgeguard:
      enabled: true
      mode: behavioral
      blockStatusCode: 403
      decoyMode: builtin
      injectOpenAPICanaries: true
      inspectBodyMaxBytes: 8192
      canarySecret: "replace-with-shared-cluster-hmac-secret"
      trustedProxies:
        - "10.0.0.0/8"
      maxTrackedBuckets: 16384
      logTraps: true
      logFormat: json
```

> [!TIP]
> **Multi-Replica Traefik Clusters:** Set an identical `canarySecret` across your Traefik pods so a canary token dispensed by Pod A (via MCP, GraphQL, or OpenAPI schema injection) is cryptographically recognized and quarantined if replayed against Pod B from a rotated IPv6 `/64`.

## Configuration Reference

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable or bypass the middleware. |
| `mode` | `string` | `"behavioral"` | `"behavioral"` (signatures + body inspection + `/32` & `/64` scoring + OpenAPI canaries + `4xx` OODA bursts), `"native"` (stateless signatures only), or `"observe"` (log + `X-Edge-Guard-Observe` header, never blocks). |
| `blockStatusCode` | `int` | `403` | HTTP status code returned on blocked or quarantined requests (`400–599`; emits `X-Edge-Guard-Request-ID`). |
| `retryAfterSeconds` | `int` | `60` | `Retry-After` response header value in seconds emitted automatically when `blockStatusCode` is `429`. |
| `decoyMode` | `string` | `"builtin"` | `"builtin"` (in-process MCP/GraphQL HMAC decoy), `"proxy"` (forward decoy routes to `decoyUpstreamURL`), or `"block"` (block decoy routes immediately). |
| `decoyUpstreamURL` | `string` | `""` | Upstream HTTP/HTTPS URL of `edge-guard`'s Python `mcp_graphql_decoy.py` daemon when `decoyMode: "proxy"` (cloud metadata hosts are rejected). |
| `canarySecret` | `string` | random 32B | HMAC-SHA256 secret for canary watermarking; set explicitly to verify tokens across multiple Traefik replicas. |
| `injectOpenAPICanaries` | `bool` | `true` | Inject per-bucket `/_eg/canary/diag-<btag>` path and `eg_pat_...` example into uncompressed `200 OK` OpenAPI/Swagger JSON responses (`2 MiB` cap, `behavioral` mode). |
| `inspectBodyMaxBytes` | `int` | `8192` | Maximum bytes peeked (and deterministically restored) on `POST`/`PUT`/`PATCH` JSON, form, XML, plain-text, and GraphQL bodies (`0` disables; capped at `65536`). |
| `trustedProxies` | `[]string` | `[]` | Upstream proxy CIDRs trusted to supply `X-Forwarded-For` (parsed right-to-left against spoofing), `X-Real-IP`, and `ja4Header`. |
| `allowIPs` | `[]string` | `[]` | Admin/VPN IPs or CIDRs exempt from all checks and quarantine. |
| `ja4Header` | `string` | `"X-JA4-Fingerprint"` | Request header inspected for watched offensive harness TLS JA4 hashes when the peer is in `trustedProxies` (or `trustJA4Header: true`). |
| `trustJA4Header` | `bool` | `false` | Explicitly trust `ja4Header` without matching `trustedProxies` (enable only when a local TLS terminator injects `ja4Header` and strips untrusted client headers). |
| `exemptExact` | `[]string` | RFC defaults | Additional lowercase exact paths exempt from inspection when no `X-Original-URL` / `X-Rewrite-URL` header is present (merged with `/.well-known/security.txt`, `/.well-known/mta-sts.txt`, `/healthz`, `/readyz`). |
| `exemptPrefixes` | `[]string` | RFC defaults | Additional lowercase path prefixes exempt from inspection (merged with `/.well-known/acme-challenge/`, `/.well-known/openpgpkey/`). |
| `banThresholdScore` | `int` | `100` | Cumulative score threshold within `windowSeconds` that triggers subnet quarantine. |
| `windowSeconds` | `int` | `120` | Behavioral score aggregation window in seconds. |
| `banDurationSeconds` | `int` | `3600` | Subnet quarantine duration in seconds (`behavioral` mode; reversible TTL protects benign external AI integrations that follow example tokens). |
| `oodaBurst4xxCount` | `int` | `12` | Downstream `400/401/403/404/422` count within `oodaBurstWindowSeconds` that adds `oodaBurstScoreBonus`. |
| `oodaBurstWindowSeconds` | `int` | `25` | Window in seconds for OODA-loop `4xx` burst detection. |
| `oodaBurstScoreBonus` | `int` | `45` | Behavioral score added when a bucket exceeds `oodaBurst4xxCount`. |
| `raceBurstCount` | `int` | `6` | Identical `(method, path)` state-mutating (`POST`/`PUT`/`PATCH`/`DELETE`) requests within `raceBurstWindowMs` that trigger `EG-BEHAVIOR-RACE-BURST` pre-downstream (set `-1` to disable; tracked across 8 per-bucket slots to resist endpoint interleaving). |
| `raceBurstWindowMs` | `int` | `1000` | Tight millisecond window for synchronized single-packet / last-byte mutation burst detection. |
| `raceBurstScoreBonus` | `int` | `100` | Behavioral score added when a bucket reaches `raceBurstCount`. |
| `raceBurstExemptPaths` | `[]string` | `["/graphql"]` | Lowercase exact paths exempt from synchronized mutation burst counting (protects legitimate parallel GraphQL client queries). |
| `authChurnTokens` | `int` | `4` | Distinct SHA-256 credential digests (`Authorization`/`Cookie`/`X-API-Key`) hitting the same path within `authChurnWindowSeconds` that trigger `EG-BEHAVIOR-AUTH-CHURN` (set `-1` to disable; plaintext secrets are never stored or logged). |
| `authChurnWindowSeconds` | `int` | `30` | Window in seconds for multi-identity credential churn correlation. |
| `authChurnScoreBonus` | `int` | `65` | Behavioral score added when a bucket reaches `authChurnTokens`. |
| `graphQLMaxBatch` | `int` | `10` | Maximum JSON batch array items allowed on `POST` GraphQL endpoints before adding `graphQLAbuseScoreBonus` (`-1` disables). |
| `graphQLMaxAliases` | `int` | `15` | Maximum GraphQL field aliases allowed per query before adding `graphQLAbuseScoreBonus` (`-1` disables). |
| `graphQLAbuseScoreBonus` | `int` | `55` | Behavioral score added on GraphQL batching or alias-flood abuse (`__schema`/`__type` introspection scores `+35` so single benign IDE loads pass). |
| `paramFuzz4xxCount` | `int` | `6` | Downstream `400`/`422` validation errors on the same path within `paramFuzzWindowSeconds` that trigger `EG-BEHAVIOR-PARAM-FUZZ` (`-1` disables). |
| `paramFuzzWindowSeconds` | `int` | `15` | Window in seconds for per-endpoint schema/parameter validation-error fuzzing detection. |
| `paramFuzzScoreBonus` | `int` | `55` | Behavioral score added when a bucket reaches `paramFuzz4xxCount`. |
| `ipv6BanPrefixLen` | `int` | `64` | IPv6 prefix length used for behavioral correlation and quarantine. |
| `maxTrackedBuckets` | `int` | `16384` | Hard cap on tracked IPv4 `/32` + IPv6 `/64` buckets across 16 shards (prevents memory exhaustion under distributed floods). |
| `tarpitDelayMs` | `int` | `0` | Optional bounded delay in milliseconds (`0–5000`) applied to canary hits and canary replays before returning `blockStatusCode`. |
| `tarpitMaxConcurrent` | `int` | `128` | Maximum concurrent tarpitted requests before additional hits fail fast. |
| `feedPath` | `string` | `""` | Optional filesystem path to a custom or mined `edge-guard` `feed.json` loaded at startup. |
| `logTraps` | `bool` | `true` | Emit sanitized `EDGE_GUARD_TRAP` events to `stderr`. |
| `logFormat` | `string` | `"text"` | `"text"` (single-line Fail2ban-compatible format) or `"json"` (structured JSON for Loki, Elastic, Datadog, and CloudWatch). |
| `alertWebhookURL` | `string` | `""` | Optional HTTP/HTTPS webhook notified asynchronously on `CRITICAL` `CANARY_TOKEN_REPLAYED` events (cloud metadata hosts are rejected). |

## Local Smoke Testing & Syncing Rules from `SPERIXLABS/edge-guard`

Boot a local `traefik:v3.8` + `traefik/whoami` test stack via Docker Compose:

```bash
make smoke-up
curl -i http://localhost:8080/AGENTS.md
curl -i -X POST http://localhost:8080/mcp -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
make smoke-down
```

Regenerate `rules_gen.go` deterministically from a sibling [`SPERIXLABS/edge-guard`](https://github.com/SPERIXLABS/edge-guard) checkout:

```bash
make sync-rules
make race
```

For host-level Linux defense (`nftables` IPv6 `/64` kernel drops, `fail2ban` jails, `systemd` sandboxing, `sysctl` hardening, and scheduled live `.pcap` signature mining), pair Traefik's `EDGE_GUARD_TRAP` stderr logs with [`SPERIXLABS/edge-guard`](https://github.com/SPERIXLABS/edge-guard).

## License

MIT License — Copyright (c) 2026 SPERIXLABS LTD.
