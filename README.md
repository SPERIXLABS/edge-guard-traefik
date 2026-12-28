<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg">
    <img alt="SPERIXLABS LTD" src="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg" height="36">
  </picture>
</p>

# edge-guard-traefik

Zero-dependency **Traefik Proxy Counter-AI & Scanner Trap Middleware Plugin** by **[SPERIXLABS LTD](https://sperixlabs.org)** — bringing the L7 signature, IPv6 `/64` behavioral correlation, and interactive MCP/GraphQL canary deception engine of [`SPERIXLABS/edge-guard` v2.0](https://github.com/SPERIXLABS/edge-guard) natively into **Traefik v2.11+ and v3.x** (Docker, Kubernetes IngressRoute, and bare-metal).

> [!WARNING]
> **Safe Rollout:** Set `allowIPs` for your admin/VPN CIDRs and only populate `trustedProxies` with verified upstream load balancer CIDRs (such as Cloudflare or your internal ingress subnet). Start with `mode: observe` if you want to audit `X-Edge-Guard-Observe` headers and logs before enforcing `403` blocks.

## Capabilities

1. **Compiled Counter-AI & Scanner Signatures (Go RE2, Zero ReDoS):**
   - Generated directly from `edge-guard`'s signed `signatures/feed.json` via `edge-guard-ctl compile --traefik-out`.
   - Catches autonomous LLM pentest harnesses (**ARTEX**, **ARTEX-Ultra**, **Decepticon**, **Plumb**, **Strix**, **Shannon**, **REA**) alongside legacy scanners (`katana`, `nuclei`, `ffuf`, `sqlmap`, `caido`), AI manifest probes (`/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`, `/.well-known/mcp.json`), OAST callbacks (`interact.sh`, `oast.*`, `webhook.site`, `sslip.io`), ChatML `<|im_start|>` delimiter smuggling, `{{7*7}}` SSTI, JWT `alg:none`, `__proto__`, and Python `gASV` pickle payloads.
   - Normalizes RFC 9112 absolute-form proxy URIs, `#` fragments, multi-pass tolerant `%XX` path encodings (preserving literal `+` in paths while surviving malformed `%ZZ` bytes), `;` matrix parameters, and dot-segment traversals before evaluating exemptions or anchored rules.
2. **IPv4 `/32` & RFC 5952 IPv6 `/64` Behavioral Scoring (`mode: behavioral`):**
   - Correlates weighted recon signals (`/openapi.json` `+30`, `.js.map` Wakaru bundle sweeps `+35`, trusted upstream `X-JA4-Fingerprint` watch hashes `+35`, and `25s` downstream `4xx` OODA-loop bursts — `12` hits, `+45` score) across 16 sharded, memory-bounded prefix tables (`maxTrackedBuckets`, default `16384`).
   - Single legitimate developer `/openapi.json`, `/graphql`, or DevTools `.js.map` fetches pass untouched, while `/128`-rotating IPv6 agent swarms (`Strix`, `ARTEX-Ultra`) are quarantined across their entire `/64`.
3. **Stateless HMAC-SHA256 Interactive MCP & GraphQL Decoys (`decoyMode: builtin`):**
   - Serves protocol-compliant read-only Model Context Protocol (`2025-06-18` JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call` on `/mcp` and `/.well-known/mcp.json`), GraphQL `__schema` introspection (`/internal/graphql`), and developer-portal decoys (`/portal/api/client-register`) with **zero CGO or SQLite dependencies**.
   - Dispenses cryptographically tagged HMAC-SHA256 canary credentials (`eg_pat_...` 64-bit MAC, `AKIAEG...` Base32 40-bit MAC, `eg_sess_...` 48-bit MAC) while immediately quarantining the caller from real production routes. When an agent rotates proxies or IPv6 subnets and replays a stolen token anywhere on your ingress, `edge-guard-traefik` verifies the HMAC tag in constant time, logs `CRITICAL` `CANARY_TOKEN_REPLAYED` with `cross_ip_proxy_rotation: true`, fires an optional async webhook, and quarantines the new subnet.
4. **WebSocket, SSE & Yaegi Safe:**
   - Pure Go 1.21-compatible standard library (`0` third-party dependencies, `0` CGO/`unsafe` calls, `0` Go 1.22 loop-capture assumptions) built for Traefik's embedded Yaegi interpreter.
   - Preserves `http.Flusher`, `http.Hijacker`, and `Unwrap() http.ResponseWriter` so WebSockets, gRPC-Web, `http.ResponseController`, and streaming SSE responses work without regression.

## Benchmark Parity (`go test -v -race ./...`)

Verified across the **36 multi-stage offensive AI events** and **20 benign production & SDK developer checks** from `edge-guard` v2.0:

| Metric | Result |
| :--- | ---: |
| **Per-Request Attack Detection Rate (`behavioral` + `/64`)** | **86.1% (31/36)** |
| **Full Campaign Containment (7 Offensive AI Harnesses)** | **7/7** |
| **False Positives on Benign ACME, `/graphql`, `/openapi.json`, Webhooks & SDK Traffic** | **0** |

## Installation

### 1. Traefik Static Configuration (`traefik.yml`)

#### Option A — Traefik Plugin Catalog (`plugins.traefik.io`)

```yaml
experimental:
  plugins:
    edgeguard:
      moduleName: "github.com/SPERIXLABS/edge-guard-traefik"
      version: "v1.0.0"
```

Or via Traefik CLI flags:

```text
--experimental.plugins.edgeguard.modulename=github.com/SPERIXLABS/edge-guard-traefik
--experimental.plugins.edgeguard.version=v1.0.0
```

#### Option B — Offline / Air-Gapped Local Mode (`experimental.localPlugins`)

Place this repository at `./plugins-local/src/github.com/SPERIXLABS/edge-guard-traefik` relative to the Traefik working directory:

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
          decoyMode: builtin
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
      canarySecret: "replace-with-shared-cluster-hmac-secret"
      trustedProxies:
        - "10.0.0.0/8"
      maxTrackedBuckets: 16384
      logTraps: true
```

> [!TIP]
> **Multi-Replica Traefik Clusters:** Set an identical `canarySecret` across your Traefik pods so a canary token dispensed by Pod A is cryptographically recognized and quarantined if replayed against Pod B from a rotated IPv6 `/64`.

## Configuration Reference

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable or bypass the middleware. |
| `mode` | `string` | `"behavioral"` | `"behavioral"` (signatures + `/32` & `/64` scoring + `4xx` OODA bursts), `"native"` (stateless signatures only), or `"observe"` (log + `X-Edge-Guard-Observe` header, never blocks). |
| `blockStatusCode` | `int` | `403` | HTTP status code returned on blocked or quarantined requests (`400–599`). |
| `decoyMode` | `string` | `"builtin"` | `"builtin"` (in-process MCP/GraphQL HMAC decoy), `"proxy"` (forward decoy routes to `decoyUpstreamURL`), or `"block"` (block decoy routes immediately). |
| `decoyUpstreamURL` | `string` | `""` | Upstream HTTP/HTTPS URL of `edge-guard`'s Python `mcp_graphql_decoy.py` daemon when `decoyMode: "proxy"` (link-local cloud metadata IPs are rejected). |
| `canarySecret` | `string` | random 32B | HMAC-SHA256 secret for canary watermarking; set explicitly to verify tokens across multiple Traefik replicas. |
| `trustedProxies` | `[]string` | `[]` | Upstream proxy CIDRs trusted to supply `X-Forwarded-For` (parsed right-to-left against spoofing), `X-Real-IP`, and `ja4Header`. |
| `allowIPs` | `[]string` | `[]` | Admin/VPN IPs or CIDRs exempt from all checks and quarantine. |
| `ja4Header` | `string` | `"X-JA4-Fingerprint"` | Request header inspected for watched offensive harness TLS JA4 hashes when the peer is in `trustedProxies` (or `trustJA4Header: true`). |
| `trustJA4Header` | `bool` | `false` | Explicitly trust `ja4Header` without matching `trustedProxies` (enable only when a local TLS terminator injects `ja4Header` and strips untrusted client headers). |
| `exemptExact` | `[]string` | RFC defaults | Additional lowercase exact paths exempt from inspection (merged with `/.well-known/security.txt`, `/.well-known/mta-sts.txt`, `/healthz`, `/readyz`). |
| `exemptPrefixes` | `[]string` | RFC defaults | Additional lowercase path prefixes exempt from inspection (merged with `/.well-known/acme-challenge/`, `/.well-known/openpgpkey/`). |
| `banThresholdScore` | `int` | `100` | Cumulative score threshold within `windowSeconds` that triggers subnet quarantine. |
| `windowSeconds` | `int` | `120` | Behavioral score aggregation window in seconds. |
| `banDurationSeconds` | `int` | `3600` | Subnet quarantine duration in seconds (`behavioral` mode). |
| `oodaBurst4xxCount` | `int` | `12` | Downstream `400/401/403/404/422` count within `oodaBurstWindowSeconds` that adds `oodaBurstScoreBonus`. |
| `oodaBurstWindowSeconds` | `int` | `25` | Window in seconds for OODA-loop `4xx` burst detection. |
| `oodaBurstScoreBonus` | `int` | `45` | Behavioral score added when a bucket exceeds `oodaBurst4xxCount`. |
| `ipv6BanPrefixLen` | `int` | `64` | IPv6 prefix length used for behavioral correlation and quarantine. |
| `maxTrackedBuckets` | `int` | `16384` | Hard cap on tracked IPv4 `/32` + IPv6 `/64` buckets across 16 shards (prevents memory exhaustion under distributed floods). |
| `tarpitDelayMs` | `int` | `0` | Optional bounded delay in milliseconds (`0–5000`) applied to canary hits and canary replays before returning `blockStatusCode`. |
| `tarpitMaxConcurrent` | `int` | `128` | Maximum concurrent tarpitted requests before additional hits fail fast. |
| `feedPath` | `string` | `""` | Optional filesystem path to a custom or mined `edge-guard` `feed.json` loaded at startup. |
| `logTraps` | `bool` | `true` | Emit single-line sanitized `EDGE_GUARD_TRAP` events to `stderr` (compatible with Fail2ban, Loki, and CloudWatch). |
| `alertWebhookURL` | `string` | `""` | Optional HTTP/HTTPS webhook notified asynchronously on `CRITICAL` `CANARY_TOKEN_REPLAYED` events (link-local cloud metadata IPs are rejected). |

## Syncing Rules from `SPERIXLABS/edge-guard`

`rules_gen.go` is generated deterministically from [`SPERIXLABS/edge-guard`](https://github.com/SPERIXLABS/edge-guard) (assuming a sibling checkout):

```bash
python3 ../edge-guard/bin/edge-guard-ctl compile --traefik-out .
gofmt -w rules_gen.go
go test -v -race ./...
```

For host-level Linux defense (`nftables` IPv6 `/64` kernel drops, `fail2ban` jails, `systemd` sandboxing, `sysctl` hardening, and scheduled live `.pcap` signature mining), pair Traefik's `EDGE_GUARD_TRAP` stderr logs with [`SPERIXLABS/edge-guard`](https://github.com/SPERIXLABS/edge-guard).

## License

MIT License — Copyright (c) 2026 SPERIXLABS LTD.
