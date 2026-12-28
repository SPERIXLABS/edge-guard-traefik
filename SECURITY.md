# Security Policy

**SPERIXLABS LTD** welcomes responsible disclosure of security issues affecting `edge-guard-traefik`.

- **Email:** `security@sperixlabs.org`
- **OpenPGP WKD:** `gpg --locate-external-keys security@sperixlabs.org`
- **Trust Center & Keys:** [sperixlabs.org/trust/](https://sperixlabs.org/trust/)
- **Canonical Policy:** [sperixlabs.org/.well-known/security.txt](https://sperixlabs.org/.well-known/security.txt)
- **Supported Versions:** `v1.1.x` (latest tagged release on `main`)
- **Response Target:** Initial triage acknowledgement within 48 hours; good-faith security research conducted in accordance with our `security.txt` enjoys full safe harbor.

Please do not open public GitHub issues for unpatched security vulnerabilities.

## Active Defense & Legal Boundaries

`edge-guard-traefik` implements **strictly non-destructive, legal active defense**:
- Zero remote code execution, reverse-exploitation, or exploit payloads against external scanner or agent containers.
- Built-in MCP, GraphQL, and REST canary endpoints emit **synthetic, read-only, HMAC-SHA256 watermarked honeytokens** and log single-line `EDGE_GUARD_TRAP` telemetry so Traefik quarantines offending IPv4 `/32` and IPv6 `/64` prefixes locally.
