# Changelog

## 1.0.1

- Bound response templates and HTTP headers as they render, including JSON-encoded substitutions.
- Validate API credentials before accepting bodies when routing permits, and give anonymous requests a separate allowance within the server-wide concurrency ceiling.
- Redact configured credentials in more representations and at binary preview boundaries. Honour disabled payload logging in history and pending responses.
- Cache endpoint rules within a fixed budget while keeping counters and queues in SQLite.
- Check origin readiness through an ingress-local health listener and provide a standalone tunnel-enabled Compose file.

## 1.0.0

- Introduce browser-managed HTTP endpoint rules, matching and response templates.
- Add persistent history, redacted exports, manual responses and response queues.
- Add streamed binary upload and delivery with checksums, Range and chunks.
- Add deterministic fault injection, limits and an isolated optional tunnel ingress.
- Provide a preconfigured Docker deployment and multi-platform release workflow.
