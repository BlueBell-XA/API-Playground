# Security

API Playground is intended for test environments. Use synthetic client traffic
and test binaries. Keep the administrator network private. HTTP Basic
credentials require a trusted TLS path when administration crosses a network.
The supplied Compose file binds both published ports to loopback by default.

- Dashboard HTTP and WebSocket handshakes require administrator credentials.
  Management mutations also require the same-origin action header. Treat anyone
  with access to the host, container runtime or persistent volume as privileged.
- API authentication is enabled by default. Use a dedicated test key and HTTPS
  over the optional tunnel. Configure an anonymous endpoint deliberately.
  With a deployment key, requests lacking valid credentials use an independent
  rate allowance and a smaller concurrency share. These are per-instance
  limits. Forwarded IP headers are treated as untrusted request data.
- Device authentication: devices prove possession of an ECDSA P-256 private
  key that never leaves them. Only an administrator can register or approve a
  fingerprint, and polling grants no trust. Challenges are random, bound to the
  device, single-use and expire after 60 seconds. Access tokens are opaque
  random values. SQLite stores only their SHA-256 hashes, and authentication
  traffic is excluded from history. A bearer token works for whoever holds it
  until it expires or is revoked. Protecting the private key and the token on
  the device is the client's responsibility. Revoke a device whose key may be
  exposed. See [the protocol](docs/device-authentication.md).
- Ingress accepts only validated paths below the literal `/api/` namespace.
  The edge network has no direct access to the administration listener. The
  ingress probes origin readiness on a loopback-only health listener.
- File uploads are written under generated identifiers. Byte ranges and chunk
  offsets are bounded. The image runs as a non-root user with a read-only root
  filesystem in the supplied Compose deployment.
- Logs redact recognised secrets, credentials and configurable field names.
  Binary previews mask known credential representations but arbitrary
  encodings, unstructured text and binary data may still carry secrets.
  Disable payload previews when clients could send sensitive content, clear
  existing history if necessary and review exports and copied cURL commands
  before sharing. Limit access to the volume and backups.
- The application does not fetch configured URLs or send telemetry. The optional
  Cloudflare service necessarily relays device-facing traffic through Cloudflare.

Release checks scan runtime images for secrets and report all high and critical
image findings. Fixable findings in those severities block publication.
The npm audit gate allows high-severity `tar` advisories solely in Node-RED’s
bundled npm CLI tree, which is removed from the runtime image and checked for
absence in container integration tests. That tooling still exists in source
installs. Review the release workflow’s image scan results for unfixed findings.

Report a suspected vulnerability privately through the repository's GitHub
security reporting interface, if available, or via a private channel with the
maintainers. Do not attach production credentials, firmware or request history.

The opt-in Smarta sensor backend stores plaintext factory/session credentials in
the private `/data/sensors.sqlite` database. Treat the complete volume and its
backups as secret. Credential exchanges bypass request history and normal
configuration exports. Gateway API tokens cannot reserve factory keys; the
deployment API key cannot impersonate a Gateway. Revocation is applied at the
Gateway's next successful heartbeat. See `docs/sensor-commissioning.md`.
