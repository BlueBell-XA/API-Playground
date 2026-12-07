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
- Ingress accepts only validated paths below the literal `/api/` namespace.
  The edge network has no direct access to the administration listener.
- File uploads are written under generated identifiers. Byte ranges and chunk
  offsets are bounded. The image runs as a non-root user with a read-only root
  filesystem in the supplied Compose deployment.
- Logs redact recognised secrets, credentials and configurable field names.
  Unstructured data can contain secrets that semantic redaction cannot identify.
  Disable payload previews or remove them before exporting if clients may send
  sensitive material. Limit who can read the persistent volume and its backups.
- The application does not fetch configured URLs or send telemetry. The optional
  Cloudflare service necessarily relays device-facing traffic through Cloudflare.

Report a suspected vulnerability privately through the repository's GitHub
security reporting interface, if available, or via a private channel with the
maintainers. Do not attach production credentials, firmware or request history.
