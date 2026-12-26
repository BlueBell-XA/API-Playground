# Changelog

## 1.4.0-rc.6

- Give the customer-site selector a reliable accessible name and verify the commissioning dashboard in Chromium.

## 1.4.0-rc.5

- Assign approved Gateways to customer sites, then link paired sensors to site assets. Several sensors can contribute readings to one asset.
- Reconcile sensor factory resets over Gateway sync and queue old-Gateway removal when a verified sensor moves between sites.

## 1.4.0-rc.4

- Pair factory-registered sensors over LoRa without a separate portal assignment. The first pairing binds the sensor to its approved Gateway only after a valid factory proof.

## 1.4.0-rc.3

- Accept Gateway faults independently of heartbeat, store them durably and acknowledge exact retries.
- Show active faults, recovery history and diagnostic events in Smarta Sensors.

## 1.4.0-rc.2

- Serve compressed radar firmware over FUOTA with compatibility checks and verified recovery.

## 1.4.0-rc.1

- Add sensor firmware release upload, compatibility checks and per-sensor assignments.
- Serve indexed firmware chunks to authenticated Gateways and record progress, confirmation, rollback and cancellation.
- Exercise interrupted and corrupt deliveries, retries and concurrent telemetry and management through packaged ingress.

## 1.3.1

- Prefill Gateway and sensor configuration from confirmed settings so a partial edit preserves the other fields.
- Keep all active remote commands visible when the Gateway queue is full.
- Verify durable command and receipt recovery after a Playground restart. Apply the Debian login and passwd package fixes.

## 1.3.0

- Add opt-in Smarta Gateway and sensor remote management, including command authoring, result history and requested and confirmed configuration versions.
- Discover commands through heartbeat and store authenticated results durably with exact replay receipts. Accept Gateway operational telemetry independently of heartbeat and sensor telemetry.
- Preserve existing registrations and telemetry during upgrade. See the [remote management guide](docs/remote-management.md) for activation and backup details.

## 1.2.1

- Upgrade the Debian glibc and util-linux package families to their available security fixes. The 1.2.0 release workflow correctly blocked image publication on fixable high-severity findings; no 1.2.0 image was published.

## 1.2.0

- Add opt-in Smarta V2 sensor commissioning with unique factory reservations, explicit Gateway/asset assignment, authenticated proof/grant exchanges and durable operation delivery.
- Add the Smarta Sensors console for factory import, immutable schema admission, authorisation, progress, recent telemetry and queued revocation.
- Add private durable sensor storage, authenticated telemetry receipts, strict attribution and full uint64 counter handling. Sensor credentials and transcripts never enter generic request history or configuration exports.
- Preserve existing Gateway authentication and mock endpoints. Enabling the sensor service selects built-in heartbeat/telemetry handling; see `docs/sensor-commissioning.md` for scope and limits.

## 1.1.0

- Add automatic device provisioning: devices generate an ECDSA P-256 identity, show an `APG1:` fingerprint QR code and poll `POST /api/auth/challenge` until an administrator registers and approves the fingerprint.
- Add challenge-response authentication at `POST /api/auth/verify` with single-use 60-second challenges and opaque 24-hour bearer tokens. Only SHA-256 token hashes are stored. Expiry, per-device token limits, revocation and cleanup are automatic.
- Add a Devices dashboard page and matching management API to register, approve, rename, revoke, re-enable and delete devices, revoke tokens and inspect status, metadata and recent requests.
- Add endpoint authentication modes for provisioned device tokens and for either credential, with `API_AUTH_DEFAULT` for the deployment default. Existing modes and API keys behave as before.
- Associate history entries with the authenticated device, filter history by device and expose `{{device.id}}` and `{{device.name}}` to response templates.
- Reserve the `/api/auth/` namespace. Earlier rules under it are kept but disabled on upgrade and omitted from configuration exports.
- Give anonymous authentication requests their own rate allowance (`MAX_AUTH_REQUESTS_PER_MINUTE`), a per-fingerprint limit, small body limits and bounded outstanding challenges.
- Migrate 1.0.1 databases in place. Publish the protocol in `docs/device-authentication.md` with test vectors.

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
