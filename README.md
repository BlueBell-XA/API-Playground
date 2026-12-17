# API Playground

API Playground is a self-hosted HTTP test server for embedded devices and other
HTTP clients. Configure routes, inspect exchanges, deliver binary data and
reproduce server-side faults from a browser. Endpoint changes take effect as soon
as you save them.

![Overview showing synthetic request traffic](docs/screenshots/overview.png)

[Endpoint editor](docs/screenshots/endpoints.png) ·
[Request history](docs/screenshots/history.png) ·
[Binary files](docs/screenshots/files.png) ·
[Devices](docs/screenshots/devices.png)

Devices can also provision themselves without any shared credential: each
device generates a P-256 key pair, shows its fingerprint as a QR code, and
receives an individual access token once an administrator approves it. See
[Provision devices](#provision-devices) and the
[device authentication protocol](docs/device-authentication.md).

## Smarta sensor commissioning

The optional **Smarta Sensors** page registers unique factory keys, assigns sensors to approved Gateways, verifies V2 commissioning proofs and stores acknowledged telemetry. Enable it explicitly after upgrading; the existing mock endpoint behaviour remains the default. Read the [sensor workflow and API contract](docs/sensor-commissioning.md) before commissioning hardware.

The same dashboard supports opt-in [remote management](docs/remote-management.md) for compatible Gateways and sensors.

## Deploy with Docker Compose

Requires Docker Engine with the Compose plugin. The public image is
`ghcr.io/bluebell-xa/api-playground`. The example pins the release version.
Use the same Compose configuration on Docker Desktop, a Docker host or a
Compose-compatible NAS management interface.

1. Save the YAML below as `compose.yaml` or download it from the release.
2. Supply `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `NODE_RED_CREDENTIAL_SECRET` and
   `API_KEY` in an untracked `.env` file alongside it, or through the deployment
   interface. Enter your own values. Use a unique password with at least 12 printable
   non-space ASCII characters, a credential secret with at least 32 and an API
   key with at least 16. A password manager can generate each value.
3. Run `docker compose up -d --wait`. Open `http://localhost:1880/dashboard`
   and enter the administrator credentials at the browser prompt.
4. The test API uses `http://localhost:8080/api/`. Set `API_BIND` to a specific
   LAN interface address for a device on another host. Keep the admin bind on
   loopback unless you have a trusted HTTPS or VPN path.

<!-- compose:start -->
~~~yaml
name: api-playground
services:
  app:
    image: ${PLAYGROUND_IMAGE:-ghcr.io/bluebell-xa/api-playground:1.3.1}
    init: true
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    tmpfs: [/tmp]
    environment:
      ADMIN_USERNAME: ${ADMIN_USERNAME:?Set ADMIN_USERNAME}
      ADMIN_PASSWORD: ${ADMIN_PASSWORD:?Set ADMIN_PASSWORD}
      NODE_RED_CREDENTIAL_SECRET: ${NODE_RED_CREDENTIAL_SECRET:?Set NODE_RED_CREDENTIAL_SECRET}
      API_KEY: ${API_KEY:-}
      API_AUTH_ENABLED: ${API_AUTH_ENABLED:-true}
      API_AUTH_DEFAULT: ${API_AUTH_DEFAULT:-}
      DEVICE_TOKEN_TTL_SECONDS: ${DEVICE_TOKEN_TTL_SECONDS:-86400}
      MAX_DEVICE_TOKENS: ${MAX_DEVICE_TOKENS:-4}
      MAX_AUTH_REQUESTS_PER_MINUTE: ${MAX_AUTH_REQUESTS_PER_MINUTE:-600}
      TZ: ${TZ:-Etc/UTC}
      LOG_RETENTION_DAYS: ${LOG_RETENTION_DAYS:-7}
      LOG_MAX_ENTRIES: ${LOG_MAX_ENTRIES:-5000}
      LOG_MAX_BODY_BYTES: ${LOG_MAX_BODY_BYTES:-4096}
      MAX_UPLOAD_BYTES: ${MAX_UPLOAD_BYTES:-33554432}
      MAX_CHUNK_BYTES: ${MAX_CHUNK_BYTES:-262144}
      MAX_STORED_FILE_BYTES: ${MAX_STORED_FILE_BYTES:-1073741824}
      MAX_REQUEST_BYTES: ${MAX_REQUEST_BYTES:-1048576}
      MAX_REQUESTS_PER_MINUTE: ${MAX_REQUESTS_PER_MINUTE:-1200}
      MAX_ANONYMOUS_REQUESTS_PER_MINUTE: ${MAX_ANONYMOUS_REQUESTS_PER_MINUTE:-120}
      MAX_CONCURRENT_REQUESTS: ${MAX_CONCURRENT_REQUESTS:-48}
      MAX_PENDING_REQUESTS: ${MAX_PENDING_REQUESTS:-16}
      MAX_RESPONSE_DELAY_MS: ${MAX_RESPONSE_DELAY_MS:-30000}
    ports:
      - "${ADMIN_BIND:-127.0.0.1}:${ADMIN_PORT:-1880}:1880"
    volumes:
      - playground-data:/data
    networks: [origin, control]
  ingress:
    image: ${PLAYGROUND_IMAGE:-ghcr.io/bluebell-xa/api-playground:1.3.1}
    command: ["node", "src/ingress.js"]
    init: true
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    healthcheck:
      test: ["CMD", "node", "-e", "fetch('http://127.0.0.1:8081/health').then(r=>process.exitCode=r.ok?0:1,()=>process.exitCode=1)"]
      interval: 5s
      timeout: 3s
      retries: 2
    depends_on:
      app:
        condition: service_healthy
    ports:
      - "${API_BIND:-127.0.0.1}:${API_PORT:-8080}:8080"
    networks: [origin, edge]
  cloudflared:
    image: cloudflare/cloudflared:2026.12.0@sha256:cfe98613e211b393c5dd7dfd7adc4d302a16d87d7601b5f193edf343cc1e0254
    profiles: [tunnel]
    command: ["tunnel", "--no-autoupdate", "run"]
    environment:
      TUNNEL_TOKEN: ${CLOUDFLARE_TUNNEL_TOKEN:-}
    depends_on:
      ingress:
        condition: service_healthy
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks: [edge]
networks:
  origin:
    internal: true
  control: {}
  edge: {}
volumes:
  playground-data: {}
~~~
<!-- compose:end -->

### Cloudflare Tunnel

For TrueNAS, Portainer or another graphical Compose interface, paste the
[standalone tunnel stack](compose.tunnel.yaml) into the stack editor. It uses
published images and starts cloudflared automatically. Set the variables in
the stack editor or replace the interpolations with values supplied by your
secret store. The same file works with
`docker compose -f compose.tunnel.yaml up -d --wait`. Deploy one stack per
installation.

| Required variable | Validation |
| --- | --- |
| `ADMIN_USERNAME` | 1–512 ASCII letters, digits, or `_.@-`. |
| `ADMIN_PASSWORD` | 12–512 printable, non-space ASCII characters. |
| `NODE_RED_CREDENTIAL_SECRET` | 32–512 printable, non-space ASCII characters. Keep it across updates. |
| `API_KEY` | 16–512 printable, non-space ASCII characters. Required with default API authentication. |
| `CLOUDFLARE_TUNNEL_TOKEN` | Non-empty token from your remotely managed tunnel. Required by the standalone stack. |

1. In your Cloudflare account, create a remotely managed Cloudflare Tunnel.
2. Add a published application route for a hostname you control. Set the origin
   service to `http://ingress:8080`. Docker provides the service name.
3. Set `CLOUDFLARE_TUNNEL_TOKEN` at runtime and deploy the standalone stack. For
   the local example with an optional tunnel profile, use
   `docker compose --profile tunnel up -d --wait`.
4. For that hostname, bypass caching for `/api/*` and avoid interactive
   Cloudflare Access or browser challenge policies that device clients cannot
   satisfy. Keep API key or device authentication enabled and use HTTPS.
   Device authentication uses the same hostname and origin. It needs no
   additional route, port or service.

Cloudflare reaches the ingress over the internal `edge` network, so the
ingress port does not have to be published on the host. In a tunnel-only
deployment you may remove the `ingress` service's `ports` entry. Health checks,
device provisioning and the API keep working, and local testing then goes
through the tunnel hostname only.

### Upgrade from 1.0.1

Back up the volume, change both `app` and `ingress` image tags to `1.1.0`
(or set `PLAYGROUND_IMAGE`) and redeploy with the existing `playground-data`
volume. The database migrates in place on first start. Endpoints, uploaded
binaries, history, response queues and settings are kept, and existing
endpoints keep their authentication behaviour. The new environment variables
are optional and have defaults. The release Compose files list them.

The `cloudflared` container shares only the edge network with the ingress.
Ingress forwards validated `/api/` paths to the API listener. The
administration and dashboard WebSockets use a separate listener. Cloudflare
controls its own timeout and upstream connection handling, so a dropped origin
connection can appear as a proxy error to the device. Use a direct local
connection when checking the exact transport outcome.

For management from another computer, keep `ADMIN_BIND=127.0.0.1` and use SSH
port forwarding, or put a trusted HTTPS reverse proxy in front of the
administrator listener. If you choose direct LAN access, set `ADMIN_BIND` to
the Docker host’s LAN interface address, restrict source hosts with the
firewall and browse to `http://<nas-lan-address>:1880/dashboard` from the trusted
computer. **HTTP Basic authentication is unencrypted over ordinary LAN HTTP.**
The public Cloudflare hostname is for device traffic.

## Provision devices

API Playground 1.1 adds built-in device authentication for embedded devices,
gateways and other autonomous clients that all run identical firmware. Nothing
device-specific is compiled in. The full, implementation-verified protocol,
with test vectors and client pseudocode, is in
[docs/device-authentication.md](docs/device-authentication.md).

1. The device generates and keeps an ECDSA P-256 key pair, then displays a QR
   code containing `APG1:<64-character fingerprint>`.
2. While it waits, the device polls `POST /api/auth/challenge` about every
   three seconds and receives `202 pending_approval`. Polling never registers
   or trusts a device.
3. Scan the QR code with a phone, copy the decoded text and open **Devices**.
   Paste the text (or the bare fingerprint) into **Provisioning QR text or
   fingerprint**, optionally enter a friendly name, and select **Register
   device**. Leave **Approve now** selected to approve immediately, or approve
   later. You can register a device before it ever connects.
4. On its next poll the device receives a 60-second challenge, signs it with
   its private key and calls `POST /api/auth/verify`. It receives an opaque
   access token that is valid for 24 hours by default.
5. The device sends `Authorization: Bearer <token>` to protected endpoints.
   When the token expires or is rejected, it repeats the challenge without any
   new approval.

The Devices page shows each device's status (awaiting approval, approved but
never authenticated, authenticated recently, valid token but inactive, no
valid access token, or revoked), its first registration, last successful
authentication, last authenticated API request, active tokens and expiry, and
self-reported metadata such as model and firmware version. Metadata is
informational and never proves identity. From there you can rename, approve,
revoke, re-enable or delete a device, revoke one or all of its tokens, and see
its recent requests. **Request History** filters by authenticated device.
Recently polling unregistered fingerprints are listed as unverified, for
comparison only. Always check the fingerprint against the physical device.

### Endpoint authentication

Each endpoint's **API authentication** setting accepts:

| Option | Behaviour |
| --- | --- |
| Deployment default | Follows `API_AUTH_DEFAULT`, the static API key unless changed |
| No authentication | Anonymous requests allowed |
| Static API key | `X-API-Key` or `Authorization: Bearer <API_KEY>` (the 1.0 "Required" option) |
| Provisioned device token | A valid, unrevoked device token. The static key is refused. |
| API key or device token | Either credential |

Changes apply as soon as you save. Existing endpoints keep their 1.0
behaviour. For example, set the default `GET /api/heartbeat` and
`POST /api/heartbeat` rules to **Provisioned device token** to accept only
provisioned devices. Response templates can use `{{device.id}}` and
`{{device.name}}` for the authenticated device. The test panel on the
Endpoints page sends only the static API key.

`/api/auth/` is reserved for the authentication endpoints. They do not need an
API key, are never recorded in Request History, always respond with
`Cache-Control: no-store` and have their own rate allowance. Endpoint rules
cannot use that namespace. On upgrade, any existing rule under `/api/auth/` is
kept but disabled, and configuration exports leave it out.

Equivalent management operations for a future commissioning app are
documented in the protocol, under
[Management API](docs/device-authentication.md#16-management-api-for-commissioning-clients).
They exist only on the administration listener.

## Build a test API

The first installation creates three ordinary persisted rules.

- `GET /api/ping` returns `{"ok":true}`.
- `GET /api/heartbeat` returns `{"ok":true}`.
- `POST /api/heartbeat` returns `{"received":true}`.

In **Endpoints**, select **New endpoint**, choose the method, enter the path and
configure the response. Supported methods are GET, POST, PUT, PATCH, DELETE, HEAD
and OPTIONS. Configure HEAD and OPTIONS explicitly. Higher priority matches
first. Ties go to the oldest rule. Path, query, header and body conditions are
ANDed. Query comparisons accept any occurrence of a repeated parameter. Use
`:name` for a single decoded segment and final `*name` for one or more segments.
Use dot notation for JSON body fields. Exact body conditions accept UTF-8 or
base64-encoded bytes. The test panel calls this installation's API origin and
opens the captured exchange through Request History.

Response modes include JSON, text, XML, HTML, base64-defined raw bytes, full
files, chunks, empty, sequential, randomised and manual responses. Response text
is sent as entered, so malformed JSON is valid test configuration. Configure
headers, status and content type separately. Node.js controls framing headers
such as `Content-Length` and `Transfer-Encoding`.

Use `{{counter}}`, `{{now}}`, `{{id}}`, `{{request.method}}`,
`{{request.path}}`, `{{params.name}}`, `{{query.name}}`, `{{headers.name}}`,
`{{body.name}}`, `{{vars.name}}` and `{{file.sha256}}`. Prefix a reference
with `json:` to insert a JSON-encoded value. For example,
`{"path":{{json:request.path}},"request":{{json:id}}}`. Templates read only the
provided fields. Treat configured test variables as public response data.

Rendering allows up to 1 MiB of UTF-8 template output, 4 KiB per response header
value and 12 KiB of combined header names and values including framing overhead.
An oversized rendered response returns HTTP 422.

### Requests and fault scenarios

**Request History** updates every two seconds by default. Filter by text,
endpoint, method, status and UTC dates. Select a row to inspect both directions,
switch between JSON, raw text and hexadecimal, or copy a redacted cURL command
using a placeholder hostname. Export selected rows as JSON. Logs retain bounded
payload previews, and the dashboard Settings page manages history retention
and additional redacted field names.

Setting the body preview limit to zero omits request and response payload
previews from new history and pending entries and hides existing previews in
the dashboard and exports. Older rows remain on disk until retention expires
or history is cleared. Review exports and copied cURL before sharing. Field
redaction and known-credential masking can miss sensitive information in
unstructured text, arbitrary encodings and binary content.

For a deterministic retry test, set a rule to return a file chunk. Enable fault
injection, choose **corrupt** or **truncate**, set probability to 100% and
select request number 1. Reset the rule counter, then send the same chunk
request twice. The first response differs and the retry returns the original
bytes. Additional fault modes include selected HTTP errors, empty or malformed
bodies, altered content types, random delays and abrupt disconnection. The
no-response mode holds the connection for a bounded time and then closes it.
Truncation returns fewer bytes with the corresponding shorter content length.

For response sequences, configure JSON step objects such as
`[{"mode":"text","body":"first"},{"mode":"empty","status":204}]`. Sequential
responses cycle and can repeat each step. The queue delivers one configured
response per subsequent match in order. Use **Pending Requests** to respond to a
live connection in manual mode. Expired requests use the configured fallback.
“Delivered” means the server finished writing to the open connection. Client
application receipt is outside the server's view. Transport simulation applies
at the HTTP origin, with socket closure only. TLS handshake and raw TCP fault
simulation are outside the application scope.

### Files, Range and chunks

Upload a binary on **Files**. The dashboard shows its SHA-256, CRC32, size and
upload time. Edit its display name, version and description there. Select
**Create distribution examples** to generate three rules tied to the selected
file. Edit the rules on **Endpoints** to change their paths or delivery modes.

Full-file GET and HEAD rules with status 200 support one byte range, including
open-ended ranges and suffix ranges. Multipart, malformed and unsatisfiable
ranges return 416 with `Content-Range: bytes */SIZE`. Partial responses return
206, `Content-Range`, `Content-Length` and `Accept-Ranges: bytes`.

Chunk rules use either a zero-based index or a zero-based offset and positive
length. Query parameter names are configurable, and the same names can refer to
path parameters. The final chunk is shortened to the remaining bytes. Chunks
can be requested repeatedly and in any order. Choose raw bytes, base64 text or a
JSON wrapper. The file metadata object exposes `size`, `sha256`, `crc32`,
`version`, `chunkSize` and `chunkCount` in templates. Create only synthetic
fixtures when sharing configurations and logs.

### Example commands

Set `API_ORIGIN` to your own base URL and `PLAYGROUND_API_KEY` to your deployment
key. The following example assumes **Create distribution examples** was used.
The custom JSON command assumes a GET rule at `/api/custom`.

~~~sh
API_ORIGIN=https://api.example.invalid
curl -H "X-API-Key: $PLAYGROUND_API_KEY" "$API_ORIGIN/api/heartbeat"
curl -H "X-API-Key: $PLAYGROUND_API_KEY" -H 'Content-Type: application/json' \
  --data '{"sample":true}' "$API_ORIGIN/api/heartbeat"
curl -H "X-API-Key: $PLAYGROUND_API_KEY" "$API_ORIGIN/api/custom"
curl -H "X-API-Key: $PLAYGROUND_API_KEY" -o file.bin "$API_ORIGIN/api/example-binary"
curl -H "X-API-Key: $PLAYGROUND_API_KEY" -H 'Range: bytes=0-1023' \
  -o segment.bin "$API_ORIGIN/api/example-binary"
curl -H "X-API-Key: $PLAYGROUND_API_KEY" \
  -o chunk.bin "$API_ORIGIN/api/example-binary/chunk?index=4"
# Change the chunk rule's addressing mode to Offset and length for this request.
curl -H "X-API-Key: $PLAYGROUND_API_KEY" \
  -o segment.bin "$API_ORIGIN/api/example-binary/chunk?offset=4096&length=1024"
~~~

### Configuration and backups

Settings exports versioned endpoint JSON. Import previews show duplicates,
missing file IDs and the operations to be applied. Merge can skip, update or
keep duplicate rules by method, path and name. Replace clears existing
endpoints and their queues. Missing-file rules require confirmation and are
imported disabled. Endpoint configuration exports omit application settings,
history, binaries and deployed secrets. Review response bodies before sharing
because arbitrary free-form data cannot always be recognised as a credential.

The named `playground-data` volume holds SQLite, uploaded files and Node-RED
runtime state. Stop the Compose services before copying the full volume so the
database and binary files represent the same point in time. Keep an independent
backup before updating. Change `PLAYGROUND_IMAGE` to the new release version,
then run `docker compose pull` and `docker compose up -d --wait`.
Endpoint configuration exports exclude the device registry, challenges and
tokens. An upgraded database cannot be opened by an older release, so restore
the backup to roll back. Never mount
over `/opt/playground`. For a bind mount, give the container's UID 1000 write
permission. A single application instance must own a volume at a time.

## Runtime configuration

- `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `NODE_RED_CREDENTIAL_SECRET` and
  `API_KEY` supply authentication. `API_AUTH_ENABLED` defaults to `true`.
  Set it explicitly to `false` to allow anonymous test endpoints by default.
  Clients may use `X-API-Key` or `Authorization: Bearer …` for the static key.
- `API_AUTH_DEFAULT` sets the mode for endpoints that use the deployment
  default: `api-key`, `device`, `api-key-or-device` or `none`. When empty it is
  `api-key` with authentication enabled, or `none` when `API_AUTH_ENABLED` is
  `false`. `none` requires `API_AUTH_ENABLED=false`, and the other values
  require `true`. `API_KEY` may be left empty when the default is `device`.
- `DEVICE_TOKEN_TTL_SECONDS` (default 86,400, from 300 to 2,592,000) sets the
  device access token lifetime. `MAX_DEVICE_TOKENS` (default 4, up to 32) bounds
  each device's active tokens. A new token replaces the oldest.
- `MAX_AUTH_REQUESTS_PER_MINUTE` (default 600) is the installation-wide
  allowance for the anonymous `/api/auth/` endpoints. It is separate from the
  API allowances below, and each fingerprint may make 60 challenge requests per
  minute. A device polling every three seconds uses 20 per minute.
- `PLAYGROUND_IMAGE`, `ADMIN_BIND`, `ADMIN_PORT`, `API_BIND` and `API_PORT`
  control Compose deployment. Default ports are 1880 and 8080 on loopback.
  `TZ` changes container display time. Persisted request timestamps are UTC.
- `LOG_RETENTION_DAYS`, `LOG_MAX_ENTRIES` and `LOG_MAX_BODY_BYTES` default to
  7 days, 5,000 records and 4,096 bytes per body preview.
- `MAX_UPLOAD_BYTES`, `MAX_STORED_FILE_BYTES` and `MAX_CHUNK_BYTES` default to
  32 MiB per upload, 1 GiB total files and 256 KiB per raw chunk.
- `MAX_REQUEST_BYTES`, `MAX_REQUESTS_PER_MINUTE` and `MAX_CONCURRENT_REQUESTS`
  default to 1 MiB, 1,200 requests per instance per minute and 48 concurrent API
  requests. With a configured API key, requests without valid credentials use a
  separate allowance, `MAX_ANONYMOUS_REQUESTS_PER_MINUTE` (120 by default), and
  can occupy one quarter of the concurrent budget, rounded down and bounded to
  1–8 slots. Header and path checks precede body reads. An anonymous candidate
  may require a body read to preserve endpoint priority. Ingress and origin
  limit request headers to 16 KiB, allow 10 seconds for headers and 30 seconds
  for request receipt. Forwarded IP headers have no authority over admission.
  Requests rejected before admission are excluded from history.
- `MAX_PENDING_REQUESTS` and `MAX_RESPONSE_DELAY_MS` default to 16 requests
  and 30,000 ms. Manual and no-response timeouts are configurable per rule up to
  120 seconds. Proxies may close earlier.
- `CLOUDFLARE_TUNNEL_TOKEN` is required for the standalone stack and for a
  working tunnel in the optional `tunnel` profile.
- For source runs, `DATA_DIR`, `APP_ADMIN_PORT` and `APP_API_PORT` can override
  `./data`, 1880 and 8080. Leave the internal container ports at their defaults
  when using the supplied Compose file.

### Troubleshooting

- **App exits immediately.** Check `docker compose logs app` for the variable
  name or data-volume permission error. Startup does not print secret values.
- **401 from API.** Check the API key, endpoint authentication and namespace.
  A device-token endpoint refuses the static API key, and the deployment
  default refuses device tokens unless `API_AUTH_DEFAULT` includes them.
- **Device stays pending.** Compare the fingerprint on **Devices** with the
  device's QR code, and approve the device if it shows **Awaiting approval**.
  `403 revoked` means the device was revoked. Re-enable it there.
  For dashboard 401s, use the administrator username and password.
- **Ingress is unhealthy.** Check the application logs and health status.
  The ingress-local probe checks the API origin and database and recovers
  when the origin is ready again.
- **404 for a known route.** Check the method, enabled state and all match conditions.
  A matching rule that references a deleted upload also returns 404.
- **416 from binary downloads.** Verify the file size and request one range.
  For application chunks, check the zero-based offset or index.
- **Pending request disappears.** Check Request History for fallback, server
  interruption or a disconnection. Raise the timeout if the client and any
  reverse proxy allow a longer wait.

## Architecture, security and development

Node-RED starts a bundled dispatcher flow and seven FlowFuse Dashboard 2.0 pages.
A dedicated Node.js HTTP server supplies the dispatcher with the original
request and response streams. SQLite stores rules, counters, queues, settings,
file metadata, redacted history, registered devices, single-use challenges and
SHA-256 hashes of device tokens. Versioned migrations upgrade an existing
database in place on first start. The dispatcher caches endpoint
configuration up to 8 MiB of stored rule JSON and reads larger configurations
from SQLite. Counters, queues and response sequences continue to use SQLite.
File content is streamed from a persistent volume. The runtime starts with
telemetry and the Node-RED editor disabled.
See [security details](SECURITY.md) and [third-party notices](THIRD-PARTY.md).

Use Node.js 24 and npm. Install with `npm ci`, run the runtime tests with `npm
test`, then install Chromium with `npx playwright install chromium` and run
`npm run test:browser`. To test container packaging and volume replacement,
run `docker build -t api-playground:local .` followed by
`node scripts/container-test.mjs api-playground:local`. The integration suite
copies only the Compose configuration into its deployment directory.

Distributed under the [MIT Licence](LICENSE).
