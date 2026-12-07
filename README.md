# API Playground

API Playground is a self-hosted HTTP test server for embedded devices and other
HTTP clients. Configure routes, inspect exchanges, deliver binary data and
reproduce server-side faults from a browser. Endpoint changes take effect as soon
as you save them.

![Overview showing synthetic request traffic](docs/screenshots/overview.png)

[Endpoint editor](docs/screenshots/endpoints.png) ·
[Request history](docs/screenshots/history.png) ·
[Binary files](docs/screenshots/files.png)

## Deploy with Docker Compose

Requires Docker Engine with the Compose plugin. The public image is
`ghcr.io/bluebell-xa/api-playground». The example pins the release version.
Use the same Compose configuration on Docker Desktop, a Docker host or a
Compose-compatible NAS management interface.

1. Save the YAML below as `compose.yaml» or download it from the release.
2. Supply `ADMIN_USERNAME», `ADMIN_PASSWORD», `NODE_RED_CREDENTIAL_SECRET» and
   `API_KEY» in an untracked `.env» file alongside it, or through the deployment
   interface. Enter your own values. Use a unique password with at least 12 printable
   non-space ASCII characters, a credential secret with at least 32 and an API
   key with at least 16. A password manager can generate each value.
3. Run `docker compose up -d --wait». Open `http://localhost:1880/dashboard»
   and enter the administrator credentials at the browser prompt.
4. The test API uses `http://localhost:8080/api/». Set `API_BIND» to a specific
   LAN interface address for a device on another host. Keep the admin bind on
   loopback unless you have a trusted HTTPS or VPN path.

<!-- compose:start -->
~~~yaml
name: api-playground
services:
  app:
    image: ${PLAYGROUND_IMAGE:-ghcr.io/bluebell-xa/api-playground:1.0.0}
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
      TZ: ${TZ:-Etc/UTC}
      LOG_RETENTION_DAYS: ${LOG_RETENTION_DAYS:-7}
      LOG_MAX_ENTRIES: ${LOG_MAX_ENTRIES:-5000}
      LOG_MAX_BODY_BYTES: ${LOG_MAX_BODY_BYTES:-4096}
      MAX_UPLOAD_BYTES: ${MAX_UPLOAD_BYTES:-33554432}
      MAX_CHUNK_BYTES: ${MAX_CHUNK_BYTES:-262144}
      MAX_STORED_FILE_BYTES: ${MAX_STORED_FILE_BYTES:-1073741824}
      MAX_REQUEST_BYTES: ${MAX_REQUEST_BYTES:-1048576}
      MAX_REQUESTS_PER_MINUTE: ${MAX_REQUESTS_PER_MINUTE:-1200}
      MAX_CONCURRENT_REQUESTS: ${MAX_CONCURRENT_REQUESTS:-48}
      MAX_PENDING_REQUESTS: ${MAX_PENDING_REQUESTS:-16}
      MAX_RESPONSE_DELAY_MS: ${MAX_RESPONSE_DELAY_MS:-30000}
    ports:
      - "${ADMIN_BIND:-127.0.0.1}:${ADMIN_PORT:-1880}:1880"
    volumes:
      - playground-data:/data
    networks: [origin, control]
  ingress:
    image: ${PLAYGROUND_IMAGE:-ghcr.io/bluebell-xa/api-playground:1.0.0}
    command: ["node", "src/ingress.js"]
    init: true
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    healthcheck:
      test: ["CMD", "node", "-e", "require('node:net').connect(8080,'127.0.0.1').once('connect',function(){this.end()})"]
      interval: 15s
      timeout: 3s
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

1. In your Cloudflare account, create a remotely managed Cloudflare Tunnel.
2. Add a published application route for a hostname you control. Set the origin
   service to `http://ingress:8080». Docker provides the service name.
3. Set `CLOUDFLARE_TUNNEL_TOKEN» at runtime. Start with
   `docker compose --profile tunnel up -d --wait».
4. For that hostname, bypass caching for `/api/*» and avoid interactive
   Cloudflare Access or browser challenge policies that device clients cannot
   satisfy. Keep API key authentication enabled and send the key over HTTPS.

The `cloudflared» container shares only the edge network with the ingress.
Ingress forwards validated `/api/» paths to the API listener. The
administration and dashboard WebSockets use a separate listener. Cloudflare
controls its own timeout and upstream connection handling, so a dropped origin
connection can appear as a proxy error to the device. Use a direct local
connection when checking the exact transport outcome.

## Build a test API

The first installation creates three ordinary persisted rules.

- `GET /api/ping» returns `{"ok":true}».
- `GET /api/heartbeat» returns `{"ok":true}».
- `POST /api/heartbeat» returns `{"received":true}».

In **Endpoints**, select **New endpoint**, choose the method, enter the path and
configure the response. Supported methods are GET, POST, PUT, PATCH, DELETE, HEAD
and OPTIONS. Configure HEAD and OPTIONS explicitly. Higher priority matches
first. Ties go to the oldest rule. Path, query, header and body conditions are
ANDed. Query comparisons accept any occurrence of a repeated parameter. Use
`:name» for a single decoded segment and final `*name» for one or more segments.
Use dot notation for JSON body fields. Exact body conditions accept UTF-8 or
base64-encoded bytes. The test panel calls this installation's API origin and
opens the captured exchange through Request History.

Response modes include JSON, text, XML, HTML, base64-defined raw bytes, full
files, chunks, empty, sequential, randomised and manual responses. Response text
is sent as entered, so malformed JSON is valid test configuration. Configure
headers, status and content type separately. Node.js controls framing headers
such as `Content-Length» and `Transfer-Encoding».

Use `{{counter}}», `{{now}}», `{{id}}», `{{request.method}}»,
`{{request.path}}», `{{params.name}}», `{{query.name}}», `{{headers.name}}»,
`{{body.name}}», `{{vars.name}}» and `{{file.sha256}}». Prefix a reference
with `json:» to insert a JSON-encoded value. For example,
`{"path":{{json:request.path}},"request":{{json:id}}}». Templates read only the
provided fields. Treat configured test variables as public response data.

### Requests and fault scenarios

**Request History** updates every two seconds by default. Filter by text,
endpoint, method, status and UTC dates. Select a row to inspect both directions,
switch between JSON, raw text and hexadecimal, or copy a redacted cURL command
using a placeholder hostname. Export selected rows as JSON. Logs retain bounded
payload previews, and the dashboard Settings page manages history retention
and additional redacted field names.

For a deterministic retry test, set a rule to return a file chunk. Enable fault
injection, choose **corrupt** or **truncate**, set probability to 100% and
select request number 1. Reset the rule counter, then send the same chunk
request twice. The first response differs and the retry returns the original
bytes. Additional fault modes include selected HTTP errors, empty or malformed
bodies, altered content types, random delays and abrupt disconnection. The
no-response mode holds the connection for a bounded time and then closes it.
Truncation returns fewer bytes with the corresponding shorter content length.

For response sequences, configure JSON step objects such as
`[{"mode":"text","body":"first"},{"mode":"empty","status":204}]». Sequential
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
ranges return 416 with `Content-Range: bytes */SIZE». Partial responses return
206, `Content-Range», `Content-Length» and `Accept-Ranges: bytes».

Chunk rules use either a zero-based index or a zero-based offset and positive
length. Query parameter names are configurable, and the same names can refer to
path parameters. The final chunk is shortened to the remaining bytes. Chunks
can be requested repeatedly and in any order. Choose raw bytes, base64 text or a
JSON wrapper. The file metadata object exposes `size», `sha256», `crc32»,
`version», `chunkSize» and `chunkCount» in templates. Create only synthetic
fixtures when sharing configurations and logs.

### Example commands

Set `API_ORIGIN» to your own base URL and `PLAYGROUND_API_KEY» to your deployment
key. The following example assumes **Create distribution examples** was used.
The custom JSON command assumes a GET rule at `/api/custom».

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

The named `playground-data» volume holds SQLite, uploaded files and Node-RED
runtime state. Stop the Compose services before copying the full volume so the
database and binary files represent the same point in time. Keep an independent
backup before updating. Change `PLAYGROUND_IMAGE» to the new release version,
then run `docker compose pull» and `docker compose up -d --wait». Never mount
over `/opt/playground». For a bind mount, give the container's UID 1000 write
permission. A single application instance must own a volume at a time.

## Runtime configuration

- `ADMIN_USERNAME», `ADMIN_PASSWORD», `NODE_RED_CREDENTIAL_SECRET» and
  `API_KEY» supply authentication. `API_AUTH_ENABLED» defaults to `true».
  Set it explicitly to `false» to allow anonymous test endpoints by default.
  An individual rule can inherit, require or waive the deployment API key.
  Clients may use `X-API-Key» or `Authorization: Bearer …».
- `PLAYGROUND_IMAGE», `ADMIN_BIND», `ADMIN_PORT», `API_BIND» and `API_PORT»
  control Compose deployment. Default ports are 1880 and 8080 on loopback.
  `TZ» changes container display time. Persisted request timestamps are UTC.
- `LOG_RETENTION_DAYS», `LOG_MAX_ENTRIES» and `LOG_MAX_BODY_BYTES» default to
  7 days, 5,000 records and 4,096 bytes per body preview.
- `MAX_UPLOAD_BYTES», `MAX_STORED_FILE_BYTES» and `MAX_CHUNK_BYTES» default to
  32 MiB per upload, 1 GiB total files and 256 KiB per raw chunk.
- `MAX_REQUEST_BYTES», `MAX_REQUESTS_PER_MINUTE» and `MAX_CONCURRENT_REQUESTS»
  default to 1 MiB, 1,200 requests per instance per minute and 48 concurrent API
  requests. Requests rejected at the admission limit are excluded from history.
- `MAX_PENDING_REQUESTS» and `MAX_RESPONSE_DELAY_MS» default to 16 requests
  and 30,000 ms. Manual and no-response timeouts are configurable per rule up to
  120 seconds. Proxies may close earlier.
- `CLOUDFLARE_TUNNEL_TOKEN» is required only for the `tunnel» profile.
- For source runs, `DATA_DIR», `APP_ADMIN_PORT» and `APP_API_PORT» can override
  `./data», 1880 and 8080. Leave the internal container ports at their defaults
  when using the supplied Compose file.

### Troubleshooting

- **App exits immediately.** Check `docker compose logs app» for the variable
  name or data-volume permission error. Startup does not print secret values.
- **401 from API.** Check the API key, endpoint authentication and namespace.
  For dashboard 401s, use the administrator username and password.
- **404 for a known route.** Check the method, enabled state and all match conditions.
  A matching rule that references a deleted upload also returns 404.
- **416 from binary downloads.** Verify the file size and request one range.
  For application chunks, check the zero-based offset or index.
- **Pending request disappears.** Check Request History for fallback, server
  interruption or a disconnection. Raise the timeout if the client and any
  reverse proxy allow a longer wait.

## Architecture, security and development

Node-RED starts a bundled dispatcher flow and six FlowFuse Dashboard 2.0 pages.
A dedicated Node.js HTTP server supplies the dispatcher with the original
request and response streams. SQLite stores rules, counters, queues, settings,
file metadata and redacted history. File content is streamed from a persistent
volume. The runtime starts with telemetry and the Node-RED editor disabled.
See [security details](SECURITY.md) and [third-party notices](THIRD-PARTY.md).

Use Node.js 24 and npm. Install with `npm ci», run the runtime tests with `npm
test», then install Chromium with `npx playwright install chromium» and run
`npm run test:browser». To test container packaging and volume replacement,
run `docker build -t api-playground:local .» followed by
`node scripts/container-test.mjs api-playground:local». The integration suite
copies only the Compose configuration into its deployment directory.

Distributed under the [MIT Licence](LICENSE).
