# Smarta V2 sensor commissioning

Version 1.2.1 adds an opt-in bench backend for the existing Smarta Gateway V2
contract. It authenticates sensor authorisation; LoRa telemetry remains plaintext.
Gateway device authentication continues to use the existing P-256/bearer protocol.
No Gateway firmware change is required.

## Configure the pilot

1. Keep the existing Gateway registered and approved under **Devices**.
2. Open **Smarta Sensors** and enable the sensor service. While enabled,
   `/api/heartbeat` and `/api/telemetry` are handled by this service instead of
   configurable endpoint rules. Those rules remain saved. Built-in responses
   request a 30-second heartbeat. Use **Gateway OTA version** for the selected
   Gateway to offer a firmware release on this heartbeat. The metadata, chunk
   and status endpoints continue to use their existing rules.
3. Import the sensor's private `portal-registration.json`. Its candidate key is
   retained on first reservation. Importing a different candidate for an exact
   existing manufacturing tuple does not rotate the key: the console reports
   the mismatch and the operator must reconcile it before programming.
4. Program the matching factory NVS image over trusted USB and read it back.
   Only then select **Mark factory partition programmed**. Sensor factory reset
   must preserve that partition. This server does not flash hardware.
5. Import the approved measurement schema. For the radar pilot, use
   `config/radar-schema.json` from the sensor repository. Product/schema pairs
   and common measurement ID definitions are immutable once admitted.
6. Under **Gateway sites**, assign the approved Gateway to a customer and site.
   Use **Site assets** to create the assets at that site.
7. Double-tap the approved Gateway's physical button to open its LoRa window. Hold the
   sensor's application button for 3–8 seconds, then release. The sensor and
   Gateway retry the exchange. Inspect Gateway progress, operation results,
   sensor-confirmed registration and recent readings in the console.
8. On the paired sensor, select one of its site's assets and click **Link sensor to asset**.
   A site asset can receive measurements from several sensors. The asset view lists
   the latest decoded fields from each currently linked sensor.

The first successful LoRa pairing of a factory-registered sensor uses its
product's sole admitted schema. The site binding is committed after the factory
proof succeeds. The sensor starts collecting readings while it is unlinked.
The distinct asset link applies to readings stored after selection. An existing
sensor can pair again at a newer generation. An active sensor that changes Gateway
within the same site keeps its explicit asset link. After unlinking, a reported
factory reset, or a transfer to a different site, the asset must be selected again.

The pilot profile reports every 3600 seconds. Manually triggering the sensor
can provide another immediate reading. The server profile uses a 3600-second
default and maximum; remote reporting-interval configuration is not implemented.

## Authentication, persistence and revocation

The server checks the factory registry and Gateway eligibility, authenticates
the sensor proof against the complete V2 context, and derives distinct operational
keys with HKDF-SHA256. A revoked sensor still requires deliberate restoration by
an administrator. The factory key is never
sent to the Gateway. Challenge, grant, generations and operation IDs are durable.
Exact retries do not rotate keys or advance counters. A new sensor nonce advances
the generation; obsolete proofs cannot obtain a grant.

Use **Revoke sensor** to cancel pending authorisations and queue a newer-generation
remove operation. Revocation reaches the Gateway on a successful heartbeat;
offline Gateways retain their last committed authorisation until then. Historical
queued telemetry with an originally valid registration retains its attribution
and can still drain after revocation. This does not authorise new LoRa traffic.

Pairing with another site-assigned Gateway using a fresh factory proof creates a
new generation, queues removal on the old Gateway, and preserves old readings
under their original site and asset. The old Gateway applies removal on its next
authenticated heartbeat. A factory reset that reaches its Gateway also clears
the current site link on the next heartbeat. If radio contact fails during reset,
the sensor clears locally. A maintainer can use **Remove from site** to queue
unlinking, or a later valid pairing can move the sensor to another Gateway.
The dashboard is the single-admin Playground bench surface. Customer account
access and tenant-scoped views belong in the production portal.

## Endpoints

When enabled, the public API accepts the existing contracts:

- `PUT /api/factory/sensors/<12-hex-device>`: deployment API key required.
  Body: `device`, `serial`, `product`, `hardware_revision`, `candidate_key`.
  Reply echoes the manufacturing tuple, retained `factory_key` and `state`.
- `PUT /api/factory/sensors/<device>/completion`: same key and tuple, without
  the candidate key. Completes registration idempotently after USB verification.
- `POST /api/heartbeat`: an approved Gateway bearer token is mandatory; a static
  API key cannot act as a Gateway. The existing `sensor_sync` extension exchanges
  pairing requests, exact queued operations/results, schema requests and status.
- `POST /api/telemetry`: Gateway token required. Up to two records, durable
  exact-tuple receipts, attribution and schema validation. Counters are canonical
  decimal strings through the full uint64 range. Conflicting duplicates fail;
  a failed batch commits no records.

The `/api/factory/` namespace is always reserved, including while disabled.
These requests and built-in sensor heartbeat/telemetry responses never enter
generic request history, templates or configuration exports. The sensor console
is the telemetry inspection surface. Admin mutations reuse Basic authentication
and the existing same-origin/`x-playground-action: 1` checks:

- `GET /manage/sensors`, `PUT /manage/sensors/config` (`enabled` Boolean).
- Factory reservation/completion under `/manage/factory/sensors/<device>`.
- `POST /manage/sensor-schemas` with a schema operation body.
- `PUT /manage/sensors/<device>/assignment` with `gateway`, `asset`, `schema`.
- `PUT /manage/sensor-sites/gateways/<gateway>` with `customer`, `site`.
- `POST /manage/sensor-sites/assets` with `customer`, `site`, `name`.
- `PUT /manage/sensors/<device>/asset` with the selected asset's `asset` ID.
- `POST /manage/sensors/<device>/unlink` queues removal without revoking the factory identity.
- `POST /manage/sensors/<device>/revoke`.

Factory metadata is limited to 1000 sensors, admitted schemas to 128 definitions,
pending operations to 1000 and durable readings to 100000. Reaching a storage
limit refuses new writes; it does not discard unacknowledged data. The console
shows the newest 50 readings and 100 operations. Long-term archival is deferred.

## Storage and upgrade

`/data/sensors.sqlite` and its WAL files hold keys, retained transcripts,
registrations and readings. Factory keys are stored in plaintext in this private
test volume. Restrict access to the volume and backups. The normal configuration
export intentionally excludes this database, so it is not a credential backup.
Use a consistent backup/snapshot of the complete stopped application volume.

Upgrade the `app` and `ingress` containers to the same `1.2.1` image, retaining
the existing `/data` mount, credentials, ports and tunnel configuration. The
feature starts disabled on first upgrade. Existing 1.1 device tokens and endpoint
configuration are retained; enabling the sensor service changes heartbeat routing.

## Verification

`npm test` includes known-answer HMAC/HKDF vectors from Smarta-Protocol's native
C++ fixture, manufacturing conflicts, assignment/claim checks, invalid and stale
proofs, restart/retry durability, revocation, immutable schemas, real HTTP
credential separation/history exclusion and atomic uint64 telemetry receipts.
`npm run test:browser` covers factory import, schema admission, explicit Gateway
assignment and revocation using synthetic credentials. Hardware commissioning
must be completed against the deployed image before claiming end-to-end success.
