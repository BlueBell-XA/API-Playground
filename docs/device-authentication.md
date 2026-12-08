# Device provisioning and authentication protocol

Protocol version 1, introduced in API Playground 1.1.0. This document is the
authoritative description of the protocol. The automated tests in
`test/devices.test.js` check the server against it, including the published
[test vector](device-auth-test-vectors.json).

Every device runs identical firmware. A device generates its own key pair,
shows its public key fingerprint as a QR code, and waits for an administrator
to register that fingerprint. After approval it proves possession of its
private key by signing a server challenge and receives an access token. No API
key, password, private key or other credential is compiled into firmware or
handed to the device.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## Contents

1. [Roles and trust model](#1-roles-and-trust-model)
2. [Device identity](#2-device-identity)
3. [Provisioning QR code](#3-provisioning-qr-code)
4. [Provisioning sequence](#4-provisioning-sequence)
5. [Request authentication challenge](#5-request-authentication-challenge)
6. [Challenge signing](#6-challenge-signing)
7. [Verify authentication challenge](#7-verify-authentication-challenge)
8. [Authenticated API requests](#8-authenticated-api-requests)
9. [Tokens, renewal and revocation](#9-tokens-renewal-and-revocation)
10. [Polling, retry and backoff](#10-polling-retry-and-backoff)
11. [Persistent identity and factory reset](#11-persistent-identity-and-factory-reset)
12. [Errors and status codes](#12-errors-and-status-codes)
13. [Implementing with embedded libraries](#13-implementing-with-embedded-libraries)
14. [Test vectors](#14-test-vectors)
15. [Example client pseudocode](#15-example-client-pseudocode)
16. [Management API for commissioning clients](#16-management-api-for-commissioning-clients)
17. [Security notes](#17-security-notes)

## 1. Roles and trust model

- **Device**: any autonomous HTTP client. It owns one ECDSA P-256 private key.
- **Administrator**: a person with the dashboard credentials. Only an
  administrator can register, approve, revoke or delete a device.
- **Server**: an API Playground installation. Authentication endpoints live on
  the API listener and are reachable through the public ingress. Management
  operations live only on the administration listener.

The device fingerprint is the device identity. The administrator obtains it
independently, from the QR code on the physical device. A fingerprint that an
unknown internet client advertises is never trusted on its own: polling never
creates, approves or trusts a device. Hardware identifier, MAC address, IMEI,
serial number, manufacturer, model and firmware version are optional,
self-reported metadata. They are displayed for information only and never
authenticate a device.

All production traffic MUST use HTTPS, and the client MUST validate the server
certificate. TLS provides confidentiality. Signatures prove device identity.
The protocol adds no application-level encryption.

## 2. Device identity

| Property | Value |
| --- | --- |
| Algorithm | ECDSA over NIST P-256 (secp256r1, prime256v1) |
| Signature hash | SHA-256 |
| Public key format | DER-encoded SubjectPublicKeyInfo (SPKI), uncompressed point, named curve |
| Public key transmission | base64url without padding (RFC 4648 §5) |
| Fingerprint | SHA-256 of the DER SPKI bytes |
| Fingerprint text | 64 lowercase hexadecimal characters |
| Private key | Generated on the device. It never leaves the device. |

The canonical SPKI is exactly 91 bytes: this fixed 26-byte header followed by
the 65-byte uncompressed point `04 || X || Y`, with X and Y as 32-byte
big-endian integers.

~~~text
30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00
~~~

The server parses the submitted key, requires an EC key on P-256, re-encodes
it, and requires the re-encoding to equal the submitted bytes. It rejects
compressed points, explicit curve parameters, points not on the curve, other
curves, other algorithms, trailing bytes, standard base64, padding and any
non-canonical base64url. The fingerprint is computed over these canonical
bytes, so the device MUST compute its fingerprint over the same 91 bytes it
sends.

~~~text
device_id = lowercase_hex(SHA-256(spki_der))     // 64 characters
public_key = base64url_nopad(spki_der)           // 122 characters
~~~

## 3. Provisioning QR code

The QR code contains this plain text, with no whitespace or line ending:

~~~text
APG1:<device_id>
~~~

`APG1` is the format version and is uppercase. `<device_id>` is exactly 64
lowercase hexadecimal characters. Example:

~~~text
APG1:7c591f8d2b4036a9e5d17c028b4f936a1d8e205c7f6943ab0e12d5689c4a7b31
~~~

The QR code MUST NOT contain a private key, access token, API key or any
deployment secret. Any QR encoding mode and error-correction level that
reproduces the text exactly is acceptable. The dashboard also accepts the bare
64-character fingerprint. Uppercase hexadecimal, a lowercase prefix, another
version prefix or a wrong length is rejected.

## 4. Provisioning sequence

~~~text
Device                                  Server                         Administrator
  | generate P-256 key pair (once)        |                                  |
  | compute device_id, show APG1 QR       |                                  |
  |-- POST /api/auth/challenge ---------->|                                  |
  |<-- 202 pending_approval --------------|                                  |
  |   ... poll every 3 s with jitter ...  |        scan QR, paste APG1 text  |
  |                                       |<-- register (+ approve) ---------|
  |-- POST /api/auth/challenge ---------->|                                  |
  |<-- 200 challenge (id, nonce, 60 s) ---|                                  |
  | sign message with private key         |                                  |
  |-- POST /api/auth/verify ------------->|                                  |
  |<-- 200 authenticated, access_token ---|                                  |
  |-- POST /api/heartbeat  Bearer ------->|                                  |
~~~

1. On first boot the device generates its key pair and stores the private key
   persistently.
2. It computes `device_id` and displays `APG1:<device_id>`.
3. It calls `POST /api/auth/challenge` about every three seconds.
4. While the fingerprint is unregistered or not yet approved, the server
   returns `202 pending_approval`. The device keeps its key and keeps polling.
5. The administrator scans the QR code, pastes the text on the **Devices**
   page, optionally names the device and approves it. Registration may happen
   before the device has ever contacted the server.
6. The next challenge request receives a challenge. The device signs it and
   calls `POST /api/auth/verify`.
7. The server returns an access token. The device uses it as a bearer token
   on protected endpoints until it expires or is rejected, then repeats step 6.

## 5. Request authentication challenge

`POST /api/auth/challenge`, `Content-Type: application/json`. No API key or
bearer token is needed.

~~~json
{
  "protocol_version": 1,
  "device_id": "<64 lowercase hex characters>",
  "public_key": "<base64url DER SPKI>",
  "hardware_id": "optional",
  "mac_address": "optional",
  "imei": "optional",
  "serial_number": "optional",
  "manufacturer": "optional",
  "model": "optional",
  "firmware_version": "optional"
}
~~~

| Field | Rule |
| --- | --- |
| `protocol_version` | Required JSON integer `1`. |
| `device_id` | Required. Must equal the fingerprint of `public_key`. |
| `public_key` | Required. Canonical P-256 SPKI as described in section 2. |
| Metadata fields | Optional strings, up to 128 characters, no control characters. Omit, or send `null` or `""`, when unknown. |

Any other property is rejected. The request body is limited to 2,048 bytes.

**Not registered or not approved: HTTP 202**

~~~json
{ "status": "pending_approval", "retry_after_seconds": 3 }
~~~

The response also carries `Retry-After: 3`. Unknown fingerprints are not
written to the database. The dashboard may list up to 64 recently polling
unregistered fingerprints in memory for 10 minutes, clearly marked as
unverified.

**Approved: HTTP 200**

~~~json
{
  "status": "challenge",
  "challenge_id": "<22-character base64url identifier>",
  "nonce": "<43-character base64url encoding of 32 random bytes>",
  "expires_in": 60
}
~~~

The server generates both values with a cryptographically secure random
number generator, binds the challenge to the fingerprint and the validated
public key, and stores it until it is used or 60 seconds pass. A device has at
most four outstanding challenges. Requesting a fifth discards the oldest. The
first successful approved request also stores the public key and the reported
metadata on the device record.

**Revoked: HTTP 403**

~~~json
{ "status": "revoked" }
~~~

## 6. Challenge signing

The signed message is the UTF-8 bytes of:

~~~text
API-PLAYGROUND-AUTH-V1\n<device_id>\n<challenge_id>\n<nonce>
~~~

Each `\n` is one LF byte (0x0A). There is no trailing newline. Use the exact
transmitted strings: the lowercase fingerprint, the `challenge_id` text and the
base64url `nonce` text. Do not decode the nonce, add whitespace or serialise
anything as JSON. All four parts are ASCII, so the message is always
`22 + 1 + 64 + 1 + 22 + 1 + 43 = 154` bytes.

Sign with ECDSA P-256 using SHA-256 as the message digest. Send the signature
as an ASN.1 DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`, 70–72
bytes in practice), encoded as base64url without padding.

**Hash exactly once.** There are two kinds of signing interface:

| Interface kind | Input you pass | Examples |
| --- | --- | --- |
| Hash-and-sign | The 154-byte message | Node.js `crypto.sign('sha256', msg, key)`, OpenSSL `EVP_DigestSign`, `openssl dgst -sha256 -sign`, Python `key.sign(msg, ec.ECDSA(hashes.SHA256()))`, PSA `psa_sign_message(..., PSA_ALG_ECDSA(PSA_ALG_SHA_256), msg, ...)` |
| Sign a precomputed digest | `SHA-256(message)`, 32 bytes | mbedTLS `mbedtls_ecdsa_write_signature` and `mbedtls_pk_sign` with `MBEDTLS_MD_SHA256`, PSA `psa_sign_hash`, Python with `Prehashed(SHA256())`, hardware secure elements |

Passing the digest to a hash-and-sign interface, or hashing twice before a
digest interface, produces a valid-looking signature that the server rejects.
The test suite includes this double-hashing case.

**Encoding.** Some interfaces return the raw 64-byte `r || s` form (IEEE
P1363): PSA Crypto, Web Crypto and many secure elements. Convert it to DER:
encode `r` and `s` as minimal big-endian unsigned INTEGERs (strip leading zero
bytes and prepend one `0x00` when the high bit is set), then wrap them in a
SEQUENCE. The test vector includes both forms.

The server accepts any valid ECDSA signature, including high-S values. ECDSA
signatures are randomised unless the signer uses RFC 6979, so the same message
signed twice gives different signatures. Both are valid.

## 7. Verify authentication challenge

`POST /api/auth/verify`, `Content-Type: application/json`.

~~~json
{
  "protocol_version": 1,
  "device_id": "<device fingerprint>",
  "challenge_id": "<challenge identifier>",
  "signature": "<base64url DER signature>"
}
~~~

The server removes the challenge atomically before checking anything else, so
each challenge can be presented once whatever the outcome. It then confirms
that the challenge belonged to that device and has not expired, that the device
is still approved, rebuilds the message, and verifies the signature with the
stored public key. Concurrent requests with the same challenge produce at most
one token.

**Success: HTTP 200**

~~~json
{
  "status": "authenticated",
  "access_token": "<43-character base64url token>",
  "token_type": "Bearer",
  "expires_in": 86400
}
~~~

**Any challenge or signature failure: HTTP 401**

~~~json
{ "status": "error", "error": "authentication_failed" }
~~~

Unknown, expired, consumed, foreign or mismatched challenges and invalid
signatures all return this response, which reveals no verification detail.
Request a new challenge and try again. A revoked device receives
`403 {"status":"revoked"}`.

## 8. Authenticated API requests

~~~http
POST /api/heartbeat HTTP/1.1
Authorization: Bearer <access_token>
Content-Type: application/json
~~~

Only the `Authorization: Bearer` header carries a device token. Each endpoint
has an authentication mode, set in the dashboard endpoint editor:

| Mode | Accepts |
| --- | --- |
| Deployment default | The `API_AUTH_DEFAULT` setting (static API key unless changed) |
| No authentication | Anyone |
| Static API key | `X-API-Key` or `Authorization: Bearer <API_KEY>` |
| Provisioned device token | A valid device token only. The static API key is refused. |
| API key or device token | Either credential |

A missing, unknown, expired or revoked token gets `401` with
`{"error":"Invalid API credentials"}`. The server takes the device identity only
from the token. A `device_id` in a request body or query has no authority.
Response templates can read `{{device.id}}` and `{{device.name}}`. Tokens and
key material are never available to templates.

## 9. Tokens, renewal and revocation

- Tokens are opaque: 32 random bytes encoded as base64url (43 characters).
  They are not JWTs and carry no readable claims.
- The server stores only the SHA-256 hash of each token, never the plaintext.
- Lifetime defaults to 86,400 seconds and is set with
  `DEVICE_TOKEN_TTL_SECONDS` (300 to 2,592,000). Use `expires_in` from the
  response rather than a constant. Expiry uses server time. The device does not
  need a trusted clock.
- Each device holds at most `MAX_DEVICE_TOKENS` active tokens (default 4).
  Issuing another invalidates the oldest.
- There are no refresh tokens. To renew, repeat the challenge and verify steps
  with the same private key. An approved device never needs administrator
  approval again because a token expired.
- An administrator can revoke a single token, all tokens of a device, or the
  device itself. Revoking or deleting a device invalidates all its tokens and
  outstanding challenges immediately. Re-enabling a revoked device does not
  restore old tokens. The device must authenticate again.
- Expired tokens and challenges are removed automatically every minute.

A bearer token works for whoever holds it until it expires or is revoked.
Protecting the private key and the current token on the device is the
client's responsibility.

## 10. Polling, retry and backoff

| Situation | Recommended client behaviour |
| --- | --- |
| `202 pending_approval` | Wait `retry_after_seconds` (3 s) plus 0–1 s of random jitter, then poll again with the same key. |
| `200 challenge` | Sign and verify promptly, well within `expires_in`. |
| `401` from verify | Request a new challenge. After three consecutive failures, back off as for server errors. |
| `401` from a protected endpoint | Discard the token and authenticate again, once. If authentication then fails, back off. |
| Token near expiry | Authenticate again shortly before `expires_in` elapses, or on the first 401. |
| `403 revoked` | Stop fast polling. Retry no more often than every 5–15 minutes, and show a revoked state locally. |
| `429` | Wait at least the `Retry-After` header value in seconds, plus jitter. |
| `400` | Fix the request. Retrying the same request will fail. |
| `5xx`, timeouts, network errors | Exponential backoff: 2 s, 4 s, 8 s … capped at 300 s, with ±20% jitter. Reset after a success. |

The server applies its own allowance to the anonymous authentication endpoints,
separate from authenticated API traffic: `MAX_AUTH_REQUESTS_PER_MINUTE`
(default 600) across the installation, and 60 challenge requests per minute per
fingerprint. At one poll every three seconds, a device uses 20 per minute, so
the default supports about 25 unprovisioned devices polling at once. Raise the
setting for larger fleets. Limits use fixed one-minute windows and ignore
forwarded IP headers.

## 11. Persistent identity and factory reset

- Generate the key pair once, on first boot, from a cryptographically secure
  random source, and store the private key in persistent, ideally encrypted or
  hardware-protected, storage.
- Keep the key across reboots and normal firmware updates. Never regenerate it
  while polling or after a token expires.
- The access token may be kept in RAM or storage. Losing it only requires a new
  challenge-response.
- A factory reset that erases the private key creates a new identity with a new
  fingerprint and QR code. The administrator must register it again and should
  delete or revoke the old registration.
- If the private key may have been exposed, revoke the device and provision a
  new key.

## 12. Errors and status codes

All authentication responses use `Content-Type: application/json;
charset=utf-8` and `Cache-Control: no-store`. Authentication traffic is not
recorded in Request History.

| Status | Body | Meaning |
| --- | --- | --- |
| 200 | `challenge` or `authenticated` | Success |
| 202 | `{"status":"pending_approval","retry_after_seconds":3}` | Not registered or awaiting approval |
| 400 | `{"status":"error","error":"invalid_request"}` | Malformed JSON, missing, extra or invalid field |
| 400 | `{"status":"error","error":"unsupported_protocol_version"}` | `protocol_version` is not 1 |
| 400 | `{"status":"error","error":"invalid_public_key"}` | Not a canonical P-256 SPKI |
| 400 | `{"status":"error","error":"fingerprint_mismatch"}` | `device_id` is not the key's fingerprint |
| 401 | `{"status":"error","error":"authentication_failed"}` | Verification failed |
| 403 | `{"status":"revoked"}` | Device revoked |
| 404 | `{"status":"error","error":"not_found"}` | Unknown path under `/api/auth/` |
| 405 | `{"status":"error","error":"method_not_allowed"}` | Not POST (`Allow: POST`) |
| 413 | `{"status":"error","error":"request_too_large"}` | Body over 2,048 bytes |
| 415 | `{"status":"error","error":"unsupported_media_type"}` | Not `application/json` |
| 429 | `{"status":"rate_limited","retry_after_seconds":N}` | Allowance exceeded, with `Retry-After` |
| 503 | `{"status":"unavailable","retry_after_seconds":5}` | Too many outstanding challenges installation-wide |

`/api/auth/` is reserved. Configured endpoints cannot use it, including through
case variations, and parameter or wildcard rules never receive its traffic.

## 13. Implementing with embedded libraries

The protocol uses only standard primitives: a P-256 key pair, SHA-256, ECDSA,
base64url and DER.

**ESP-IDF 6.x (Mbed TLS 4, PSA Crypto).** Call `psa_crypto_init()` first.
Generate a persistent key with `psa_generate_key()` using
`PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)`, 256 bits,
`PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_SIGN_HASH`,
`PSA_ALG_ECDSA(PSA_ALG_SHA_256)` and a persistent lifetime and key ID, or keep
the key in a hardware-backed opaque key where available.
`psa_export_public_key()` returns the 65-byte uncompressed point. Prepend the
26-byte SPKI header from section 2. `psa_sign_message()` hashes internally.
`psa_sign_hash()` takes the 32-byte digest. Both return raw `r || s`, so convert
to DER.

**ESP-IDF 5.x (Mbed TLS 3).** `mbedtls_pk_write_pubkey_der()` writes the SPKI
at the end of the supplied buffer and returns its length.
`mbedtls_ecdsa_write_signature()` and `mbedtls_pk_sign()` with
`MBEDTLS_MD_SHA256` take the precomputed digest from `mbedtls_sha256()` and
return a DER signature.

**General.** Use the platform's secure random generator. Base64url is the
standard alphabet with `+` → `-` and `/` → `_` and no `=` padding. Check the
server certificate against a trusted CA bundle, for example ESP-IDF's
certificate bundle. Keep the device clock reasonable for certificate validity,
though the protocol itself does not depend on device time.

## 14. Test vectors

[`device-auth-test-vectors.json`](device-auth-test-vectors.json) holds a
complete synthetic vector, and the test suite verifies it. The private scalar
is derived from a public label and is published only for testing. Never use it
on a real device.

| Item | Value |
| --- | --- |
| Private scalar d (hex) | `34ad8d0b0df0f4e5545720a371edc550fc4ee520e06ee64c64a866696a04c998` |
| SPKI DER (hex) | `3059301306072a8648ce3d020106082a8648ce3d0301070342000483d2b952ef3df2795c5c09e4fecab7d9338f1e63c1e25db32065dd152ba1ef09b588d4c8e1587a5278e739beb0119fb8ba0c88c4f64e88e76e8df6b7b4bc0bc1` |
| `public_key` | `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg9K5Uu898nlcXAnk_sq32TOPHmPB4l2zIGXdFSuh7wm1iNTI4Vh6UnjnOb6wEZ-4ugyIxPZOiOdujfa3tLwLwQ` |
| `device_id` | `f6298c0868d46a37cf8d6d55e160b4885a68882613c58ea103b3553f2cf5d99e` |
| QR text | `APG1:f6298c0868d46a37cf8d6d55e160b4885a68882613c58ea103b3553f2cf5d99e` |
| `challenge_id` | `AQIDBAUGBwgJCgsMDQ4PEA` |
| `nonce` | `__79_Pv6-fj39vX08_Lx8O_u7ezr6uno5-bl5OPi4eA` |
| Message (hex, 154 bytes) | `4150492d504c415947524f554e442d415554482d56310a6636...6541` (full value in the JSON file) |
| SHA-256 of message | `2c779926e635a8105a6d47302a090a79656116052a4d62a6d4aef35a93ddbccd` |
| Signature, DER (hex) | `3045022100d22c87bad63061bc41f7658317bbec9970e52e0e051ef841df5de6cc21e8c27402203dcc31a6e82f0d620e1dcce7c88d7c6a93c8b9ffd15d3e568401188c433206dc` |
| `signature` | `MEUCIQDSLIe61jBhvEH3ZYMXu-yZcOUuDgUe-EHfXebMIejCdAIgPcwxpugvDWIOHcznyI18apPIuf_RXT5WhAEYjEMyBtw` |
| Signature, raw r‖s (hex) | `d22c87bad63061bc41f7658317bbec9970e52e0e051ef841df5de6cc21e8c2743dcc31a6e82f0d620e1dcce7c88d7c6a93c8b9ffd15d3e568401188c433206dc` |

To check a client implementation:

1. Import d and confirm your library produces the same SPKI, `public_key` and
   `device_id`.
2. Build the message from `device_id`, `challenge_id` and `nonce` and compare
   its bytes and SHA-256 with the table.
3. Verify the published signature with your verification routine.
4. Sign the message with your signing routine and verify your own signature
   against the public key. The bytes will differ from the published signature.
5. Convert the raw r‖s form to DER and compare with the DER value.

`node scripts/device-auth-vectors.mjs` regenerates the vector with a fresh
signature.

## 15. Example client pseudocode

~~~text
const BASE = "https://api.example.invalid"

on first boot:
    if no stored key: key = generate_p256_keypair(); store_private_key(key)

spki       = spki_der(key.public)                 // 91 bytes
public_key = base64url_nopad(spki)
device_id  = hex_lower(sha256(spki))
display_qr("APG1:" + device_id)

token = none
token_expires_at = 0
failures = 0

function authenticate():
    loop:
        r = POST BASE/api/auth/challenge {protocol_version: 1, device_id, public_key,
                                          firmware_version: FW_VERSION}
        if r.status == 202: sleep(r.retry_after_seconds + random(0, 1)); continue
        if r.status == 403: show_revoked(); sleep(random(300, 900)); continue
        if r.status == 429: sleep(header(r, "Retry-After") + random(0, 1)); continue
        if r.status != 200: backoff(); continue
        message = "API-PLAYGROUND-AUTH-V1\n" + device_id + "\n" + r.challenge_id + "\n" + r.nonce
        signature = base64url_nopad(ecdsa_p256_sha256_der(key.private, utf8(message)))  // hash once
        v = POST BASE/api/auth/verify {protocol_version: 1, device_id,
                                       challenge_id: r.challenge_id, signature}
        if v.status == 200:
            token = v.access_token
            token_expires_at = monotonic_now() + v.expires_in - 60
            failures = 0
            errors = 0
            return
        if v.status == 403: show_revoked(); sleep(random(300, 900)); continue
        failures += 1
        if failures >= 3: backoff()

function api(method, path, body):
    if token == none or monotonic_now() >= token_expires_at: authenticate()
    r = request(method, BASE + path, body, headers: {Authorization: "Bearer " + token})
    if r.status == 401:
        token = none
        authenticate()
        r = request(method, BASE + path, body, headers: {Authorization: "Bearer " + token})
    return r

errors = 0                                        // reset to 0 after any successful exchange
function backoff():
    errors += 1
    sleep(min(300, 2 ^ min(errors, 9)) * random(0.8, 1.2))
~~~

## 16. Management API for commissioning clients

The dashboard uses these operations, and a future authenticated mobile
commissioning app can use them too. They exist only on the administration
listener (port 1880 in the container), never on the public ingress. Each
request needs administrator HTTP Basic credentials over a trusted HTTPS or VPN
path. Requests other than GET also need `X-Playground-Action: 1`, and any
`Origin` header must match the host. Bodies are JSON.

| Operation | Request | Result |
| --- | --- | --- |
| List devices | `GET /manage/devices` | Array of devices |
| Recently polling unregistered fingerprints | `GET /manage/devices/observed` | Unverified, bounded list |
| Register | `POST /manage/devices` `{"provisioning":"APG1:…","name":"Bench unit","approve":true}` | `201` device. `409` with the existing device if already registered |
| Inspect | `GET /manage/devices/{device_id}` | Device with active tokens (ID, issue and expiry times only) |
| Rename | `PATCH /manage/devices/{device_id}` `{"name":"…"}` | Device |
| Approve or re-enable | `POST /manage/devices/{device_id}/approve` | Device |
| Revoke | `POST /manage/devices/{device_id}/revoke` | Device. Tokens and challenges deleted |
| Revoke all tokens | `DELETE /manage/devices/{device_id}/tokens` | `{"revoked":N}` |
| Revoke one token | `DELETE /manage/devices/{device_id}/tokens/{token_id}` | `{"revoked":1}` |
| Delete | `DELETE /manage/devices/{device_id}` | `{"ok":true}` |
| Device request history | `GET /manage/history?deviceId={device_id}` | History rows |

`provisioning` accepts the QR text or a bare fingerprint. `approve` defaults to
`true`. A device's `state` is one of `pending`, `never-authenticated`,
`active` (authenticated or used the API in the last five minutes), `idle`
(holds an unexpired token but has not been active), `no-token` and `revoked`.
Holding a token alone never marks a device as active.

## 17. Security notes

- Registration requires the administrator credentials. No endpoint approves a
  device without them.
- Approve only fingerprints read from the physical device. The list of polling
  fingerprints helps with comparison but grants nothing.
- A party that learns a device's public key can request challenges for it and
  use its per-fingerprint allowance, but cannot authenticate without the
  private key. Public keys are sent only inside TLS.
- Plaintext tokens never appear in SQLite, Request History, pending-request
  inspection, exports, copied cURL commands or logs. A bearer token presented
  to an API endpoint is masked wherever it appears in that request's logged
  data.
- Device records, challenges and token hashes stay in the installation's
  SQLite database and are excluded from endpoint configuration exports.
