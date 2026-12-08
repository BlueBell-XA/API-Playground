// Prints the synthetic device authentication test vector published in docs/device-auth-test-vectors.json.
// The private scalar is derived from a public label. It is a test fixture and must never identify a real device.
// ECDSA signatures are randomised, so each run prints a different, equally valid signature.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';

const label = 'API Playground synthetic test vector 1';
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const scalar = BigInt('0x' + createHash('sha256').update(label).digest('hex')) % order;
const d = Buffer.from(scalar.toString(16).padStart(64, '0'), 'hex');
// Node derives the public point when importing a SEC1 private key without one.
const sec1 = Buffer.concat([Buffer.from('30310201010420', 'hex'), d, Buffer.from('a00a06082a8648ce3d030107', 'hex')]);
const privateKey = createPrivateKey({ key: sec1, format: 'der', type: 'sec1' });
const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
const deviceId = createHash('sha256').update(spki).digest('hex');
const challengeId = Buffer.alloc(16, 0).map((_, i) => i + 1).toString('base64url');
const nonce = Buffer.alloc(32).map((_, i) => 255 - i).toString('base64url');
const message = Buffer.from(['API-PLAYGROUND-AUTH-V1', deviceId, challengeId, nonce].join('\n'), 'utf8');
const signature = sign('sha256', message, { key: privateKey, dsaEncoding: 'der' });
// Raw r||s form, as produced by PSA Crypto, Web Crypto and other IEEE P1363 interfaces, for conversion tests.
const raw = Buffer.concat([...(function* () {
    let offset = 2;
    for (let i = 0; i < 2; i++) {
        const length = signature[offset + 1];
        const integer = signature.subarray(offset + 2, offset + 2 + length);
        yield Buffer.concat([Buffer.alloc(32), integer.subarray(integer.length > 32 ? 1 : 0)]).subarray(-32);
        offset += 2 + length;
    }
})()]);
if (!verify('sha256', message, { key: createPublicKey(privateKey), dsaEncoding: 'ieee-p1363' }, raw)) throw new Error('Raw self-check failed');
if (!verify('sha256', message, { key: createPublicKey(privateKey), dsaEncoding: 'der' }, signature)) throw new Error('Self-check failed');
console.log(JSON.stringify({
    description: 'Synthetic API Playground device authentication protocol version 1 test vector. Never use this key on a device.',
    derivation: 'private scalar = SHA-256(UTF-8 "' + label + '") mod n',
    private_scalar_hex: d.toString('hex'),
    public_key_spki_der_hex: spki.toString('hex'),
    public_key: spki.toString('base64url'),
    public_point_uncompressed_hex: spki.subarray(26).toString('hex'),
    device_id: deviceId,
    provisioning_qr: 'APG1:' + deviceId,
    challenge_id: challengeId,
    nonce,
    nonce_bytes_hex: Buffer.from(nonce, 'base64url').toString('hex'),
    signed_message_utf8: message.toString('utf8'),
    signed_message_hex: message.toString('hex'),
    signed_message_sha256_hex: createHash('sha256').update(message).digest('hex'),
    signature_der_hex: signature.toString('hex'),
    signature: signature.toString('base64url'),
    signature_raw_r_s_hex: raw.toString('hex')
}, null, 2));
