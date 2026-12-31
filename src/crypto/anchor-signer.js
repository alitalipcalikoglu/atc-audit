import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Canonical } from '../chain.js';

/**
 * @typedef {object} Anchor
 * @property {number} seq
 * @property {string} hash
 * @property {number} at
 */

/**
 * Signs and verifies chain anchors with Ed25519 (`node:crypto`, no dependency needed — unlike
 * `atc-auth`'s ES256/JWT, an anchor is a single detached signature, not a token format, so there is no
 * JOSE/JWK machinery to buy here). `keyId` (first 16 hex chars of the SPKI DER's SHA-256) names
 * which key produced a given anchor's signature, carried alongside it in the `anchors` table, so a
 * verifier — including one with no private key and no database, using only a published public key
 * file — knows which of the current or previous public keys it should check against.
 */
export class AnchorSigner {
  /**
   * @param {object} o
   * @param {import('node:crypto').KeyObject} [o.privateKey] Required to {@link sign}; omit for a
   *   verification-only instance (see {@link fromPublicFiles}).
   * @param {import('node:crypto').KeyObject} o.publicKey Current key; {@link keyId} is derived from it.
   * @param {import('node:crypto').KeyObject[]} [o.previousPublicKeys] Accepted for verifying
   *   anchors signed before a rotation, one per rotation still needed; not used for new signatures.
   */
  constructor({ privateKey, publicKey, previousPublicKeys = [] }) {
    this.privateKey = privateKey ?? null;
    this.publicKey = publicKey;
    this.keyId = AnchorSigner.keyId(publicKey);
    /** @type {Map<string, import('node:crypto').KeyObject>} Every key whose signatures count, by id, the current one first. */
    this.keys = new Map([publicKey, ...previousPublicKeys].map((key) => [AnchorSigner.keyId(key), key]));
  }

  /**
   * The exact bytes a signature covers — same canonical-JSON approach as the hash chain itself, so
   * an anchor's signature is over a value with no serialisation ambiguity.
   * @param {Anchor} anchor
   */
  static payload(anchor) {
    return Buffer.from(Canonical.stringify({ seq: anchor.seq, hash: anchor.hash, at: anchor.at }), 'utf8');
  }

  /**
   * @param {Anchor} anchor
   * @returns {string} base64url signature
   */
  sign(anchor) {
    return this.signBytes(AnchorSigner.payload(anchor));
  }

  /** @param {Buffer} bytes @returns {string} base64url signature with the current key */
  signBytes(bytes) {
    if (!this.privateKey) throw new Error('AnchorSigner: no private key configured, cannot sign');
    return sign(null, bytes, this.privateKey).toString('base64url');
  }

  /**
   * Checks the signature against the configured public key (the current or any previous one) that matches
   * `anchor.keyId`. Never needs the private key or a database — an external verifier can do the
   * same with just the published public key(s) and the anchor's own fields.
   * @param {Anchor & { keyId: string, signature: string }} anchor
   * @returns {{ ok: boolean, reason: string|null }}
   */
  verify(anchor) {
    return this.verifyBytes(AnchorSigner.payload(anchor), anchor);
  }

  /** @param {Buffer} bytes @param {{ keyId: string, signature: string }} by @returns {{ ok: boolean, reason: string|null }} */
  verifyBytes(bytes, { keyId, signature }) {
    const key = this.keys.get(keyId);
    if (!key) return { ok: false, reason: `signed by an unrecognised key "${keyId}"` };
    let ok;
    try {
      ok = verify(null, bytes, key, Buffer.from(signature, 'base64url'));
    } catch {
      ok = false;
    }
    return { ok, reason: ok ? null : 'signature does not match' };
  }

  /** @param {import('node:crypto').KeyObject} publicKey */
  static keyId(publicKey) {
    const der = publicKey.export({ type: 'spki', format: 'der' });
    return createHash('sha256').update(der).digest('hex').slice(0, 16);
  }

  /** The public keys for `.well-known/audit-anchor-key` and operator export (PEM, SPKI), the current one first. */
  publicKeys() {
    return [...this.keys].map(([keyId, key]) => ({ keyId, algorithm: 'Ed25519', publicKey: /** @type {string} */ (key.export({ type: 'spki', format: 'pem' })) }));
  }

  /**
   * The previous public keys: one file with a PEM block per key, so a rotation appends the key it retires.
   * @param {string|null} path
   */
  static #previousFrom(path) {
    if (!path) return [];
    const text = readFileSync(path, 'utf8');
    const blocks = text.match(/-----BEGIN ([A-Z0-9 ]+)-----[^-]*-----END \1-----/g) ?? [];
    if (blocks.length !== text.split('-----BEGIN ').length - 1) throw new Error(`${path} holds a damaged PEM block`);
    if (blocks.length === 0) throw new Error(`${path} holds no public key`);
    return blocks.map((pem) => {
      const key = pem.startsWith('-----BEGIN PUBLIC KEY-----') ? createPublicKey(pem) : null;
      if (key?.asymmetricKeyType !== 'ed25519') throw new Error(`${path} may hold Ed25519 public keys only`);
      return key;
    });
  }

  /**
   * Normal service operation: loads the private key and derives the current public key from it (no
   * separate public-key file needs to be read or kept in sync), plus the previous public keys,
   * if configured.
   * @param {{ privateKeyPath: string, previousPublicKeyPath?: string|null }} o
   */
  static fromFiles({ privateKeyPath, previousPublicKeyPath = null }) {
    const privateKey = createPrivateKey(readFileSync(privateKeyPath, 'utf8'));
    const publicKey = createPublicKey(privateKey);
    return new AnchorSigner({ privateKey, publicKey, previousPublicKeys: AnchorSigner.#previousFrom(previousPublicKeyPath) });
  }

  /**
   * Verification-only construction: no private key file, no database — exactly the "independent of
   * the database" verification path an external auditor would use with just the published public
   * key(s) (e.g. fetched from `GET /.well-known/audit-anchor-key`, saved to a file).
   * @param {{ publicKeyPath: string, previousPublicKeyPath?: string|null }} o
   */
  static fromPublicFiles({ publicKeyPath, previousPublicKeyPath = null }) {
    const publicKey = createPublicKey(readFileSync(publicKeyPath, 'utf8'));
    return new AnchorSigner({ publicKey, previousPublicKeys: AnchorSigner.#previousFrom(previousPublicKeyPath) });
  }
}
