import { randomBytes } from 'node:crypto';
import { accessSync, closeSync, constants, existsSync, fsyncSync, mkdirSync, openSync, renameSync, rmSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { AnchorSigner } from './crypto/anchor-signer.js';

/** @typedef {import('./types.js').AnchorRow} AnchorRow */

/**
 * Writes each anchor as a JSON file under `ANCHOR_EXPORT_DIR`, for an external system (a backup
 * job, a sync agent, a WORM bucket) to carry off this host. The file is the anchor as signed: `seq`,
 * `hash`, `at`, the Ed25519 `signature` made with the key at `ANCHOR_PRIVATE_KEY_PATH` over
 * `payload` (canonical `{ at, hash, seq }`), and the `keyId` naming the public key that verifies it
 * (`GET /.well-known/audit-anchor-key`). Written atomically: a temporary file in the same directory,
 * fsync, then rename, so a reader never sees half a file. Existing files are never rewritten.
 */
export class AnchorExport {
  static FORMAT = 'atc-audit-anchor/1';

  /** @param {string} dir */
  constructor(dir) {
    this.dir = dir;
  }

  /**
   * Create the directory when missing and confirm this process can write into it; throws otherwise,
   * so a misconfigured directory stops startup instead of silently exporting nothing.
   * @param {string} dir
   */
  static prepare(dir) {
    mkdirSync(dir, { recursive: true, mode: 0o750 });
    accessSync(dir, constants.W_OK);
    return new AnchorExport(dir);
  }

  /** @param {number} seq */
  fileFor(seq) {
    return join(this.dir, `anchor-${String(seq).padStart(16, '0')}.json`);
  }

  /** @param {AnchorRow} a */
  static document(a) {
    return {
      format: AnchorExport.FORMAT,
      service: 'atc-audit',
      seq: Number(a.seq),
      hash: a.hash,
      at: new Date(Number(a.at)).toISOString(),
      atMs: Number(a.at),
      algorithm: 'Ed25519',
      keyId: a.key_id,
      payload: AnchorSigner.payload({ seq: Number(a.seq), hash: a.hash, at: Number(a.at) }).toString('utf8'),
      signature: a.signature,
    };
  }

  /**
   * @param {AnchorRow} a
   * @returns {boolean} true when a file was written, false when it already existed or `a` is the
   *   empty chain (seq 0 attests to nothing, so no `anchor-0000000000000000.json` is ever written).
   */
  write(a) {
    if (!(Number(a.seq) >= 1)) return false;
    const file = this.fileFor(Number(a.seq));
    if (existsSync(file)) return false;
    const tmp = join(this.dir, `.anchor-${randomBytes(8).toString('hex')}.tmp`);
    const fd = openSync(tmp, 'wx', 0o640);
    try {
      writeSync(fd, `${JSON.stringify(AnchorExport.document(a), null, 2)}\n`);
      fsyncSync(fd);
    } catch (err) {
      closeSync(fd);
      rmSync(tmp, { force: true });
      throw err;
    }
    closeSync(fd);
    renameSync(tmp, file);
    return true;
  }
}
