// Native-image QR presentation wiring (experiment candidate).
//
// Route B (preferred, owner ruling 2026-12-14): the documented
// connector callback onQrDisplayed(url) delivers the connect URL
// to this local process only; it is rendered in-process to a PNG
// (0600, isolated instance dir) and the owner-facing harness
// presents that image in the owner's PRIVATE session only.
// Route A (owner terminal, displayQrCodeToConsole) remains the
// fallback and the CLI default.
//
// EXPOSURE, stated plainly: the QR image itself contains the
// sensitive binding information. "The URL text was never printed"
// does NOT mean the binding secret stayed out of model context:
// presenting the image in the private session puts the image --
// and therefore the binding payload -- into that session's
// context and chat history. That exposure is accepted by the
// owner for the private session only; it is registered here and
// in docs/qr-scan.md, never papered over. The real QR image and
// URL must never enter experiment reports, ordinary logs, git,
// or evidence. Whether an old (refreshed/expired) code is truly
// invalidated platform-side, and what duplicate confirmation
// does, is UNVERIFIED: no safety promise is made about either.
// Mitigations that do hold: single scan task per instance
// (QR-J01 flock), local image deleted at every terminal state
// and on expiry, whitelist status output (generation + path
// only, never the URL), pairing code + explicit authorization
// unchanged (scan grants nothing by itself). QR-P01: a task
// killed abnormally (e.g. SIGKILL) cannot run its terminal
// cleanup, so its image can outlive it; the NEXT scan task
// therefore removes stale qr-gen-<n>.png residue at startup --
// after taking the scan flock (so no live task's image can be
// touched; cleanup never runs outside the lock) and before any
// SDK/platform operation. The qr-presentation/ directory is
// runtime state: it is gitignored and excluded from packaging.
//
// Renderer: the MIT-licensed `qrcode` package, owner-installed
// like the connector (exact version pin + integrity check, see
// docs/qr-scan.md) and dynamically loaded; it is NOT a declared
// dependency of this project and no online QR API is ever used.
// Tests inject a synthetic renderer; the CLI has no mock path.
import {
  writeFileSync, mkdirSync, chmodSync, unlinkSync, openSync,
  fsyncSync, closeSync, statSync, lstatSync, readdirSync,
} from 'node:fs';
import { join } from 'node:path';

export const QR_RENDERER_PACKAGE = 'qrcode';
export const QR_RENDERER_VERSION = '1.5.4'; // MIT, exact pin

const err = (m) => { throw new Error(`MRB-E-QR-PRESENT: ${m}`); };

export async function loadQrRenderer() {
  let mod;
  try {
    mod = await import(QR_RENDERER_PACKAGE);
  } catch {
    err('optional QR renderer not installed; native-image '
      + 'presentation needs the owner-installed MIT qrcode '
      + `package at the exact pinned version ${QR_RENDERER_VERSION} `
      + '(see docs/qr-scan.md), or use --presentation terminal');
  }
  const toBuffer = mod?.default?.toBuffer ?? mod?.toBuffer;
  if (typeof toBuffer !== 'function')
    err('installed qrcode package exposes no toBuffer; refusing');
  // Local rendering only: >=512px, quiet zone (margin 4 modules),
  // error-correction M, PNG. The URL is passed to the renderer
  // in-process and nowhere else.
  return (url) => toBuffer(url, {
    type: 'png', width: 528, margin: 4, errorCorrectionLevel: 'M',
  });
}

// Whitelisted presentation status. Fields are fixed; the URL,
// raw renderer errors, and any credential-shaped material can
// never appear here. `sensitive` is a standing reminder that the
// image carries the binding payload into the private session.
const SENSITIVE_NOTICE = 'qr image contains sensitive binding '
  + 'info; private owner session only; never log/report/share; '
  + 'old-code invalidation unverified';

// QR-P01 stale-residue cleanup. MUST be called only while
// holding the instance scan flock and before the SDK task is
// created: under that lock no other scan task can be presenting
// an image, so every qr-gen-<n>.png present is residue from a
// task that died without terminal cleanup. Only that exact
// name shape is removed; symlinks are unlinked, never followed
// (the target is untouched). Any other entry is not ours and is
// left alone. An anomalous directory shape (symlink, not a
// directory, a directory wearing an image name, unreadable)
// fails closed before any platform operation. Returns the
// number of stale images removed.
const QR_IMAGE_NAME_RE = /^qr-gen-\d+\.png$/;
export function cleanupStaleQrImages(instanceDir) {
  const dir = join(instanceDir, 'qr-presentation');
  let lst;
  try { lst = lstatSync(dir); }
  catch (e) {
    if (e.code === 'ENOENT') return 0; // never presented: clean
    err('presentation_failed (stale qr image cleanup refused: '
      + 'presentation dir unreadable)');
  }
  if (lst.isSymbolicLink() || !lst.isDirectory())
    err('presentation_failed (stale qr image cleanup refused: '
      + 'presentation dir not a directory)');
  let names;
  try {
    chmodSync(dir, 0o700);
    names = readdirSync(dir);
  } catch {
    err('presentation_failed (stale qr image cleanup refused: '
      + 'presentation dir unreadable)');
  }
  let removed = 0;
  for (const name of names) {
    if (!QR_IMAGE_NAME_RE.test(name)) continue; // not ours
    const p = join(dir, name);
    let el;
    try { el = lstatSync(p); }
    catch { continue; } // vanished meanwhile: nothing to clean
    if (!el.isFile() && !el.isSymbolicLink())
      err('presentation_failed (stale qr image cleanup refused: '
        + 'anomalous entry in presentation dir)');
    try { unlinkSync(p); } // symlink: unlinks the link only
    catch {
      err('presentation_failed (stale qr image cleanup failed)');
    }
    removed++;
  }
  return removed;
}

export class QrImagePresenter {
  // dir: instance dir; images land in <dir>/qr-presentation/
  // (0700, files 0600). renderQrPng(url) -> Promise<Buffer>,
  // injectable for synthetic tests. onStatus(whitelistObject)
  // is notified on every generation/expiry/terminal.
  constructor({ dir, renderQrPng, onStatus } = {}) {
    if (!dir) err('presentation dir required');
    if (typeof renderQrPng !== 'function')
      err('renderQrPng function required');
    this.dir = join(dir, 'qr-presentation');
    this.renderQrPng = renderQrPng;
    this.onStatus = onStatus;
    this.generation = 0;
    this.invalidatedThrough = 0; // generations expired pre-render
    this.currentPath = null;
    this.finished = false;
  }

  #emit(status) {
    try { this.onStatus?.(status); } catch { /* presentation only */ }
  }

  #removeCurrent() {
    if (this.currentPath) {
      try { unlinkSync(this.currentPath); } catch { /* already gone */ }
      this.currentPath = null;
    }
  }

  // onQrDisplayed(url) handler. Async: rendering may complete
  // after later callbacks; a generation that finishes rendering
  // after a newer generation (or after terminal) is discarded
  // and its file removed, never presented. Throws a whitelist
  // error on malformed URL / render failure / write failure so
  // the scan wiring can fail closed (stop SDK, nothing stored);
  // the URL and raw errors are never echoed.
  async displayed(url) {
    if (this.finished) return; // late callback after terminal: inert
    if (typeof url !== 'string' || url.length === 0 || url.length > 2048
        || /[\s\x00-\x1f\x7f]/.test(url))
      err('presentation_failed (connect url malformed)');
    const gen = ++this.generation;
    let png;
    try {
      png = await this.renderQrPng(url);
    } catch {
      err('presentation_failed (local qr render failed)');
    }
    if (this.finished || gen !== this.generation
        || gen <= this.invalidatedThrough) return; // superseded/expired
    if (!Buffer.isBuffer(png) || png.length === 0)
      err('presentation_failed (local qr render empty)');
    try {
      mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      const lst = lstatSync(this.dir);
      if (lst.isSymbolicLink() || !lst.isDirectory())
        err('presentation_failed (presentation dir not a directory)');
      chmodSync(this.dir, 0o700);
      const p = join(this.dir, `qr-gen-${gen}.png`);
      const fd = openSync(p, 'w', 0o600);
      try { writeFileSync(fd, png); fsyncSync(fd); }
      finally { closeSync(fd); }
      chmodSync(p, 0o600);
      if ((statSync(p).mode & 0o777) !== 0o600) {
        try { unlinkSync(p); } catch { /* removed */ }
        err('presentation_failed (image mode not 0600)');
      }
      if (this.finished || gen !== this.generation
          || gen <= this.invalidatedThrough) {
        try { unlinkSync(p); } catch { /* superseded */ }
        return;
      }
      this.#removeCurrent(); // old generation image cleaned up
      this.currentPath = p;
    } catch (e) {
      if (/^MRB-E-QR-PRESENT/.test(e.message)) throw e;
      err('presentation_failed (image write failed)');
    }
    this.#emit({ presentation: 'native-image', state: 'displayed',
      generation: gen, image_path: this.currentPath,
      sensitive: SENSITIVE_NOTICE });
  }

  // onQrExpired handler: the displayed code is expired; stop
  // presenting it (delete local image) and await the refreshed
  // generation. Whether refresh re-fires onQrDisplayed with a
  // new URL is unverified platform behavior (experiment
  // observation item; 30s no-new-callback fallback applies).
  expired() {
    if (this.finished) return;
    // Also invalidate a generation still rendering: its image
    // must never be presented after expiry.
    this.invalidatedThrough = this.generation;
    this.#removeCurrent();
    this.#emit({ presentation: 'native-image', state: 'expired',
      generation: this.generation, image_path: null,
      sensitive: SENSITIVE_NOTICE });
  }

  // Terminal (success / failure / cancel / timeout): stop
  // presenting, delete the local image, exactly once. Images
  // already shown in the private session remain in chat history
  // -- that exposure is registered, not retractable here; the
  // owner deletes any album copy after confirmation.
  finish(terminal = 'terminal') {
    if (this.finished) return;
    this.finished = true;
    this.#removeCurrent();
    this.#emit({ presentation: 'native-image', state: 'finished',
      generation: this.generation, image_path: null,
      terminal, sensitive: SENSITIVE_NOTICE });
  }
}
