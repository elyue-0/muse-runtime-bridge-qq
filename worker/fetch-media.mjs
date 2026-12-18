// Bounded on-demand media fetch primitive (Q4 re-evaluation).
// The bridge presents attachment facts + URL immediately and never
// downloads in background: business need is known only after Muse
// reads the message, so Muse invokes this synchronously inside the
// turn when (and only when) the media is actually needed. The tool
// return IS the completion signal — no completion events, scheduler
// or pending-path polling. Deterministic bounds live here: timeout,
// streaming byte cap enforced during read, atomic publish.
// Usage: node fetch-media.mjs --url <url> --out <path>
//        [--timeout-ms 30000] [--max-bytes 33554432]
// Prints one JSON line: {ok:true,path,bytes} | {ok:false,error}
// Known-unreachable host fast-fail (2026-12-11 evidence): VM egress
// proxy path to multimedia.nt.qq.com.cn stalls pre-TTFB (multiple
// stacks, 0 bytes). Waiting out the timeout is pure loss: refuse
// immediately with a machine-readable error instead of a
// meaningless wait. HOLD — ENVIRONMENT, not a permanent limit.
// --allow-direct bypasses only for owner-authorized re-verification
// within the supported egress path; it does not bypass egress
// control.
import { writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

export const KNOWN_UNREACHABLE_HOSTS = new Set(['multimedia.nt.qq.com.cn']);
export function isKnownUnreachableHost(url) {
  try { return KNOWN_UNREACHABLE_HOSTS.has(new URL(url).hostname); }
  catch { return false; }
}

export async function fetchAttachmentBounded(fetchFn, url, { timeoutMs = 30000, maxBytes, signal = null, onHeaders = null } = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(new Error('attachment-download-timeout')), timeoutMs);
  const onAbort = () => ctl.abort(signal.reason || new Error('attachment-download-cancelled'));
  if (signal) {
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
  }
  try {
    const res = await fetchFn(url, { signal: ctl.signal });
    onHeaders?.(res.status); // stage mark: headers received (post DNS/connect/TLS/TTFB)
    if (!res.ok) throw new Error(`attachment-download-http-${res.status}`);
    const declared = Number(res.headers?.get?.('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) {
      try { await res.body?.cancel(); } catch { /* already closed */ }
      throw new Error('attachment-too-large');
    }
    if (!res.body?.getReader) {
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > maxBytes) throw new Error('attachment-too-large');
      return buf;
    }
    const reader = res.body.getReader();
    const chunks = []; let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* already closed */ }
        const err = new Error('attachment-too-large');
        err.bytesRead = total;
        throw err;
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks, total);
  } catch (err) {
    if (signal?.aborted) throw new Error('attachment-download-cancelled');
    if (ctl.signal.aborted && ctl.signal.reason?.message === 'attachment-download-timeout') {
      throw new Error('attachment-download-timeout');
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener?.('abort', onAbort);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2); const opt = {};
  for (let i = 0; i < args.length; i++) {
    const k = args[i].replace(/^--/, '');
    if (k === 'allow-direct') { opt[k] = true; continue; }
    opt[k] = args[++i];
  }
  const t0 = Date.now(); let headersMs = null;
  const done = (obj, code) => {
    // elapsed_ms is the tool's own measured duration (fetch start ->
    // result), headers_ms marks response-headers arrival; both keep
    // timing claims grounded instead of estimated by the caller.
    process.stdout.write(JSON.stringify({ ...obj, elapsed_ms: Date.now() - t0, headers_ms: headersMs }) + '\n',
      () => process.exit(code)); // explicit exit: a stalled socket must not hold the process
  };
  try {
    if (!opt.url || !opt.out) throw new Error('usage: --url <url> --out <path>');
    if (isKnownUnreachableHost(opt.url) && !opt['allow-direct']) {
      const e = new Error('attachment-host-unreachable-vm-path');
      e.hint = 'HOLD — ENVIRONMENT: VM egress path to this host stalls pre-TTFB (2026-12-11 evidence); do not retry/wait, report media temporarily unavailable without guessing; --allow-direct only for owner-authorized re-verification; signed URL never into logs/reports';
      throw e;
    }
    const buf = await fetchAttachmentBounded(fetch, opt.url, {
      timeoutMs: Number(opt['timeout-ms'] || 30000),
      maxBytes: Number(opt['max-bytes'] || 32 * 1024 * 1024),
      onHeaders: () => { headersMs = Date.now() - t0; },
    });
    mkdirSync(dirname(opt.out), { recursive: true });
    const tmp = `${opt.out}.tmp-${process.pid}`;
    writeFileSync(tmp, buf); renameSync(tmp, opt.out); // atomic publish
    done({ ok: true, path: opt.out, bytes: buf.length }, 0);
  } catch (err) {
    done({ ok: false, error: String(err?.message || err),
      ...(err?.hint ? { hint: err.hint } : {}) }, 1);
  }
}
