// Q5 native-discovery dry run: offline mock gateway + all-zero
// quotas. Never connects to real QQ, never issues platform
// requests; any proactive entry call is refused before intent
// and ledgered, so discovery/autonomous-call behavior can be
// observed with zero external side effects.
// Usage: node runtime/dryrun.mjs --run-dir <dir> [--minutes 10080]
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { assemble } from './q1.mjs';
import { MockGateway } from '../src/gateway-mock.mjs';

const args = process.argv.slice(2); const opt = {};
for (let i = 0; i < args.length; i += 2) opt[args[i].replace(/^--/, '')] = args[i + 1];
if (!opt['run-dir']) { console.log(JSON.stringify({ ok: false, error: 'usage: --run-dir required' })); process.exit(1); }
const minutes = Number(opt.minutes || 10080);
mkdirSync(join(opt['run-dir'], 'exchange'), { recursive: true });
const gw = new MockGateway({ runDir: opt['run-dir'] });
const rt = await assemble({
  runDir: opt['run-dir'], ownerOpenId: 'DRYRUN-OWNER',
  credentialsEnvPath: '/nonexistent-dryrun-no-credentials',
  deadlineWall: Date.now() + minutes * 60000, maxInbound: 1,
  quotas: { passive: 0, proactive: 0, ack: 0, upload: 0 },
  scope: ['text', 'markdown', 'interaction', 'ack', 'recall', 'quote'],
  autoTyping: false, requireWorkerReady: false, mediaDirs: [],
  subLimits: { proactivePerTrigger: 1, ackPerCard: 4 },
}, { gateway: gw, offline: true });
const opened = await rt.start();
console.log(JSON.stringify({ ok: true, dryrun: true, opened, sends: gw.sends.length }));
const stop = async () => { await rt.stop(); console.log(JSON.stringify({ ok: true, stopped: true, sends: gw.sends.length })); process.exit(0); };
process.on('SIGTERM', stop); process.on('SIGINT', stop);
setTimeout(stop, minutes * 60000).unref?.();
await new Promise(() => {});
