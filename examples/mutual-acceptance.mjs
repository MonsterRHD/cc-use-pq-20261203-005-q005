// End-to-end verification for the mutual-authentication extension.
// Drives the existing CLI exactly like examples/acceptance.mjs and uses only
// locally generated signed handshake descriptions (no network, no real certs).
//
// Scenarios covered:
//   1. ordinary consultation keeps the old server-only conditions;
//   2. an original device certificate completes a paired mutual handshake;
//   3. after a certificate reissue, the new-certificate terminal side alone is
//      "server observation not returned" (evidence incomplete, not settled);
//   4. the server-side acceptance on the NEW certificate settles the reissue,
//      while the old certificate / another device cannot settle it;
//   5. an explicit server rejection is a distinct state from missing evidence;
//   6. a handshake id shared with a different terminal identity is a mismatch;
//   7. the `handshake` query exposes both sides and the pairing;
//   8. historical reads reproduce the settled state;
//   9. fleet separates the two entrance types and their states;
//  10. audit verification replays all mutual records deterministically.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { keyId, signer, time } from './lab.mjs';
import {
  clientLeafId, consultBody, deviceClientBlock, hsId,
  mutualPolicy, mutualScopes, serverMutualBody, terminalMutualBody,
} from './mutual-lab.mjs';

const temporary = mkdtempSync(join(tmpdir(), 'market-mutual-'));
const database = join(temporary, 'trust.sqlite');
const terminalCollector = signer(); // registered observer desk-west
const serverCollector = signer();   // registered observer server-west

function call(command, request, minute) {
  const run = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning',
    'bin/trust.mjs', '--db', database, '--at', time(minute), command],
  { input: JSON.stringify(request), encoding: 'utf8', timeout: 5000 });
  if (run.status !== 0) throw new Error(`${command} @${minute}: ${run.stderr || run.error}`);
  return JSON.parse(run.stdout);
}
const ingestTerminal = (body, minute) => call('ingest', terminalCollector.envelope(body), minute);
const ingestServer = (body, minute) => call('ingest', serverCollector.envelope(body), minute);

const summary = {};
try {
  call('initialize', mutualPolicy(terminalCollector, serverCollector), 0);

  // 1. Ordinary consultation: unchanged server-only verdict.
  ingestTerminal(consultBody('consult-ok', 2), 2);
  const consult = call('readiness', { scope: mutualScopes.consult }, 4);
  assert.equal(consult.auth, 'server');
  assert.equal(consult.entrance, 'consultation');
  assert.equal(consult.kind, 'safe', JSON.stringify(consult));
  assert.equal(consult.mutual, undefined);
  summary.consultation = consult.kind;

  // 2. Internal entrance with the original device certificate: complete pair.
  const h1 = hsId('h1');
  const v1Leaf = clientLeafId('v1');
  ingestTerminal(terminalMutualBody('h1-terminal', 5, { hs: h1, terminal: 'term-west-007', tag: 'v1' }), 5);
  ingestServer(serverMutualBody('h1-server', 5, { hs: h1, terminal: 'term-west-007', tag: 'v1' }), 6);
  const baseline = call('readiness', { scope: mutualScopes.internal }, 7);
  assert.equal(baseline.auth, 'mutual');
  assert.equal(baseline.entrance, 'internal');
  assert.equal(baseline.kind, 'safe', JSON.stringify(baseline.reasons));
  assert.equal(baseline.mutual.evidenceComplete, true);
  assert.equal(baseline.mutual.clientLeaf, v1Leaf);
  assert.equal(baseline.mutual.pairing.matched, true);
  assert.deepEqual(baseline.mutual.pairing.checks.sort(),
    ['client_certificate', 'handshake_id', 'terminal_certificate_identity', 'terminal_identity']);
  summary.originalMutualPair = baseline.kind;

  // 3. Reissue to v2: only the terminal side has arrived on the new cert.
  const h2 = hsId('h2');
  const v2Leaf = clientLeafId('v2');
  ingestTerminal(terminalMutualBody('h2-terminal', 10, { hs: h2, terminal: 'term-west-007', tag: 'v2' }), 10);
  const pending = call('readiness', { scope: mutualScopes.internal }, 11);
  assert.equal(pending.kind, 'mutual_server_pending', pending.kind);
  assert.equal(pending.mutual.evidenceComplete, false);
  assert.equal(pending.mutual.clientLeaf, v2Leaf);
  assert.equal(pending.mutual.serverSide.arrived, false);
  assert.equal(pending.mutual.terminalSide.arrived, true);
  const settleV2Early = call('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: v2Leaf }, 11);
  assert.equal(settleV2Early.reissue.settled, false);
  assert.equal(settleV2Early.reissue.state, 'evidence_incomplete');
  // The previous certificate's earlier success must not settle the reissue.
  const settleV1Early = call('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: v1Leaf }, 11);
  assert.equal(settleV1Early.reissue.settled, false);
  summary.incompleteArrival = pending.kind;

  // 4. The server-side observation for H2 returns accepted on the new cert.
  ingestServer(serverMutualBody('h2-server', 10, { hs: h2, terminal: 'term-west-007', tag: 'v2' }), 12);
  const renewed = call('readiness', { scope: mutualScopes.internal }, 13);
  assert.equal(renewed.kind, 'safe', JSON.stringify(renewed.reasons));
  assert.equal(renewed.mutual.evidenceComplete, true);
  assert.equal(renewed.mutual.clientLeaf, v2Leaf);
  assert.deepEqual(renewed.evidenceIds.sort(), ['h2-server', 'h2-terminal']);
  const settledV2 = call('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: v2Leaf }, 13);
  assert.equal(settledV2.reissue.settled, true);
  assert.equal(settledV2.reissue.state, 'settled');
  assert.deepEqual(settledV2.reissue.basisEvidenceIds.sort(), ['h2-server', 'h2-terminal']);
  const staleV1 = call('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: v1Leaf }, 13);
  assert.equal(staleV1.reissue.settled, false);
  assert.equal(staleV1.reissue.state, 'certificate_not_reissued');
  summary.reissueSettlement = settledV2.reissue.state;

  // 5. Explicit server rejection is handled differently from missing return.
  const h3 = hsId('h3');
  ingestTerminal(terminalMutualBody('h3-terminal', 15, { hs: h3, terminal: 'term-west-007', tag: 'bad' }), 15);
  ingestServer(serverMutualBody('h3-server', 15, {
    hs: h3, terminal: 'term-west-007', tag: 'bad', result: 'rejected',
    reason: 'unknown_client_root',
    client: deviceClientBlock('bad', 'term-west-007', { block: { anchor: keyId('root-other') } }),
  }), 16);
  const rejected = call('readiness', { scope: mutualScopes.internal }, 17);
  assert.equal(rejected.kind, 'mutual_rejected', rejected.kind);
  assert.equal(rejected.mutual.serverSide.result, 'rejected');
  assert.equal(rejected.mutual.serverSide.reason, 'unknown_client_root');
  assert.ok(rejected.reasons.some((reason) =>
    reason.startsWith('server_rejected_client_certificate:unknown_client_root')));
  summary.serverRejection = rejected.kind;

  // 6. Same handshake id but another device identity/certificate: mismatch.
  const h4 = hsId('h4');
  ingestTerminal(terminalMutualBody('h4-terminal', 20, { hs: h4, terminal: 'term-west-007', tag: 'v2' }), 20);
  ingestServer(serverMutualBody('h4-server', 20, { hs: h4, terminal: 'term-west-999', tag: 'other' }), 21);
  const mismatch = call('readiness', { scope: mutualScopes.internal }, 22);
  assert.equal(mismatch.kind, 'mutual_pair_mismatch', mismatch.kind);
  assert.deepEqual(mismatch.mutual.pairing.mismatches.sort(),
    ['client_certificate', 'terminal_identity']);
  summary.identityMismatch = mismatch.kind;

  // 7. The handshake query reports each side's evidence and the pairing.
  const view = call('handshake', { scope: mutualScopes.internal, handshakeId: h2 }, 25);
  assert.equal(view.handshake.kind, 'safe');
  assert.equal(view.handshake.terminalSide.evidenceId, 'h2-terminal');
  assert.equal(view.handshake.serverSide.evidenceId, 'h2-server');
  assert.equal(view.handshake.terminalSide.verdict.kind, 'safe');
  assert.equal(view.handshake.serverSide.result, 'accepted');
  assert.equal(view.handshake.pairing.matched, true);
  assert.equal(view.history.length, 1);
  assert.equal(view.history[0].handshakeId, h2);
  const latest = call('handshake', { scope: mutualScopes.internal }, 25);
  assert.equal(latest.handshake.handshakeId, h4);
  assert.equal(latest.history.length, 4);
  assert.throws(() => call('handshake', { scope: mutualScopes.consult }, 25),
    /双向认证|not_mutual/);
  summary.handshakeQuery = 'both-sides-visible';

  // 8. A historical query at minute 13 reproduces the settled new-cert state.
  const historical = call('readiness',
    { scope: mutualScopes.internal, reference: time(13) }, 25);
  assert.equal(historical.kind, 'safe');
  assert.equal(historical.mutual.handshakeId, h2);
  assert.equal(historical.mutual.clientLeaf, v2Leaf);

  // 9. Fleet registers both entrance types and the current failure state.
  const fleet = call('fleet', {}, 25);
  const consultDecision = fleet.decisions.find((item) => item.scope.profile === 'consult');
  const deviceDecision = fleet.decisions.find((item) => item.scope.profile === 'device');
  assert.equal(consultDecision.kind, 'safe');
  assert.equal(consultDecision.entrance, 'consultation');
  assert.equal(deviceDecision.kind, 'mutual_pair_mismatch');
  assert.equal(deviceDecision.entrance, 'internal');
  assert.equal(fleet.allUsable, false);
  summary.fleetCounts = fleet.counts;

  // 10. Audit chain and in-memory replay reproduce every mutual event.
  const verified = call('verify', {}, 25);
  assert.equal(verified.sequence, 10);
  const audit = call('audit', { limit: 20 }, 25);
  assert.equal(audit.items.length, 10);
  assert.ok(audit.items.every((item) => item.kind === 'policy' || item.kind === 'observation'));
  const anchor = verified;
  const anchored = call('audit', { limit: 5, anchor }, 25);
  assert.deepEqual(anchored.head, anchor);

  console.log(JSON.stringify({ ok: true, ...summary, verifiedEvents: verified.sequence }, null, 2));
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
