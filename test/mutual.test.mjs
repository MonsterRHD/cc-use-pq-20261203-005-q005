import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { TerminalTrust } from '../src/application.mjs';
import { decodeEnvelope, authenticate } from '../src/observations/receipt.mjs';
import { compilePolicy, binding } from '../src/trust/policy.mjs';
import { reissueSettlement } from '../src/trust/mutual.mjs';
import { at, signer, time, keyId } from '../examples/lab.mjs';
import {
  clientLeafId, consultBody, deviceClientBlock, deviceRoot, hsId, hostServerReply,
  mutualPolicy, mutualScopes, serverMutualBody, terminalMutualBody,
} from '../examples/mutual-lab.mjs';

function fixture(t, policyFactory = mutualPolicy) {
  const app = new TerminalTrust(':memory:');
  t.after(() => app.close());
  const terminal = signer();
  const server = signer();
  const policy = policyFactory(terminal, server);
  const command = (operation, request, minute) => app.execute(operation, request, at(minute));
  const ingest = (body, minute, actor = terminal) => command('ingest', actor.envelope(body), minute);
  const ingestTerminal = (body, minute) => ingest(body, minute, terminal);
  const ingestServer = (body, minute) => ingest(body, minute, server);
  command('initialize', policy, 0);
  return { app, command, ingest, ingestTerminal, ingestServer, terminal, server, policy };
}

function pair(env, name, capture, options = {}) {
  const hs = options.hs ?? hsId(name);
  const terminalId = options.terminal ?? 'term-west-007';
  const tag = options.tag ?? name;
  env.ingestTerminal(terminalMutualBody(`${name}-terminal`, capture,
    { hs, terminal: terminalId, tag, ...options.terminalOptions }), capture);
  env.ingestServer(serverMutualBody(`${name}-server`, capture,
    { hs, terminal: terminalId, tag, ...options.serverOptions }), capture + 1);
  return { hs, leaf: clientLeafId(tag) };
}

test('mutual requirement is registered in policy and stays optional for server groups', () => {
  const terminal = signer();
  const server = signer();
  const compiled = compilePolicy(mutualPolicy(terminal, server));
  const internal = binding(compiled, mutualScopes.internal);
  const consult = binding(compiled, mutualScopes.consult);
  assert.equal(internal.auth, 'mutual');
  assert.equal(internal.entrance, 'internal');
  assert.deepEqual(internal.client.roots, [deviceRoot]);
  assert.equal(internal.client.approval.id, 'device-group-approval');
  assert.equal(consult.auth, 'server');
  assert.equal(consult.client, null);
  assert.equal(consult.entrance, 'consultation');

  const missingClient = mutualPolicy(terminal, server);
  missingClient.profiles[1].client = undefined;
  missingClient.profiles[1].auth = 'mutual';
  assert.throws(() => compilePolicy(missingClient), { code: 'missing_client_policy' });

  const badApproval = mutualPolicy(terminal, server);
  badApproval.profiles[1].client.approval.notAfter = time(-40);
  assert.throws(() => compilePolicy(badApproval), { code: 'invalid_validity' });

  // The shorthand mutual block and the authentication alias both register mTLS.
  const shorthand = mutualPolicy(terminal, server);
  shorthand.profiles[1] = {
    ...shorthand.profiles[1], auth: undefined, authentication: 'mutual',
    client: undefined, clientAuth: {
      roots: [deviceRoot], signatures: ['ecdsa-sha256'], maxChain: 2,
    },
  };
  delete shorthand.profiles[1].auth;
  const viaAlias = compilePolicy(shorthand);
  assert.equal(binding(viaAlias, mutualScopes.internal).auth, 'mutual');
});

test('mutual requirement can be declared on the service×group binding', () => {
  const terminal = signer();
  const server = signer();
  const base = mutualPolicy(terminal, server);
  // The group template stays server-only; the internal service binding registers mTLS.
  const deviceTemplate = { ...base.profiles[1] };
  delete deviceTemplate.auth;
  delete deviceTemplate.client;
  delete deviceTemplate.entrance;
  base.profiles[1] = deviceTemplate;
  base.sites[0].services[1].profiles = [{
    id: 'device',
    auth: 'mutual',
    client: { roots: [deviceRoot], signatures: ['ecdsa-sha256'], maxChain: 3 },
  }];
  const compiled = compilePolicy(base);
  const internal = binding(compiled, mutualScopes.internal);
  assert.equal(internal.auth, 'mutual');
  assert.deepEqual(internal.client.roots, [deviceRoot]);
  assert.equal(internal.entrance, 'internal');
  assert.equal(binding(compiled, mutualScopes.consult).auth, 'server');

  // A binding object without client policy is rejected.
  const broken = mutualPolicy(terminal, server);
  broken.sites[0].services[1].profiles = [{ id: 'device', auth: 'mutual' }];
  assert.throws(() => compilePolicy(broken), { code: 'missing_client_policy' });
});

test('new envelope fields are signed, scope-checked and side-specific', () => {
  const terminal = signer();
  const server = signer();
  const compiled = compilePolicy(mutualPolicy(terminal, server));
  const body = terminalMutualBody('signed-pair', 5);
  const envelope = terminal.envelope(body);
  const receipt = decodeEnvelope(envelope);
  assert.equal(authenticate(receipt, compiled).auth, 'mutual');

  const tampered = structuredClone(envelope);
  tampered.body.handshake.terminal = 'term-west-999';
  assert.throws(() => authenticate(decodeEnvelope(tampered), compiled), { code: 'invalid_signature' });

  const serverBody = serverMutualBody('server-record', 5);
  assert.equal(decodeEnvelope(server.envelope(serverBody)).body.side, 'server');

  const missingAuth = serverMutualBody('no-auth', 5);
  delete missingAuth.serverAuth;
  assert.throws(() => decodeEnvelope(server.envelope(missingAuth)), { code: 'missing_field' });

  const terminalWithServerAuth = terminalMutualBody('cross-side', 5);
  terminalWithServerAuth.serverAuth = { result: 'accepted' };
  assert.throws(() => decodeEnvelope(terminal.envelope(terminalWithServerAuth)),
    { code: 'unexpected_field' });

  // The server collector key is registered for the same site.
  const wrongKey = signer();
  assert.throws(() => authenticate(decodeEnvelope(wrongKey.envelope(serverBody)), compiled),
    { code: 'invalid_signature' });
});

test('consultation remains server-only and unaffected by mutual groups', (t) => {
  const env = fixture(t);
  env.ingestTerminal(consultBody('consult-ok', 2), 2);
  const ready = env.command('readiness', { scope: mutualScopes.consult }, 4);
  assert.equal(ready.kind, 'safe');
  assert.equal(ready.auth, 'server');
  assert.equal(ready.mutual, undefined);
  const fleet = env.command('fleet', {}, 4);
  const consult = fleet.decisions.find((item) => item.scope.profile === 'consult');
  const device = fleet.decisions.find((item) => item.scope.profile === 'device');
  assert.equal(consult.kind, 'safe');
  assert.equal(device.kind, 'missing');
});

test('a complete paired handshake is safe and exposes both sides', (t) => {
  const env = fixture(t);
  pair(env, 'h1', 5);
  const ready = env.command('readiness', { scope: mutualScopes.internal }, 7);
  assert.equal(ready.kind, 'safe', JSON.stringify(ready.reasons));
  assert.equal(ready.mutual.evidenceComplete, true);
  assert.equal(ready.mutual.qualified, true);
  assert.equal(ready.mutual.clientLeaf, clientLeafId('h1'));
  assert.equal(ready.mutual.terminalSide.evidenceId, 'h1-terminal');
  assert.equal(ready.mutual.serverSide.evidenceId, 'h1-server');
  assert.equal(ready.mutual.serverSide.result, 'accepted');
  assert.deepEqual(ready.evidenceIds.sort(), ['h1-server', 'h1-terminal']);

  const view = env.command('handshake', { scope: mutualScopes.internal }, 7);
  assert.equal(view.handshake.kind, 'safe');
  assert.equal(view.handshake.pairing.matched, true);
});

test('terminal-only arrival is a distinct server-pending state and cannot settle', (t) => {
  const env = fixture(t);
  const hs = hsId('h2');
  const newLeaf = clientLeafId('v2');
  env.ingestTerminal(terminalMutualBody('h2-terminal', 10,
    { hs, terminal: 'term-west-007', tag: 'v2' }), 10);
  const pending = env.command('readiness', { scope: mutualScopes.internal }, 11);
  assert.equal(pending.kind, 'mutual_server_pending');
  assert.equal(pending.mutual.evidenceComplete, false);
  assert.equal(pending.mutual.serverSide.arrived, false);
  assert.equal(pending.mutual.clientLeaf, newLeaf);
  const settlement = env.command('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: newLeaf }, 11);
  assert.equal(settlement.reissue.settled, false);
  assert.equal(settlement.reissue.state, 'evidence_incomplete');
  assert.equal(reissueSettlement(pending, newLeaf).settled, false);
});

test('reissue settles only on a complete pair using the new certificate', (t) => {
  const env = fixture(t);
  pair(env, 'h1', 5, { tag: 'v1' });
  const oldLeaf = clientLeafId('v1');
  const hs2 = hsId('h2');
  const newLeaf = clientLeafId('v2');
  env.ingestTerminal(terminalMutualBody('h2-terminal', 10,
    { hs: hs2, terminal: 'term-west-007', tag: 'v2' }), 10);
  env.ingestServer(serverMutualBody('h2-server', 10,
    { hs: hs2, terminal: 'term-west-007', tag: 'v2' }), 12);

  const ready = env.command('readiness', { scope: mutualScopes.internal }, 13);
  assert.equal(ready.kind, 'safe', JSON.stringify(ready.reasons));
  assert.equal(ready.mutual.handshakeId, hs2);
  assert.equal(ready.mutual.clientLeaf, newLeaf);

  const settledNew = env.command('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: newLeaf }, 13);
  assert.equal(settledNew.reissue.settled, true);
  assert.equal(settledNew.reissue.state, 'settled');
  assert.deepEqual(settledNew.reissue.basisEvidenceIds.sort(), ['h2-server', 'h2-terminal']);

  const settledOld = env.command('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: oldLeaf }, 13);
  assert.equal(settledOld.reissue.settled, false);
  assert.equal(settledOld.reissue.state, 'certificate_not_reissued');

  // Another device's own complete success must not settle the reissued group cert.
  const otherHs = hsId('h9');
  pair(env, 'h9', 14, { hs: otherHs, terminal: 'term-west-999', tag: 'other' });
  const afterOther = env.command('readiness',
    { scope: mutualScopes.internal, expectedClientLeaf: newLeaf }, 16);
  assert.equal(afterOther.kind, 'safe');
  assert.equal(afterOther.mutual.terminalId, 'term-west-999');
  assert.equal(afterOther.reissue.settled, false);
  assert.equal(afterOther.reissue.state, 'certificate_not_reissued');
  assert.equal(afterOther.reissue.observed, clientLeafId('other'));
});

test('server rejection and identity mismatch are separate hard states', (t) => {
  const env = fixture(t);
  const rejectedHs = hsId('h3');
  env.ingestTerminal(terminalMutualBody('h3-terminal', 15,
    { hs: rejectedHs, terminal: 'term-west-007', tag: 'bad' }), 15);
  env.ingestServer(serverMutualBody('h3-server', 15, {
    hs: rejectedHs, terminal: 'term-west-007', tag: 'bad', result: 'rejected',
    reason: 'client_cert_expired',
    client: deviceClientBlock('bad', 'term-west-007',
      { leaf: { notAfter: time(12) } }),
  }), 16);
  const rejected = env.command('readiness', { scope: mutualScopes.internal }, 17);
  assert.equal(rejected.kind, 'mutual_rejected');
  assert.equal(rejected.mutual.serverSide.result, 'rejected');
  assert.equal(rejected.mutual.serverSide.reason, 'client_cert_expired');
  assert.ok(rejected.reasons.some((reason) => reason.includes('client_cert_expired')));

  const finding = env.command('finding-open', {
    id: 'mtls-fix', operator: 'desk', scope: mutualScopes.internal, owner: 'network',
  }, 18);
  assert.equal(finding.snapshot.kind, 'mutual_rejected');
  assert.throws(() => env.command('finding-open', {
    id: 'mtls-fix-2', operator: 'desk', scope: mutualScopes.internal, owner: 'network',
  }, 19), { code: 'finding_already_open' });

  const mismatchHs = hsId('h4');
  env.ingestTerminal(terminalMutualBody('h4-terminal', 20,
    { hs: mismatchHs, terminal: 'term-west-007', tag: 'v2' }), 20);
  env.ingestServer(serverMutualBody('h4-server', 20,
    { hs: mismatchHs, terminal: 'term-west-999', tag: 'other' }), 21);
  const mismatch = env.command('readiness', { scope: mutualScopes.internal }, 22);
  assert.equal(mismatch.kind, 'mutual_pair_mismatch');
  assert.deepEqual(mismatch.mutual.pairing.mismatches.sort(),
    ['client_certificate', 'terminal_identity']);
});

test('expiry of either certificate or the approval license withholds qualification', (t) => {
  const policyFactory = (terminal, server) => mutualPolicy(terminal, server, {
    profiles: [
      {
        ...mutualPolicy(terminal, server).profiles[0],
        maxEvidenceMinutes: 10_080,
      },
      {
        ...mutualPolicy(terminal, server).profiles[1],
        maxEvidenceMinutes: 10_080,
        client: {
          ...mutualPolicy(terminal, server).profiles[1].client,
          approval: { id: 'approval-short', notBefore: time(-30), notAfter: time(40) },
        },
      },
    ],
  });
  const env = fixture(t, policyFactory);
  pair(env, 'h1', 5, { tag: 'v1' });
  // Both certificates are valid far beyond minute 40, but the approval license ends at 40.
  const approvalExpired = env.command('readiness', { scope: mutualScopes.internal }, 41);
  assert.equal(approvalExpired.kind, 'expired');
  assert.equal(approvalExpired.mutual.approval.status, 'expired');
  assert.equal(approvalExpired.mutual.qualified, false);

  // Client certificate expires first.
  const env2 = fixture(t, (terminal, server) => mutualPolicy(terminal, server, {
    profiles: [
      mutualPolicy(terminal, server).profiles[0],
      {
        ...mutualPolicy(terminal, server).profiles[1],
        maxEvidenceMinutes: 10_080,
        client: {
          ...mutualPolicy(terminal, server).profiles[1].client,
          approval: { id: 'approval-long', notBefore: time(-30), notAfter: time(300) },
        },
      },
    ],
  }));
  const hs = hsId('client-exp');
  env2.ingestTerminal(terminalMutualBody('ce-terminal', 5,
    { hs, terminal: 'term-west-007', tag: 'ce',
      clientOptions: { leaf: { notAfter: time(30) } } }), 5);
  env2.ingestServer(serverMutualBody('ce-server', 5,
    { hs, terminal: 'term-west-007', tag: 'ce',
      clientOptions: { leaf: { notAfter: time(30) } } }), 6);
  const clientExpired = env2.command('readiness', { scope: mutualScopes.internal }, 31);
  assert.equal(clientExpired.kind, 'expired', JSON.stringify(clientExpired.reasons));
  assert.equal(clientExpired.mutual.qualified, false);

  // Server certificate path expires first (terminal side verdict dominates time plane).
  const env3 = fixture(t, (terminal, server) => mutualPolicy(terminal, server, {
    profiles: [
      mutualPolicy(terminal, server).profiles[0],
      { ...mutualPolicy(terminal, server).profiles[1], maxEvidenceMinutes: 10_080 },
    ],
  }));
  const hs3 = hsId('server-exp');
  const shortServerReply = (tag) => {
    const reply = terminalMutualBody('x', 5).reply;
    reply.chain[0].notAfter = time(30);
    return reply;
  };
  env3.ingestTerminal(terminalMutualBody('se-terminal', 5,
    { hs: hs3, tag: 'se', reply: shortServerReply() }), 5);
  env3.ingestServer(serverMutualBody('se-server', 5, { hs: hs3, tag: 'se' }), 6);
  const serverExpired = env3.command('readiness', { scope: mutualScopes.internal }, 31);
  assert.equal(serverExpired.kind, 'expired', JSON.stringify(serverExpired.reasons));
  assert.equal(serverExpired.mutual.qualified, false);
});

test('maintenance closure requires the new client certificate pair to be safe', (t) => {
  const env = fixture(t);
  pair(env, 'old', 5, { tag: 'v1', terminalOptions: { serverTag: 'srv-old' },
    serverOptions: { serverTag: 'srv-old' } });
  const oldServerLeaf = keyId('server-srv-old');
  const newServerLeaf = keyId('server-internal-new');
  const newClientLeaf = clientLeafId('v2');
  const schedule = {
    id: 'mtls-swap', operator: 'planner', start: time(20), end: time(40),
    targets: [{
      scope: mutualScopes.internal, expectedLeaf: newServerLeaf, expectedClientLeaf: newClientLeaf,
    }],
  };
  const check = env.command('maintenance-check', schedule, 7);
  assert.equal(check.clear, true, JSON.stringify(check.targets[0].reasons));
  assert.equal(check.targets[0].currentClientLeaf, clientLeafId('v1'));
  const booked = env.command('maintenance-book', schedule, 7);
  assert.equal(booked.clear, true);

  // Window not started yet.
  assert.throws(() => env.command('maintenance-close',
    { id: 'mtls-swap', operator: 'reviewer', decision: 'complete' }, 19),
  { code: 'window_not_started' });

  // New server chain + new client cert terminal side only: closure rejected.
  const hs2 = hsId('reissue');
  env.ingestTerminal(terminalMutualBody('reissue-terminal', 20, {
    hs: hs2, tag: 'v2', serverTag: 'internal-new',
  }), 20);
  assert.throws(() => env.command('maintenance-close',
    { id: 'mtls-swap', operator: 'reviewer', decision: 'complete' }, 20),
  { code: 'replacement_not_confirmed' });
  const pending = env.command('maintenance', { id: 'mtls-swap' }, 21);
  assert.ok(pending.pending[0].reasons.includes('client_pair_incomplete'));

  // Server side returns accepted on the new client cert and new server leaf.
  env.ingestServer(serverMutualBody('reissue-server', 20, {
    hs: hs2, tag: 'v2', serverTag: 'internal-new',
  }), 21);
  const outcome = env.command('maintenance-close',
    { id: 'mtls-swap', operator: 'reviewer', decision: 'complete' }, 22);
  assert.equal(outcome.decision, 'complete');
  assert.deepEqual(outcome.targets[0].evidence.sort(), ['reissue-server', 'reissue-terminal']);
  assert.deepEqual(outcome.targets[0].reasons, []);
  const status = env.command('maintenance', { id: 'mtls-swap' }, 22);
  assert.equal(status.status, 'complete');
});

test('certificate-use traces client leaf and client anchor roles', (t) => {
  const env = fixture(t);
  env.ingestTerminal(consultBody('consult-ok', 2), 2);
  pair(env, 'h2', 10, { tag: 'v2' });
  const leafUse = env.command('certificate-use',
    { certificate: clientLeafId('v2'), site: 'market-west' }, 13);
  const deviceGroup = leafUse.groups.find((item) => item.scope.profile === 'device');
  const consultGroup = leafUse.groups.find((item) => item.scope.profile === 'consult');
  assert.equal(deviceGroup.status, 'in_use');
  assert.deepEqual(deviceGroup.role, ['client_leaf']);
  assert.deepEqual(deviceGroup.evidence.sort(), ['h2-server', 'h2-terminal']);
  assert.equal(consultGroup.status, 'other_path');

  const rootUse = env.command('certificate-use',
    { certificate: deviceRoot, site: 'market-west' }, 13);
  const rootGroup = rootUse.groups.find((item) => item.scope.profile === 'device');
  assert.ok(rootGroup.role.includes('client_anchor'));
});

test('audit verification replays mutual events without divergence', (t) => {
  const env = fixture(t);
  pair(env, 'h1', 5);
  pair(env, 'h2', 10, { tag: 'v2' });
  const report = env.command('verify', {}, 15);
  // 1 policy + 4 observations
  assert.equal(report.sequence, 5);
  const page = env.command('audit', { limit: 10 }, 15);
  assert.equal(page.items.length, 5);
  assert.equal(page.items[1].kind, 'observation');
});

test('timeline partitions mutual pending and complete intervals', (t) => {
  const env = fixture(t);
  const hs = hsId('tl');
  env.ingestTerminal(terminalMutualBody('tl-terminal', 10, { hs, tag: 'v1' }), 10);
  env.ingestServer(serverMutualBody('tl-server', 10, { hs, tag: 'v1' }), 12);
  const timeline = env.command('timeline',
    { scope: mutualScopes.internal, start: time(0), end: time(20) }, 20);
  const kinds = timeline.periods.map((period) => period.kind);
  assert.ok(kinds.includes('missing'), kinds.join(','));
  assert.ok(kinds.includes('mutual_server_pending'), kinds.join(','));
  assert.ok(kinds.includes('safe'), kinds.join(','));
  const pending = timeline.periods.find((period) => period.kind === 'mutual_server_pending');
  assert.deepEqual(pending.evidenceIds, ['tl-terminal']);
});

test('CLI help advertises the handshake query command', () => {
  const help = spawnSync(process.execPath,
    ['--disable-warning=ExperimentalWarning', 'bin/trust.mjs', '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /handshake/);
});

test('mutual requirement can be registered later through policy proposal and approval', (t) => {
  const app = new TerminalTrust(':memory:');
  t.after(() => app.close());
  const terminal = signer();
  const server = signer();
  const command = (operation, request, minute) => app.execute(operation, request, at(minute));

  // First version: the internal group is still server-only with the same observers.
  const serverOnlyDevice = mutualPolicy(terminal, server).profiles[1];
  delete serverOnlyDevice.auth;
  delete serverOnlyDevice.client;
  const initial = mutualPolicy(terminal, server, { id: 'server-initial', effectiveAt: time(0),
    profiles: [mutualPolicy(terminal, server).profiles[0], serverOnlyDevice] });
  command('initialize', initial, 0);

  // A plain server-path observation under the old policy.
  const plain = consultBody('plain-server', 2, {
    scope: mutualScopes.internal, sni: 'internal.west.example',
    reply: hostServerReply('internal.west.example', 'plain'),
  });
  command('ingest', terminal.envelope(plain), 2);
  const before = command('readiness', { scope: mutualScopes.internal }, 4);
  assert.equal(before.auth, 'server');
  assert.equal(before.kind, 'safe');

  // Propose the mutual requirement effective at minute 30.
  const candidate = mutualPolicy(terminal, server, { id: 'mutual-v2', effectiveAt: time(30) });
  const preview = command('policy-propose', {
    id: 'mtls-policy', operator: 'planner', expectedPolicy: 'server-initial', candidate,
  }, 5);
  const change = preview.impact.changes.find((item) => item.scope.profile === 'device');
  assert.equal(change.kind, 'changed');
  assert.deepEqual(change.changes, ['profile']);
  assert.equal(change.estimate.kind, 'mutual_server_pending');

  assert.throws(() => command('policy-resolve', {
    id: 'mtls-policy', operator: 'planner', decision: 'approve', reportDigest: preview.reportDigest,
  }, 6), { code: 'same_operator' });
  const resolved = command('policy-resolve', {
    id: 'mtls-policy', operator: 'reviewer', decision: 'approve', reportDigest: preview.reportDigest,
  }, 6);
  assert.equal(resolved.decision, 'approve');

  // Before the declared effective time the old policy still governs.
  assert.equal(command('readiness', { scope: mutualScopes.internal }, 29).policy, 'server-initial');
  const atEffective = command('readiness', { scope: mutualScopes.internal }, 30);
  assert.equal(atEffective.policy, 'mutual-v2');
  assert.equal(atEffective.kind, 'policy_changed');
  assert.deepEqual(atEffective.formerEvidenceIds, ['plain-server']);

  // Observations under the new mutual policy must complete the pair on the new rules.
  const hs = hsId('after-policy');
  command('ingest', terminal.envelope(terminalMutualBody('ap-terminal', 31,
    { hs, terminal: 'term-west-007', tag: 'v1' })), 31);
  command('ingest', server.envelope(serverMutualBody('ap-server', 31,
    { hs, terminal: 'term-west-007', tag: 'v1' })), 32);
  const ready = command('readiness', { scope: mutualScopes.internal }, 33);
  assert.equal(ready.policy, 'mutual-v2');
  assert.equal(ready.kind, 'safe', JSON.stringify(ready.reasons));
  assert.equal(ready.mutual.evidenceComplete, true);
  // initialize, plain observation, proposal, policy approval, policy-review,
  // and the two new mutual observations = 7 journal events.
  assert.equal(command('verify', {}, 33).sequence, 7);
});
