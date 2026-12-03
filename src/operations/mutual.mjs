import { digestValue, identifier, iso, record, requireThat } from '../contracts/value.mjs';
import { decodeEnvelope, parseScope } from '../observations/receipt.mjs';
import { binding, scopeKey } from '../trust/policy.mjs';
import { evaluateMutual, groupHandshakeRecords } from '../trust/mutual.mjs';
import { activePolicy } from './policy-review.mjs';

// Reconstruct every signed observation for one scope known at `known`, then
// return the paired handshake view the security officer uses to see which
// side completed verification.
export function handshakeStatus(journal, raw, reference, known) {
  record(raw, 'handshake', ['scope'], ['handshakeId', 'terminal', 'reference', 'knownAt']);
  const scope = parseScope(raw.scope);
  if (Object.hasOwn(raw, 'handshakeId')) digestValue(raw.handshakeId, 'handshake.handshakeId');
  if (Object.hasOwn(raw, 'terminal')) identifier(raw.terminal, 'handshake.terminal');

  const policy = activePolicy(journal, reference, known);
  const target = binding(policy, scope);
  requireThat(target, 'unknown_scope', '此时政策未登记该站点、服务与终端组');
  requireThat(target.auth === 'mutual', 'not_mutual_scope',
    '该终端组只登记了服务端核验，没有双向认证要求');

  const entries = [];
  let cursor = 0;
  for (let events; (events = journal.events('observation', scopeKey(scope), known, cursor, 250)).length;) {
    cursor = events.at(-1).seq;
    for (const event of events) {
      if (event.body.capturedAt > reference) continue;
      const receipt = decodeEnvelope(event.body.receipt);
      if (!receipt.body.handshake) continue;
      if (raw.handshakeId && receipt.body.handshake.id !== raw.handshakeId) continue;
      if (raw.terminal && receipt.body.handshake.terminal !== raw.terminal) continue;
      entries.push({ sequence: event.seq, recordedAt: iso(event.at), receipt });
    }
  }

  const groups = groupHandshakeRecords(entries);
  let group;
  if (raw.handshakeId) {
    group = groups.find((item) => item.handshakeId === raw.handshakeId) ?? null;
    requireThat(group, 'handshake_not_found', '没有找到该握手的两侧来件');
  } else {
    group = [...groups].sort((left, right) =>
      right.maxSequence - left.maxSequence ||
      (right.handshakeId ?? '').localeCompare(left.handshakeId ?? ''))[0] ?? null;
  }

  const history = groups
    .map((item) => {
      const representative = item.terminalRecord ?? item.serverRecord;
      return {
        handshakeId: item.handshakeId,
        terminalId: item.terminalId,
        capturedAt: representative ? iso(representative.receipt.capturedAt) : null,
        terminalEvidence: item.terminalRecord?.receipt.body.id ?? null,
        serverEvidence: item.serverRecord?.receipt.body.id ?? null,
        maxSequence: item.maxSequence,
      };
    })
    .sort((left, right) => (right.capturedAt ?? '').localeCompare(left.capturedAt ?? '')
      || right.maxSequence - left.maxSequence);

  if (!group) {
    return {
      scope, policy: policy.id, reference: iso(reference), knownAt: iso(known),
      handshake: null, history,
    };
  }

  const result = evaluateMutual(target,
    [...group.terminal, ...group.server],
    { scope, policy: policy.id, at: iso(reference), knownAt: iso(known) },
    reference);
  const mutual = result.mutual;
  return {
    scope, policy: policy.id, reference: iso(reference), knownAt: iso(known),
    handshake: {
      handshakeId: mutual.handshakeId,
      terminalId: mutual.terminalId,
      capturedAt: result.capturedAt,
      kind: result.kind,
      reasons: result.reasons,
      usableUntil: result.usableUntil,
      pairing: mutual.pairing,
      evidenceComplete: mutual.evidenceComplete,
      qualified: mutual.qualified,
      clientLeaf: mutual.clientLeaf,
      terminalSide: mutual.terminalSide,
      serverSide: mutual.serverSide,
      approval: mutual.approval,
    },
    history,
  };
}
