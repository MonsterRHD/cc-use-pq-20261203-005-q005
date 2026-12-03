import { digestValue, identifier, iso, record, requireThat } from '../contracts/value.mjs';
import { selectedEvidence } from '../observations/inbox.mjs';
import { usable } from '../trust/assessment.mjs';
import { inventory, scopeKey } from '../trust/policy.mjs';
import { evaluate } from './readiness.mjs';

function kindInPath(reply, certificate) {
  if (reply.kind !== 'handshake') return null;
  if (reply.anchor === certificate) return 'anchor';
  const position = reply.chain.findIndex(({ id }) => id === certificate);
  if (position === 0) return 'leaf';
  return position > 0 ? 'intermediate' : null;
}

function clientKinds(receipt, certificate) {
  const body = receipt.body;
  const blocks = [];
  if (body.side === 'terminal' && body.client) blocks.push(body.client);
  if (body.side === 'server' && body.serverAuth?.client) blocks.push(body.serverAuth.client);
  const roles = [];
  for (const block of blocks) {
    if (block.anchor === certificate) roles.push('client_anchor');
    const position = block.chain.findIndex(({ id }) => id === certificate);
    if (position === 0) roles.push('client_leaf');
    else if (position > 0) roles.push('client_intermediate');
  }
  return [...new Set(roles)];
}

function inspectGroup(journal, policy, former, scope, certificate, reference, known) {
  const readiness = evaluate(journal, policy, scope, reference, known, { previousPolicy: former });
  const observed = selectedEvidence(journal, scope, policy.id, reference, known);
  const referenced = observed.flatMap(({ receipt }) => {
    const roles = [];
    const serverRole = kindInPath(receipt.body.reply, certificate);
    if (serverRole) roles.push(serverRole);
    roles.push(...clientKinds(receipt, certificate));
    return roles.map((role) => ({ role, id: receipt.body.id }));
  });
  let status = 'unresolved';
  if (referenced.length) {
    status = usable(readiness.kind) ? 'in_use' : 'seen_without_clearance';
  } else if (usable(readiness.kind)) {
    status = 'other_path';
  }
  return {
    scope, status, readiness: readiness.kind, role: [...new Set(referenced.map(({ role }) => role))],
    evidence: [...new Set(referenced.map(({ id }) => id))].sort(),
    ...(status === 'in_use' ? { usableUntil: readiness.usableUntil } : {}),
  };
}

export function certificateUse(journal, policy, former, request, reference, known) {
  const certificate = digestValue(request.certificate, 'certificate');
  const filters = {};
  for (const key of ['site', 'service', 'profile']) {
    if (Object.hasOwn(request, key)) filters[key] = identifier(request[key], key);
  }
  const scopes = inventory(policy, filters);
  requireThat(scopes.length, 'empty_scope', '指定范围没有已登记的终端组');
  const groups = scopes.map((scope) => inspectGroup(journal, policy, former, scope, certificate, reference, known));
  const order = ['in_use', 'seen_without_clearance', 'unresolved', 'other_path'];
  groups.sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status) ||
    scopeKey(a.scope).localeCompare(scopeKey(b.scope)));
  const counts = Object.fromEntries(order.map((status) => [status, 0]));
  for (const group of groups) counts[group.status]++;
  return { certificate, policy: policy.id, reference: iso(reference), knownAt: iso(known), counts, groups };
}
