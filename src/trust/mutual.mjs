import { iso, utc } from '../contracts/value.mjs';
import { classify } from './assessment.mjs';
import { classifyTime } from './window.mjs';

// Composition precedence for the three validity planes of a mutual entrance:
// the server certificate path seen by the terminal, the terminal (client)
// certificate chain checked by the server, and the registered approval license.
const TIME_FAILURE_ORDER = ['expired', 'not_yet_valid', 'clock_uncertain', 'evidence_stale'];

export function diagnoseClientChain(client, clientPolicy) {
  const issues = [];
  const chain = client?.chain ?? [];
  const anchor = client?.anchor ?? null;
  const leaf = chain[0] ?? null;
  if (!leaf) issues.push('client_chain_empty');
  if (client?.pathVerified === false) issues.push('client_path_not_verified');
  if (anchor && !clientPolicy.roots.includes(anchor)) issues.push('client_anchor_not_allowed');
  if (chain.length > clientPolicy.maxChain) issues.push('client_path_too_long');
  if (leaf && leaf.usage !== 'client') issues.push('leaf_not_client');
  if (anchor && chain.some((part) => part.id === anchor)) issues.push('client_anchor_in_presented_chain');

  let start = -Infinity;
  let end = Infinity;
  for (const [index, part] of chain.entries()) {
    if (index > 0 && part.usage !== 'ca') issues.push('client_issuer_not_ca');
    const expected = chain[index + 1]?.id ?? anchor;
    if (part.issuer !== expected) issues.push('client_path_link_mismatch');
    if (!clientPolicy.signatures.includes(part.signature)) issues.push('client_algorithm_not_allowed');
    start = Math.max(start, utc(part.notBefore, 'client certificate notBefore'));
    end = Math.min(end, utc(part.notAfter, 'client certificate notAfter'));
  }
  if (chain.length && start >= end) issues.push('empty_client_validity');
  return {
    issues: [...new Set(issues)],
    start,
    end,
    leaf: leaf?.id ?? null,
    anchor,
    chain: chain.map((part) => part.id),
  };
}

function latestEntry(entries) {
  return [...entries].sort((left, right) => left.sequence - right.sequence).at(-1) ?? null;
}

// Records of one scope arrive from two collectors. They are grouped by the
// signed handshake correlation id; records without correlation stay separate.
export function groupHandshakeRecords(records) {
  const groups = new Map();
  for (const entry of [...records].sort((left, right) => left.sequence - right.sequence)) {
    const body = entry.receipt.body;
    const side = body.side ?? 'terminal';
    const correlation = body.handshake ?? null;
    const key = correlation ? `hs:${correlation.id}` : `uncorrelated:${body.id}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        key, handshakeId: null, terminalId: null,
        terminal: [], server: [], uncorrelated: false,
      };
      groups.set(key, group);
    }
    if (!correlation) group.uncorrelated = true;
    else {
      group.handshakeId = correlation.id;
      group.terminalId = correlation.terminal;
    }
    (side === 'server' ? group.server : group.terminal).push(entry);
  }
  return [...groups.values()].map((group) => ({
    ...group,
    terminalRecord: latestEntry(group.terminal),
    serverRecord: latestEntry(group.server),
    maxSequence: Math.max(0,
      ...group.terminal.map((entry) => entry.sequence),
      ...group.server.map((entry) => entry.sequence)),
  }));
}

function selectActiveGroup(groups) {
  if (!groups.length) return null;
  return [...groups].sort((left, right) =>
    right.maxSequence - left.maxSequence
    || (right.handshakeId ?? '').localeCompare(left.handshakeId ?? ''))[0];
}

// Both sides must describe the same handshake, the same terminal identity and
// the same presented client certificate.
export function pairingView(group) {
  const terminal = group.terminalRecord;
  const server = group.serverRecord;
  const checks = [];
  const mismatches = [];
  if (terminal && server) {
    const terminalCorrelation = terminal.receipt.body.handshake;
    const serverCorrelation = server.receipt.body.handshake;
    if (terminalCorrelation.id === serverCorrelation.id) checks.push('handshake_id');
    else mismatches.push('handshake_id');
    if (terminalCorrelation.terminal === serverCorrelation.terminal) checks.push('terminal_identity');
    else mismatches.push('terminal_identity');

    const terminalLeaf = terminal.receipt.body.client?.chain?.[0]?.id ?? null;
    const serverClient = server.receipt.body.serverAuth?.client ?? null;
    const serverLeaf = serverClient?.chain?.[0]?.id ?? null;
    if (terminalLeaf !== null && serverLeaf !== null) {
      if (terminalLeaf === serverLeaf) checks.push('client_certificate');
      else mismatches.push('client_certificate');
    }
    const names = serverClient?.chain?.[0]?.names
      ?? terminal.receipt.body.client?.chain?.[0]?.names ?? [];
    const terminalId = serverCorrelation.terminal;
    if (names.length) {
      const bound = names.some((name) => name === terminalId || name.startsWith(`${terminalId}.`));
      if (bound) checks.push('terminal_certificate_identity');
      else mismatches.push('terminal_certificate_identity');
    }
  }
  return { matched: Boolean(terminal && server && mismatches.length === 0), checks, mismatches };
}

function terminalSideView(entry, target, instant) {
  if (!entry) return { arrived: false };
  const body = entry.receipt.body;
  const verdict = classify(entry.receipt, target, instant);
  const client = body.client ?? null;
  return {
    arrived: true,
    evidenceId: body.id,
    sequence: entry.sequence,
    recordedAt: entry.recordedAt,
    observer: body.observer,
    verdict,
    presented: Boolean(client),
    clientLeaf: client?.chain?.[0]?.id ?? null,
    clientChain: client?.chain?.map((part) => part.id) ?? [],
  };
}

function serverSideView(entry, profile, instant) {
  if (!entry) return { arrived: false };
  const body = entry.receipt.body;
  const auth = body.serverAuth;
  const block = auth.client ?? null;
  let diagnosis = null;
  let timeVerdict = null;
  if (block) {
    diagnosis = diagnoseClientChain(block, profile.client);
    if (!diagnosis.issues.length) {
      timeVerdict = classifyTime(body.clock, entry.receipt.capturedAt,
        { start: diagnosis.start, end: diagnosis.end }, profile, instant);
    }
  }
  return {
    arrived: true,
    evidenceId: body.id,
    sequence: entry.sequence,
    recordedAt: entry.recordedAt,
    observer: body.observer,
    result: auth.result,
    reason: auth.reason ?? null,
    pathVerified: auth.pathVerified ?? null,
    clientLeaf: block?.chain?.[0]?.id ?? null,
    clientChain: block?.chain?.map((part) => part.id) ?? [],
    clientDiagnosis: diagnosis
      ? { issues: diagnosis.issues, leaf: diagnosis.leaf, anchor: diagnosis.anchor, chain: diagnosis.chain }
      : null,
    timeVerdict,
  };
}

function approvalView(approval, instant) {
  if (!approval) return null;
  const view = {
    id: approval.id,
    notBefore: iso(approval.notBefore),
    notAfter: iso(approval.notAfter),
  };
  if (instant < approval.notBefore) return { ...view, status: 'not_yet_valid', reason: 'approval_not_yet_valid' };
  if (instant >= approval.notAfter) return { ...view, status: 'expired', reason: 'approval_expired' };
  return { ...view, status: 'valid', reason: null };
}

function plane(planeName, kind, reasons = [], deadline = null, extra = {}) {
  return { plane: planeName, kind, reasons, deadline, ...extra };
}

function composePlanes(planes, profile, instant) {
  const reasons = planes.flatMap((item) =>
    item.reasons.map((reason) => (item.prefix ? `${item.prefix}:${reason}` : reason)));
  const hard = planes.find((item) => item.kind === 'blocked' || item.kind === 'no_response');
  if (hard) return { kind: 'blocked', reasons, usableUntil: null, remainingMs: null };

  for (const failure of TIME_FAILURE_ORDER) {
    if (planes.some((item) => item.kind === failure)) {
      return { kind: failure, reasons, usableUntil: null, remainingMs: null };
    }
  }

  const deadlines = planes.map((item) => item.deadline).filter((value) => Number.isFinite(value));
  const deadline = deadlines.length ? Math.min(...deadlines) : null;
  const minimumMs = profile.minimumRemainingMinutes * 60_000;
  const remainingMs = deadline === null ? null : deadline - instant;
  if (planes.some((item) => item.kind === 'maintenance_due') ||
      (deadline !== null && remainingMs < minimumMs)) {
    return {
      kind: 'maintenance_due', reasons,
      usableUntil: deadline === null ? null : iso(deadline), remainingMs,
    };
  }
  return {
    kind: 'safe', reasons,
    usableUntil: deadline === null ? null : iso(deadline), remainingMs,
  };
}

export function evaluateMutual(target, records, base, instant) {
  const { profile } = target;
  const clientPolicy = profile.client;
  const groups = groupHandshakeRecords(records);
  const group = selectActiveGroup(groups);
  const evidenceIds = [...new Set(records.map((entry) => entry.receipt.body.id))].sort();
  const result = {
    ...base,
    auth: 'mutual',
    entrance: target.entrance,
    capturedAt: group ? (group.terminalRecord ?? group.serverRecord).receipt.body.capturedAt : null,
    evidenceIds,
  };
  if (!group) {
    return { ...result, kind: 'missing', reasons: [], leaf: null, usableUntil: null,
      mutual: emptyMutual(clientPolicy) };
  }

  const pairing = pairingView(group);
  const terminalSide = terminalSideView(group.terminalRecord, target, instant);
  const serverSide = serverSideView(group.serverRecord, profile, instant);
  const approval = approvalView(clientPolicy.approval, instant);

  const mutual = {
    mode: 'mutual',
    requirement: {
      mode: 'mutual',
      clientRoots: [...clientPolicy.roots],
      clientSignatures: [...clientPolicy.signatures],
      maxClientChain: clientPolicy.maxChain,
      approval: clientPolicy.approval ? {
        id: clientPolicy.approval.id,
        notBefore: iso(clientPolicy.approval.notBefore),
        notAfter: iso(clientPolicy.approval.notAfter),
      } : null,
    },
    handshakeId: group.handshakeId,
    terminalId: group.terminalId,
    pairing: { matched: pairing.matched, checks: pairing.checks, mismatches: pairing.mismatches },
    terminalSide,
    serverSide,
    approval,
    clientLeaf: serverSide.clientLeaf ?? terminalSide.clientLeaf,
    evidenceComplete: false,
    qualified: false,
    reasons: [],
  };

  const planes = [];
  if (terminalSide.arrived) {
    const verdict = terminalSide.verdict;
    planes.push(plane('server_path', verdict.kind,
      verdict.reasons ?? (verdict.reason ? [verdict.reason] : []),
      verdict.usableUntil ? Date.parse(verdict.usableUntil) : null,
      { prefix: 'server_path' }));
  }
  if (serverSide.arrived) {
    if (serverSide.clientDiagnosis?.issues.length) {
      planes.push(plane('client_certificate', 'blocked', serverSide.clientDiagnosis.issues, null,
        { prefix: 'client' }));
    } else if (serverSide.timeVerdict) {
      const verdict = serverSide.timeVerdict;
      planes.push(plane('client_certificate', verdict.kind,
        verdict.reasons ?? (verdict.reason ? [verdict.reason] : []),
        verdict.usableUntil ? Date.parse(verdict.usableUntil) : null,
        { prefix: 'client' }));
    } else if (serverSide.result === 'accepted') {
      planes.push(plane('client_certificate', 'blocked', ['client_evidence_missing'], null,
        { prefix: 'client' }));
    }
  }
  if (approval) {
    planes.push(plane('approval', approval.status === 'valid' ? 'safe' : approval.status,
      approval.reason ? [approval.reason] : [],
      approval.status === 'valid' ? clientPolicy.approval.notAfter : null,
      { prefix: 'approval' }));
  }

  const composed = composePlanes(planes, profile, instant);
  const bothArrived = Boolean(group.terminalRecord && group.serverRecord);
  const serverAccepted = serverSide.arrived && serverSide.result === 'accepted';
  mutual.evidenceComplete = bothArrived && pairing.matched && serverAccepted
    && !planes.some((item) => item.kind === 'blocked' || item.kind === 'no_response');
  mutual.qualified = mutual.evidenceComplete && ['safe', 'maintenance_due'].includes(composed.kind);
  mutual.reasons = composed.reasons;

  let kind;
  let reasons = [...composed.reasons];
  if (group.terminalRecord && !group.serverRecord) {
    kind = 'mutual_server_pending';
    reasons = ['server_side_observation_missing', ...reasons];
  } else if (!group.terminalRecord && group.serverRecord) {
    kind = 'mutual_terminal_pending';
    reasons = ['terminal_side_observation_missing', ...reasons];
  } else if (!pairing.matched) {
    kind = 'mutual_pair_mismatch';
    reasons = [...pairing.mismatches.map((mismatch) => `pair_${mismatch}`), ...reasons];
  } else if (serverSide.result === 'rejected') {
    kind = 'mutual_rejected';
    reasons = [`server_rejected_client_certificate:${serverSide.reason ?? 'unspecified'}`, ...reasons];
  } else {
    kind = composed.kind;
  }

  return {
    ...result,
    kind,
    reasons: [...new Set(reasons)],
    leaf: terminalSide.arrived ? terminalSide.verdict.leaf ?? null : null,
    anchor: terminalSide.arrived ? terminalSide.verdict.anchor ?? null : null,
    chain: terminalSide.arrived ? terminalSide.verdict.chain ?? [] : [],
    usableUntil: ['safe', 'maintenance_due'].includes(kind) ? composed.usableUntil : null,
    remainingMs: ['safe', 'maintenance_due'].includes(kind) ? composed.remainingMs : null,
    mutual,
  };
}

function emptyMutual(clientPolicy) {
  return {
    mode: 'mutual',
    requirement: {
      mode: 'mutual',
      clientRoots: [...clientPolicy.roots],
      clientSignatures: [...clientPolicy.signatures],
      maxClientChain: clientPolicy.maxChain,
      approval: clientPolicy.approval
        ? { id: clientPolicy.approval.id, notBefore: iso(clientPolicy.approval.notBefore),
          notAfter: iso(clientPolicy.approval.notAfter) }
        : null,
    },
    handshakeId: null, terminalId: null,
    pairing: { matched: false, checks: [], mismatches: [] },
    terminalSide: { arrived: false },
    serverSide: { arrived: false },
    approval: null,
    clientLeaf: null,
    evidenceComplete: false,
    qualified: false,
    reasons: [],
  };
}

// Settlement of a terminal-certificate reissue: the current paired handshake
// must be complete on exactly the expected (new) client certificate. Earlier
// success with the original certificate or another device can never settle it.
export function reissueSettlement(result, expectedLeaf) {
  const expected = expectedLeaf;
  if (result.auth !== 'mutual') {
    return { expected, observed: null, settled: false, state: 'mutual_not_required', basisEvidenceIds: [] };
  }
  const mutual = result.mutual ?? {};
  const observed = mutual.clientLeaf ?? null;
  const basisEvidenceIds = result.evidenceIds ?? [];
  if (mutual.evidenceComplete !== true) {
    return { expected, observed, settled: false, state: 'evidence_incomplete', basisEvidenceIds };
  }
  if (observed !== expected) {
    return { expected, observed, settled: false, state: 'certificate_not_reissued', basisEvidenceIds };
  }
  if (result.kind !== 'safe') {
    return { expected, observed, settled: false, state: 'verification_not_current', detail: result.kind, basisEvidenceIds };
  }
  return { expected, observed, settled: true, state: 'settled', basisEvidenceIds };
}
