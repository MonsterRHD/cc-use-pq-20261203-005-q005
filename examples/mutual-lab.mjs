// Synthetic, locally generated material for mutual-authentication scenarios.
// Nothing here parses real certificates or opens network connections: every
// certificate is a digest summary and every handshake id is a local hash.
import { anchors, certificate, keyId, time } from './lab.mjs';

export const deviceRoot = keyId('root-device-west');
export const deviceIntermediate = keyId('device-intermediate-west');

export const mutualScopes = {
  consult: { site: 'market-west', service: 'consult', profile: 'consult' },
  internal: { site: 'market-west', service: 'internal', profile: 'device' },
};

export const hsId = (name) => keyId(`handshake-${name}`);
export const clientLeafId = (tag) => keyId(`device-${tag}`);

// Policy registering the two entrance types on one site: the consultation
// service keeps the old server-only mode; the internal service's device group
// requires mutual authentication and defines the client-certificate trust.
export function mutualPolicy(terminalKey, serverKey, changes = {}) {
  const serverTrust = {
    roots: [anchors.recent],
    versions: ['TLSv1.2', 'TLSv1.3'],
    signatures: ['ecdsa-sha256', 'rsa-sha256'],
    ciphers: ['aes-128-gcm', 'aes-256-gcm'],
    maxChain: 3,
    maxEvidenceMinutes: 180,
    maxClockUncertaintySeconds: 60,
    minimumRemainingMinutes: 15,
  };
  return {
    id: 'mutual-initial',
    effectiveAt: time(0),
    observers: [
      { id: 'desk-west', publicKey: terminalKey.encoded, sites: ['market-west'] },
      { id: 'server-west', publicKey: serverKey.encoded, sites: ['market-west'] },
    ],
    profiles: [
      { ...serverTrust, id: 'consult', entrance: 'consultation' },
      {
        ...structuredClone(serverTrust),
        id: 'device',
        entrance: 'internal',
        auth: 'mutual',
        client: {
          roots: [deviceRoot],
          signatures: ['ecdsa-sha256'],
          maxChain: 3,
          approval: {
            id: 'device-group-approval',
            notBefore: time(-30),
            notAfter: time(300),
          },
        },
      },
    ],
    sites: [{
      id: 'market-west',
      services: [
        { id: 'consult', hostname: 'consult.west.example', profiles: ['consult'] },
        { id: 'internal', hostname: 'internal.west.example', profiles: ['device'] },
      ],
    }],
    ...changes,
  };
}

// Server certificate path summary for a host (the side the terminal checks).
export function hostServerReply(host, tag, anchor = anchors.recent) {
  const intermediate = keyId('signing-intermediate');
  return {
    kind: 'handshake',
    anchor,
    pathVerified: true,
    tlsVersion: 'TLSv1.3',
    cipher: 'aes-128-gcm',
    chain: [
      certificate(keyId(`server-${tag}`), intermediate, { names: [host] }),
      certificate(intermediate, anchor, { usage: 'ca', names: [] }),
    ],
  };
}

// Terminal/device client certificate chain summary (leaf plus device CA).
export function deviceClientBlock(tag, terminal, options = {}) {
  const leaf = certificate(clientLeafId(tag), deviceIntermediate, {
    usage: 'client',
    names: [`${terminal}.device.west.example`],
    notBefore: time(-20),
    notAfter: time(240),
    signature: 'ecdsa-sha256',
    ...(options.leaf ?? {}),
  });
  const intermediate = certificate(deviceIntermediate, deviceRoot, { usage: 'ca', names: [] });
  return {
    anchor: deviceRoot,
    pathVerified: true,
    chain: [leaf, intermediate],
    ...(options.block ?? {}),
  };
}

// Old-style consultation observation: only the server path is declared.
export function consultBody(id, capture, options = {}) {
  return {
    id,
    observer: 'desk-west',
    scope: mutualScopes.consult,
    capturedAt: time(capture),
    sni: 'consult.west.example',
    clock: { offsetLowSeconds: -2, offsetHighSeconds: 2, driftPpm: 0 },
    reply: hostServerReply('consult.west.example', 'consult-leaf'),
    ...options,
  };
}

// Terminal-side record of a mutual handshake: it verifies the server path and
// declares the client certificate it presented, bound to the handshake and device.
export function terminalMutualBody(id, capture, options = {}) {
  const hs = options.hs ?? hsId('h1');
  const terminal = options.terminal ?? 'term-west-007';
  const tag = options.tag ?? 'v1';
  const client = options.client ?? deviceClientBlock(tag, terminal, options.clientOptions);
  const body = {
    id,
    observer: options.observer ?? 'desk-west',
    scope: options.scope ?? mutualScopes.internal,
    capturedAt: time(capture),
    sni: options.sni ?? 'internal.west.example',
    clock: options.clock ?? { offsetLowSeconds: -2, offsetHighSeconds: 2, driftPpm: 0 },
    reply: options.reply ?? hostServerReply('internal.west.example', options.serverTag ?? `srv-${tag}`),
    side: 'terminal',
    handshake: { id: hs, terminal },
    client,
  };
  return { ...body, ...(options.overrides ?? {}) };
}

// Server-side record of the same handshake: the service's TLS collector reports
// whether it accepted the presented client certificate.
export function serverMutualBody(id, capture, options = {}) {
  const hs = options.hs ?? hsId('h1');
  const terminal = options.terminal ?? 'term-west-007';
  const tag = options.tag ?? 'v1';
  const result = options.result ?? 'accepted';
  const serverAuth = { result };
  if (options.reason !== undefined) serverAuth.reason = options.reason;
  else if (result === 'rejected') serverAuth.reason = 'client_certificate_rejected';
  serverAuth.pathVerified = options.pathVerified ?? result === 'accepted';
  if (options.client === null) {
    serverAuth.client = null;
  } else {
    serverAuth.client = options.client ?? deviceClientBlock(tag, terminal, options.clientOptions);
  }
  const body = {
    id,
    observer: options.observer ?? 'server-west',
    scope: options.scope ?? mutualScopes.internal,
    capturedAt: time(capture),
    sni: options.sni ?? 'internal.west.example',
    clock: options.clock ?? { offsetLowSeconds: -1, offsetHighSeconds: 1, driftPpm: 0 },
    reply: options.reply ?? hostServerReply('internal.west.example', options.serverTag ?? `srv-${tag}`),
    side: 'server',
    handshake: { id: hs, terminal },
    serverAuth,
  };
  return { ...body, ...(options.overrides ?? {}) };
}
