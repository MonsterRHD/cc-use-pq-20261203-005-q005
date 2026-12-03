import { createPublicKey, verify } from 'node:crypto';
import {
  base64url, canonical, digestValue, dnsName, fingerprint, flag, identifier, list,
  number, record, requireThat, select, utc,
} from '../contracts/value.mjs';
import { binding, ciphers, signatures, versions } from '../trust/policy.mjs';

const context = 'market-terminal-trust/observation/v1\n';

export function messageFor(body) {
  return Buffer.from(context + canonical(body), 'utf8');
}

export function parseScope(raw, field = 'scope') {
  record(raw, field, ['site', 'service', 'profile']);
  for (const [key, value] of Object.entries(raw)) identifier(value, field + '.' + key);
  return raw;
}

function parseCertificate(raw, label) {
  record(raw, label, ['id', 'issuer', 'notBefore', 'notAfter', 'signature', 'usage', 'names']);
  digestValue(raw.id, label + '.id');
  digestValue(raw.issuer, label + '.issuer');
  const notBefore = utc(raw.notBefore, label + '.notBefore');
  const notAfter = utc(raw.notAfter, label + '.notAfter');
  requireThat(notAfter > notBefore, 'invalid_validity', label + ' 的证书区间无效');
  select(raw.signature, signatures, label + '.signature');
  select(raw.usage, ['server', 'ca', 'client'], label + '.usage');
  list(raw.names, label + '.names', (value, field) => dnsName(value, field, { wildcard: true }), { min: 0 });
  if (raw.usage === 'server') {
    requireThat(raw.names.length > 0, 'invalid_usage', label + ' 的服务器证书必须声明名称');
  } else if (raw.usage === 'ca') {
    requireThat(raw.names.length === 0, 'invalid_usage', label + ' 的 CA 证书不能声明名称');
  }
  return raw;
}

function parseClock(raw) {
  record(raw, 'clock', ['offsetLowSeconds', 'offsetHighSeconds', 'driftPpm']);
  const low = number(raw.offsetLowSeconds, 'clock.offsetLowSeconds', -86_400, 86_400);
  const high = number(raw.offsetHighSeconds, 'clock.offsetHighSeconds', -86_400, 86_400);
  requireThat(low <= high, 'invalid_clock_range', '终端时钟区间上下界颠倒');
  number(raw.driftPpm, 'clock.driftPpm', 0, 20_000);
  return raw;
}

function parseHandshake(raw, label) {
  record(raw, label, ['id', 'terminal']);
  digestValue(raw.id, label + '.id');
  identifier(raw.terminal, label + '.terminal');
  return raw;
}

function parseClientBlock(raw, label) {
  record(raw, label, ['chain', 'anchor'], ['pathVerified', 'presented']);
  digestValue(raw.anchor, label + '.anchor');
  if (Object.hasOwn(raw, 'pathVerified')) flag(raw.pathVerified, label + '.pathVerified');
  if (Object.hasOwn(raw, 'presented')) flag(raw.presented, label + '.presented');
  list(raw.chain, label + '.chain', parseCertificate, { max: 8, key: (part) => part.id });
  requireThat(raw.chain[0].usage === 'client', 'invalid_usage', label + ' 的叶证书用途必须是 client');
  raw.chain.forEach((part, index) => {
    if (index > 0) requireThat(part.usage === 'ca', 'invalid_usage', `${label} 第 ${index + 1} 张必须是 CA 证书`);
  });
  return raw;
}

function parseServerAuth(raw) {
  record(raw, 'serverAuth', ['result'], ['reason', 'pathVerified', 'client']);
  select(raw.result, ['accepted', 'rejected'], 'serverAuth.result');
  if (Object.hasOwn(raw, 'reason')) {
    requireThat(typeof raw.reason === 'string' && /^[a-z][a-z0-9_-]{0,63}$/.test(raw.reason),
      'invalid_choice', 'serverAuth.reason 必须是小写原因代码');
  }
  if (Object.hasOwn(raw, 'pathVerified')) flag(raw.pathVerified, 'serverAuth.pathVerified');
  if (Object.hasOwn(raw, 'client') && raw.client !== null) {
    parseClientBlock(raw.client, 'serverAuth.client');
  }
  return raw;
}

function parseReply(raw) {
  const fields = ['kind', 'tlsVersion', 'cipher', 'anchor', 'chain', 'pathVerified'];
  record(raw, 'reply', ['kind'], fields.slice(1));
  if (raw.kind === 'timeout') {
    record(raw, 'reply', ['kind']);
    return raw;
  }
  record(raw, 'reply', fields);
  select(raw.kind, ['handshake'], 'reply.kind');
  select(raw.tlsVersion, versions, 'reply.tlsVersion');
  select(raw.cipher, ciphers, 'reply.cipher');
  digestValue(raw.anchor, 'reply.anchor');
  flag(raw.pathVerified, 'reply.pathVerified');
  list(raw.chain, 'reply.chain', parseCertificate, { max: 8, key: (part) => part.id });
  return raw;
}

export function decodeEnvelope(raw) {
  record(raw, 'envelope', ['body', 'signature']);
  const { body } = raw;
  record(body, 'body', ['id', 'observer', 'scope', 'capturedAt', 'sni', 'clock', 'reply'],
    ['side', 'handshake', 'client', 'serverAuth']);
  identifier(body.id, 'body.id');
  identifier(body.observer, 'body.observer');
  parseScope(body.scope, 'body.scope');
  const capturedAt = utc(body.capturedAt, 'body.capturedAt');
  dnsName(body.sni, 'body.sni');
  parseClock(body.clock);
  parseReply(body.reply);
  const side = Object.hasOwn(body, 'side') ? select(body.side, ['terminal', 'server'], 'body.side') : 'terminal';
  if (Object.hasOwn(body, 'handshake')) parseHandshake(body.handshake, 'body.handshake');
  if (side === 'terminal') {
    if (Object.hasOwn(body, 'client') && body.client !== null) parseClientBlock(body.client, 'body.client');
    requireThat(!Object.hasOwn(body, 'serverAuth'), 'unexpected_field', '终端侧来件不能携带 serverAuth');
  } else {
    requireThat(Object.hasOwn(body, 'serverAuth'), 'missing_field', '服务侧来件必须包含 serverAuth 核验结论');
    parseServerAuth(body.serverAuth);
    requireThat(!Object.hasOwn(body, 'client'), 'unexpected_field',
      '服务侧客户端证书放在 serverAuth.client 中');
  }
  const signature = base64url(raw.signature, 'signature', 64);
  return { raw, body, capturedAt, signature, digest: fingerprint(raw) };
}

export function authenticate(receipt, policy) {
  const { body } = receipt;
  const observer = policy.observers.get(body.observer);
  requireThat(observer?.sites.includes(body.scope.site), 'untrusted_observer', '采集方无此站点许可');
  const key = createPublicKey({ key: Buffer.from(observer.publicKey, 'base64url'), format: 'der', type: 'spki' });
  requireThat(verify(null, messageFor(body), key, receipt.signature), 'invalid_signature', '来件签名与登记公钥不匹配');
  const target = binding(policy, body.scope);
  requireThat(target, 'unknown_scope', '来件不属于已登记站点、服务和终端组');
  return target;
}

export function observationIdentity(receipt) {
  const { body } = receipt;
  return {
    id: body.id,
    observer: body.observer,
    scope: body.scope,
    capturedAt: body.capturedAt,
    digest: receipt.digest,
  };
}
