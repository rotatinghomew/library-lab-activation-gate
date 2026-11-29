import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify,
} from 'node:crypto';
import {chmodSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname} from 'node:path';
import {DomainError, fail} from './model.mjs';

export const GRANT_TYPE = 'lab.activation.grant';
export const GRANT_VERSION = 1;

/** 生成 Ed25519 密钥对；服务端和设备端各持自己的私钥，互不代签。 */
export function generateSigningKeypair() {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519');
  return {
    publicKey,
    privateKey,
    publicPem: publicKey.export({type: 'spki', format: 'pem'}),
    privatePem: privateKey.export({type: 'pkcs8', format: 'pem'}),
  };
}

/** 从私钥 PEM 恢复完整密钥对（公钥由其派生，避免两者不一致）。 */
export function keypairFromPrivatePem(privatePem) {
  const privateKey = createPrivateKey(privatePem);
  const publicKey = createPublicKey(privateKey);
  return {
    publicKey,
    privateKey,
    publicPem: publicKey.export({type: 'spki', format: 'pem'}),
    privatePem,
  };
}

export function readFileIfExists(path) {
  try {
    return readFileSync(path, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export function writePrivateFile(path, contents) {
  mkdirSync(dirname(path), {recursive: true, mode: 0o700});
  writeFileSync(path, contents, {mode: 0o600});
  try { chmodSync(path, 0o600); } catch { /* 部分文件系统不支持 chmod */ }
}

export function fingerprint(publicPem) {
  const der = createPublicKey(publicPem).export({type: 'spki', format: 'der'});
  return createHash('sha256').update(der).digest('base64url').slice(0, 16);
}

export function signPayload(privateKey, value) {
  const bytes = Buffer.from(JSON.stringify(value), 'utf8');
  return {
    payload: bytes.toString('base64url'),
    signature: sign(null, bytes, privateKey).toString('base64url'),
  };
}

export function verifyPayload(publicKey, payload, signature) {
  if (typeof payload !== 'string' || typeof signature !== 'string') return false;
  let bytes;
  let sig;
  try {
    bytes = Buffer.from(payload, 'base64url');
    sig = Buffer.from(signature, 'base64url');
  } catch {
    return false;
  }
  try {
    return verify(null, bytes, publicKey, sig);
  } catch {
    return false;
  }
}

/** 只解出信封里的声明，用于按来源选择公钥；真正采信前必须 openSigned 验签。 */
export function decodeEnvelope(envelope) {
  if (envelope === null || typeof envelope !== 'object' || Array.isArray(envelope)) {
    fail('invalid_proof', '回执必须是对象', {status: 400});
  }
  const {payload} = envelope;
  if (typeof payload !== 'string' || payload.length > 32_768) {
    fail('invalid_proof', '回执缺少 payload', {status: 400});
  }
  let value;
  try {
    value = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    fail('invalid_proof', '回执内容不是 JSON', {status: 400});
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    fail('invalid_proof', '回执内容必须是对象', {status: 400});
  }
  return value;
}

/** 解析并验证签名信封；payload 里保存的就是被签名的原始 UTF-8 JSON 字节。 */
export function openSigned(publicKey, envelope, {issuer} = {}) {
  if (envelope === null || typeof envelope !== 'object' || Array.isArray(envelope)) {
    fail('invalid_proof', '回执必须是对象', {status: 400});
  }
  const {payload, signature} = envelope;
  if (!verifyPayload(publicKey, payload, signature)) {
    throw new DomainError('bad_signature', '回执签名无法验证', {status: 401});
  }
  let value;
  try {
    value = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    fail('invalid_proof', '回执内容不是 JSON', {status: 400});
  }
  if (issuer !== undefined && value.iss !== issuer) {
    throw new DomainError('bad_signature', '回执声明来源与签名来源不一致', {status: 401});
  }
  return value;
}

/** 构造设备许可信封。keyId 让换机核对能直接看出是哪把设备钥签的。 */
export function grantEnvelope({privateKey, publicPem}, claims) {
  const {payload, signature} = signPayload(privateKey, claims);
  return Object.freeze({
    typ: GRANT_TYPE,
    v: GRANT_VERSION,
    alg: 'Ed25519',
    keyId: fingerprint(publicPem),
    payload,
    signature,
  });
}

export function openGrant(publicPem, envelope) {
  if (envelope === null || typeof envelope !== 'object') {
    fail('invalid_grant', '许可必须是对象', {status: 400});
  }
  if (envelope.typ !== GRANT_TYPE || envelope.v !== GRANT_VERSION) {
    fail('wrong_grant_type', '收到的不是本协议的设备许可', {status: 400});
  }
  if (envelope.keyId !== fingerprint(publicPem)) {
    fail('wrong_grant_key', '许可不是签给这台设备的密钥', {status: 403});
  }
  const claims = openSigned(publicPem, envelope);
  if (claims.typ !== GRANT_TYPE) fail('invalid_grant', '许可内容类型不符', {status: 400});
  return claims;
}
