import {createHmac, randomBytes, timingSafeEqual} from 'node:crypto';
import {DomainError, fail} from './model.mjs';

function b64(value) {
  return Buffer.from(value, 'utf8').toString('base64url');
}

function fromB64(value) {
  return Buffer.from(value, 'base64url').toString('utf8');
}

function mac(secret, text) {
  return createHmac('sha256', secret).update(text, 'utf8').digest();
}

/**
 * 本地联调用的 HMAC 会话票据。
 * 票据只证明"这是某人的登录会话"；它既不是现场确认，也不是设备许可。
 * 网关的授权判断永远从服务端记录重新推导，不采信票据里的任何结论字段。
 */
export class TokenAuthority {
  #secret;

  constructor(secret = randomBytes(32)) {
    if (!Buffer.isBuffer(secret) || secret.length < 16) {
      throw new Error('TokenAuthority 需要至少 16 字节的密钥');
    }
    this.#secret = Buffer.from(secret);
  }

  issue(claims, ttlMs) {
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) fail('invalid_input', '票据有效期不合法');
    const now = Date.now();
    const body = {...claims, iat: now, exp: now + ttlMs, jti: randomBytes(12).toString('base64url')};
    const text = b64(JSON.stringify(body));
    return `v1.${text}.${mac(this.#secret, text).toString('base64url')}`;
  }

  verify(token) {
    if (typeof token !== 'string' || token.length > 4096) return null;
    const parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== 'v1') return null;
    const expected = mac(this.#secret, parts[1]);
    let actual;
    try {
      actual = Buffer.from(parts[2], 'base64url');
    } catch {
      return null;
    }
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
    let body;
    try {
      body = JSON.parse(fromB64(parts[1]));
    } catch {
      return null;
    }
    if (body === null || typeof body !== 'object' || Array.isArray(body)) return null;
    if (!Number.isSafeInteger(body.exp) || body.exp <= Date.now()) return null;
    if (!Number.isSafeInteger(body.iat) || body.iat > Date.now() + 60_000) return null;
    return body;
  }
}

export function sessionToken(authority, sub, scope, ttlMs) {
  return authority.issue({typ: 'session', sub, scope}, ttlMs);
}
