import {generateSigningKeypair, keypairFromPrivatePem, openGrant, signPayload} from './signing.mjs';
import {DomainError} from './model.mjs';

/**
 * 设备模拟端。设备有自己的身份（独立 Ed25519 密钥），
 * 它只做三件事：验证网关许可、报告当前课程与接线状态、用实际动作生成签名回执。
 *
 * 设备不判断"人有没有资格"——那是网关的事；它只对"我收到了哪一份许可"负责。
 */
export class SimulatedDevice {
  #unit;
  #reader;
  #model;
  #site;
  #course;
  #keypair;
  #gatewayPublicPem;
  #wiring = 'disconnected';
  #stage = 0;
  #accepted = null;
  #log = [];

  constructor({unit, reader, model = 'V01', site, course, keypair, gatewayPublicPem}) {
    if (!gatewayPublicPem) throw new Error('设备需要网关公钥才能验证许可');
    this.#unit = unit;
    this.#reader = reader;
    this.#model = model;
    this.#site = site;
    this.#course = course;
    this.#keypair = keypair ?? generateSigningKeypair();
    this.#gatewayPublicPem = gatewayPublicPem;
  }

  static fromPrivatePem(options, privatePem) {
    return new SimulatedDevice({...options, keypair: keypairFromPrivatePem(privatePem)});
  }

  get unit() {
    return this.#unit;
  }

  get reader() {
    return this.#reader;
  }

  get publicPem() {
    return this.#keypair.publicPem;
  }

  get model() {
    return this.#model;
  }

  /** 设备自报状态：当前课程、接线状态、最后接受的许可与实际阶段。 */
  status() {
    return Object.freeze({
      unit: this.#unit,
      reader: this.#reader,
      model: this.#model,
      site: this.#site,
      course: this.#course,
      wiring: this.#wiring,
      stage: this.#stage,
      accepted: this.#accepted
        ? {activationId: this.#accepted.activationId, intent: this.#accepted.intent}
        : null,
    });
  }

  /**
   * 收到一份网关许可。验签、核对课程与设备归属之后才接受；
   * 返回的回执用设备私钥签名，包含 activationId，能对应到具体一次启用。
   */
  receive(grant, {at} = {}) {
    const claims = openGrant(this.#gatewayPublicPem, grant);
    if (claims.unit !== this.#unit) {
      throw new DomainError('wrong_device', `许可发给的是 ${claims.unit}，不是 ${this.#unit}`, {status: 403});
    }
    if (claims.site !== this.#site) {
      throw new DomainError('wrong_site', '许可不属于本馆点', {status: 403});
    }
    if (claims.course !== this.#course) {
      throw new DomainError('wrong_course', '许可不属于当前课程', {status: 403});
    }
    if (Number.isSafeInteger(claims.expiresAt) && Number.isSafeInteger(at) && at > claims.expiresAt) {
      throw new DomainError('grant_expired', '许可已过本地有效期', {status: 409});
    }
    this.#wiring = 'connected';
    this.#accepted = claims;
    this.#stage = 1;
    const receipt = this.#sign({
      iss: this.#reader,
      unit: this.#unit,
      intent: claims.intent,
      activationId: claims.activationId,
      at,
      kind: 'device_accepted',
      stage: this.#stage,
      course: this.#course,
      wiring: this.#wiring,
    });
    this.#log.push({at, kind: 'device_accepted', activationId: claims.activationId});
    return receipt;
  }

  /** 设备没有看到请求：只能报告 not_observed，不能声称收到或已停机。 */
  noRequestSeen({intent, at} = {}) {
    const receipt = this.#sign({
      iss: this.#reader,
      unit: this.#unit,
      intent,
      at,
      kind: 'not_observed',
      stage: this.#stage,
      course: this.#course,
      wiring: this.#wiring,
    });
    this.#log.push({at, kind: 'not_observed', intent});
    return receipt;
  }

  /**
   * 实际动作：断开回路并断电。设备自行记录阶段，然后补一份停机回执。
   * 这个动作不依赖网关在线；回执可以事后提交。
   */
  powerOff({at, intent} = {}) {
    this.#wiring = 'disconnected';
    this.#stage += 1;
    const accepted = this.#accepted;
    const receipt = this.#sign({
      iss: this.#reader,
      unit: this.#unit,
      intent: intent ?? accepted?.intent ?? 'unknown-intent',
      activationId: accepted?.activationId,
      at,
      kind: 'powered_off',
      stage: this.#stage,
      course: this.#course,
      wiring: this.#wiring,
    });
    this.#accepted = null;
    this.#log.push({at, kind: 'powered_off'});
    return receipt;
  }

  /** 模拟"完全没收到请求"：把设备放到离线状态并保留回执能力。 */
  setOffline() {
    this.#wiring = 'disconnected';
  }

  history() {
    return Object.freeze([...this.#log]);
  }

  #sign(claims) {
    return signPayload(this.#keypair.privateKey, claims);
  }
}
