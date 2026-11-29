import {createPublicKey, randomUUID} from 'node:crypto';
import {Ledger} from './ledger.mjs';
import {TokenAuthority, sessionToken} from './auth.mjs';
import {decodeEnvelope, fingerprint, grantEnvelope, openSigned} from './signing.mjs';
import {
  DomainError,
  assertId,
  assertInt,
  fail,
  normalizeRoles,
  normalizeUnits,
  presenceAt,
  sortById,
} from './model.mjs';

/**
 * 现场确认与设备许可网关。
 *
 * 三类事实严格分开：
 *   1. 人在现场同意 —— 讲解员/监护员各自用本人登录会话做出的签到记录；
 *   2. 人员具有作业资格 —— 课程登记里的角色、馆点与设备范围；
 *   3. 设备实际接受了哪份许可 —— 设备私钥签名的回执，按 activationId / intent 归属。
 *
 * 任何一类缺失都不会被另外两类补上。登录会话本身既不是现场确认，也不是许可。
 */

export const GATE_STATE = Object.freeze({
  PREPARED: 'prepared',
  GUARD_CONFIRMED: 'guard_confirmed',
  GUARDED: 'guarded',
  HANDOVER: 'handover',
  STOPPING: 'stopping',
  STOPPED: 'stopped',
  CLOSED: 'closed',
});

export const DESK_STATUS = Object.freeze({
  ACTIVATABLE: 'activatable',
  WAITING_FOR_GUARD: 'waiting_for_guard',
  ONSITE_VERIFICATION: 'onsite_verification',
  BLOCKED: 'blocked',
  ACTIVE: 'active',
  DEVICE_UNCONFIRMED: 'device_unconfirmed',
  STOPPING: 'stopping',
  STOPPED: 'stopped',
  CLOSED: 'closed',
});

const PREPARE = 'prepare';
const RECEIPT_KINDS = new Set(['device_accepted', 'powered_off', 'not_observed']);
const WIRING_STATES = new Set(['connected', 'disconnected', 'unknown']);
const INTENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const NONCE = /^[A-Za-z0-9_-]{16,128}$/;

const DEFAULT_GRANT_TTL_MS = 60_000;
const DEFAULT_SESSION_TTL_MS = 60 * 60_000;
const MAX_RETRY_WINDOW_MS = 5 * 60_000;
const MAX_TTL_MS = 24 * 60 * 60_000;
const ACTIVE_STATUSES = new Set(['live', 'unacknowledged', 'accepted', 'stopping']);
const CLOSED_STATUSES = new Set(['exited', 'abandoned', 'superseded', 'blocked']);

function shortId(prefix) {
  return `${prefix}_${randomUUID()}`;
}

function byRoleId(a, b) {
  return a.roleId < b.roleId ? -1 : a.roleId > b.roleId ? 1 : 0;
}

export class Gateway {
  #roles;
  #training;
  #units;
  #authority;
  #ledger;
  #devices;
  #gatewayKey;
  #gates;
  #activations;
  #stops;
  #receipts;
  #presence;
  #gateSeq;

  constructor({training, roles, units, gatewayKey, ledger}) {
    this.#roles = normalizeRoles(roles);
    this.#training = training;
    this.#units = normalizeUnits(units);
    if (!gatewayKey || !gatewayKey.privateKey || !gatewayKey.publicPem) {
      throw new Error('Gateway 需要自己的签名密钥');
    }
    this.#authority = new TokenAuthority();
    this.#ledger = ledger ?? new Ledger(null);
    this.#gatewayKey = gatewayKey;
    this.#devices = new Map();
    this.#gates = new Map();
    this.#activations = new Map();
    this.#stops = new Map();
    this.#receipts = [];
    this.#presence = new Map();
    this.#gateSeq = 0;
    for (const unit of this.#units.units.values()) {
      if (unit.publicKey) this.#devices.set(unit.unitId, createPublicKey(unit.publicKey));
    }
    // 课表里的到场记录是现场事实的一部分；签到只追加，不改写。
    for (const event of training?.presence ?? []) {
      this.#addPresence(event.person, event.kind, event.at);
    }
  }

  static build(config, options = {}) {
    return new Gateway({...config, ...options});
  }

  /** 网关自己的公开验签材料，交给设备端保存。 */
  get publicPem() {
    return this.#gatewayKey.publicPem;
  }

  get roles() {
    return this.#roles;
  }

  // ---------------------------------------------------------------- 会话与登记

  /** 本地联调：为一位已登记人员发放仅限本人的登录会话。生产应由统一身份源完成。 */
  login(person, {ttlMs = DEFAULT_SESSION_TTL_MS} = {}) {
    assertId(person, 'person');
    assertInt(ttlMs, 'ttlMs', {min: 60_000, max: MAX_TTL_MS});
    const holder = this.#identities().get(person);
    if (!holder) throw new DomainError('unknown_person', '课表里没有这位人员', {status: 404});
    return Object.freeze({
      session: sessionToken(this.#authority, person, {
        course: this.#roles.course,
        site: this.#roles.site,
      }, ttlMs),
      person,
      kinds: Object.freeze([...holder.kinds].sort()),
      course: this.#roles.course,
      site: this.#roles.site,
    });
  }

  #identities() {
    const map = new Map();
    const add = (role, kind) => {
      const entry = map.get(role.person) ?? {kinds: [], roles: []};
      if (!entry.kinds.includes(kind)) entry.kinds.push(kind);
      entry.roles.push({...role, kind});
      map.set(role.person, entry);
    };
    for (const role of this.#roles.presenters.values()) add(role, 'presenter');
    for (const role of this.#roles.guards.values()) add(role, 'guard');
    return map;
  }

  /** 只解析身份；会话不携带任何现场确认或设备许可结论。 */
  authenticate(session) {
    const body = this.#authority.verify(session);
    if (!body || body.typ !== 'session') {
      throw new DomainError('unauthorized', '登录会话无效或已过期', {status: 401});
    }
    if (body.scope?.course !== this.#roles.course || body.scope?.site !== this.#roles.site) {
      throw new DomainError('wrong_course', '登录会话不属于本课程本馆点', {status: 403});
    }
    const holder = this.#identities().get(body.sub);
    if (!holder) throw new DomainError('unknown_person', '会话人员不在课表中', {status: 403});
    return Object.freeze({person: body.sub, kinds: Object.freeze([...holder.kinds])});
  }

  /** 设备登记自己的公钥。换设备必须重新登记，不能沿用原机身份。 */
  registerDevice(session, {unit, publicKey} = {}) {
    const actor = this.authenticate(session);
    if (!actor.kinds.includes('presenter')) {
      throw new DomainError('forbidden', '只有讲解员可以为设备登记联调身份', {status: 403});
    }
    const record = this.#units.units.get(assertId(unit, 'unit'));
    if (!record) throw new DomainError('unknown_unit', '设备未登记', {status: 404});
    if (record.site !== this.#roles.site) {
      throw new DomainError('wrong_site', '设备不属于本馆点', {status: 403});
    }
    if (typeof publicKey !== 'string') fail('invalid_input', 'publicKey 必须是 PEM 文本');
    let key;
    try {
      key = createPublicKey(publicKey);
    } catch {
      fail('invalid_input', '设备公钥无法解析');
    }
    if (key.asymmetricKeyType !== 'ed25519') fail('invalid_input', '设备公钥必须是 Ed25519');
    const keyId = fingerprint(publicKey);
    if (record.keyId && record.keyId !== keyId) {
      throw new DomainError('device_identity_mismatch', '设备登记身份与提交的公钥不一致', {status: 409});
    }
    if (record.publicKey && fingerprint(record.publicKey) !== keyId) {
      throw new DomainError('device_identity_mismatch', '设备已登记另一把公钥', {status: 409});
    }
    this.#devices.set(record.unitId, key);
    this.#units.units.set(record.unitId, Object.freeze({...record, publicKey, keyId}));
    return Object.freeze({unit: record.unitId, keyId, reader: record.reader});
  }

  // ---------------------------------------------------------------- 现场确认

  /** 讲解员开启准备模式；只有顶班登记覆盖本课程的讲解员能做。 */
  prepare(session, {at, gateNonce, label} = {}) {
    const actor = this.authenticate(session);
    const role = this.#presenterRoleFor(actor);
    if (this.#training?.course !== this.#roles.course || this.#training?.site !== this.#roles.site) {
      throw new DomainError('wrong_course', '课程登记与课表不一致', {status: 409});
    }
    assertInt(at, 'at');
    if (typeof gateNonce !== 'string' || !NONCE.test(gateNonce)) {
      fail('invalid_input', '准备码格式不合法');
    }
    // 账本写不进去时不能留下"只在内存里成立"的准备记录。
    this.#ledger.probe();
    const gateId = shortId('gate');
    this.#gateSeq += 1;
    const gate = {
      gateId,
      prepareId: `prep-${this.#gateSeq}`,
      kind: PREPARE,
      course: this.#roles.course,
      site: this.#roles.site,
      person: actor.person,
      roleId: role.roleId,
      gateNonce,
      at,
      openedAt: at,
      label: label ?? null,
      state: GATE_STATE.PREPARED,
      presenterGateId: gateId,
      guardGateId: null,
      guardPerson: null,
      guardRoleId: null,
      presentAt: null,
      handoverAt: null,
      revokedAt: null,
      stageKnown: false,
      observedStage: null,
      supersededBy: null,
      stopGateId: null,
      startUnit: null,
      activationId: null,
      guardLeftAt: null,
      history: [{type: 'prepare', at}],
    };
    this.#gates.set(gateId, gate);
    this.#append(gate, 'prepare', at);
    return this.#gateView(gate);
  }

  #presenterRoleFor(actor) {
    if (!actor.kinds.includes('presenter')) {
      throw new DomainError('forbidden', '只有讲解员能开启准备模式', {status: 403});
    }
    const role = [...this.#roles.presenters.values()]
      .filter((item) => item.person === actor.person)
      .sort(byRoleId)[0];
    if (!role) {
      throw new DomainError('not_substituted', '该讲解员没有本课程的临时顶班登记', {status: 403});
    }
    return role;
  }

  /**
   * 监护员本人到场，确认某一次准备。
   * 可以由讲解员在自己的会话里发起，但"确认"必须是监护员自己的会话。
   */
  confirmGuard(session, {gateId, guardSession, at} = {}) {
    const actor = this.authenticate(session);
    const gate = this.#requireGate(gateId);
    if (gate.state !== GATE_STATE.PREPARED) {
      throw new DomainError('gate_not_open', '准备确认已不在可确认状态', {status: 409});
    }
    if (gate.person !== actor.person) {
      throw new DomainError('not_gate_owner', '只有发起准备模式的讲解员能提交监护确认', {status: 403});
    }
    if (guardSession === session) {
      throw new DomainError('self_confirmation', '讲解员不能用自己的会话兼任监护确认', {status: 403});
    }
    const guard = this.authenticate(guardSession);
    if (!guard.kinds.includes('guard')) {
      throw new DomainError('forbidden', '监护确认必须由监护岗位本人提交', {status: 403});
    }
    assertInt(at, 'at');
    if (at < gate.openedAt) fail('invalid_input', '监护确认早于讲解员开启准备');
    if (this.#guardHasLeft(guard.person, at)) {
      throw new DomainError('guard_absent', '监护员当前不在现场', {
        status: 403,
        desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    const role = this.#guardRoleFor(guard.person, null);
    this.#enterGuard(gate, guard.person, role, at);
    return this.#gateView(gate);
  }

  /** 监护员自行到工作台签到；登记到场并确认准备。 */
  guardArrive(session, {gateId, at} = {}) {
    const guard = this.authenticate(session);
    if (!guard.kinds.includes('guard')) {
      throw new DomainError('forbidden', '签到端只接受监护岗位人员', {status: 403});
    }
    const gate = this.#requireGate(gateId);
    if (gate.state !== GATE_STATE.PREPARED) {
      throw new DomainError('gate_not_open', '准备确认已不在可确认状态', {status: 409});
    }
    assertInt(at, 'at');
    this.#addPresence(guard.person, 'arrive', at);
    const role = this.#guardRoleFor(guard.person, null);
    this.#enterGuard(gate, guard.person, role, at);
    return this.#gateView(gate);
  }

  #enterGuard(gate, person, role, at) {
    gate.guardGateId = shortId('gate');
    gate.guardPerson = person;
    gate.guardRoleId = role.roleId;
    gate.presentAt = at;
    gate.state = GATE_STATE.GUARDED;
    gate.history.push({
      type: 'guard_confirm', at, guard: person, roleId: role.roleId, guardGateId: gate.guardGateId,
    });
    this.#append(gate, 'guard_confirm', at);
  }

  #guardRoleFor(person, unitId) {
    const candidates = [...this.#roles.guards.values()]
      .filter((role) => role.person === person)
      .sort(byRoleId);
    if (candidates.length === 0) {
      throw new DomainError('not_guard', '该人员没有监护资格', {status: 403});
    }
    const exact = candidates.filter((role) => role.site === this.#roles.site
      && (unitId === null || role.units.includes(unitId)));
    if (exact.length === 0) {
      throw new DomainError(
        'guard_scope_mismatch',
        unitId === null ? '监护资格不覆盖本馆点' : `监护资格不覆盖设备 ${unitId}`,
        {status: 403, unit: unitId},
      );
    }
    return exact[0];
  }

  // ---------------------------------------------------------------- 启用

  /**
   * 为一次准备和一台具体设备申请许可。
   * 许可只表示网关已同意；设备有没有收到，必须等设备自己的签名回执。
   */
  activate(session, {gateId, unit, intent, at} = {}) {
    const actor = this.authenticate(session);
    const gate = this.#requireGate(gateId);
    if (actor.person !== gate.person && actor.person !== gate.guardPerson) {
      throw new DomainError('not_party', '只有本次准备的讲解员或在岗监护员能申请许可', {status: 403});
    }
    const unitId = assertId(unit, 'unit');
    const record = this.#units.units.get(unitId);
    if (!record) throw new DomainError('unknown_unit', '设备未登记', {status: 404});
    if (record.site !== this.#roles.site) {
      throw new DomainError('wrong_site', '设备不属于本馆点', {status: 403});
    }
    if (!this.#devices.has(unitId)) {
      throw new DomainError('device_key_missing', '设备尚未登记联调公钥', {status: 409});
    }
    const intentId = this.#assertIntent(intent);
    assertInt(at, 'at');
    if (at < gate.openedAt) fail('invalid_input', '启用决定早于准备确认');
    if (!this.#roles.requiredModes.includes('guarded')) {
      throw new DomainError('mode_not_required', '本课程未登记需要监督的模式', {status: 409});
    }
    if (gate.supersededBy) {
      throw new DomainError('gate_superseded', '该次准备已被后续准备取代', {
        status: 409, supersededBy: gate.supersededBy,
      });
    }
    if (gate.revokedAt) {
      throw new DomainError('license_revoked', '该次准备已因监护员离场被撤销', {
        status: 409, desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    if (gate.state === GATE_STATE.PREPARED) {
      throw new DomainError('guard_not_present', '需要监护的模式尚未得到监护员本人到场确认', {
        status: 409, desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    if (![GATE_STATE.GUARDED, GATE_STATE.HANDOVER, GATE_STATE.STOPPED].includes(gate.state)) {
      throw new DomainError('gate_not_open', '该次准备当前不能启用危险模式', {
        status: 409, state: gate.state,
      });
    }
    if (gate.state === GATE_STATE.STOPPED && !gate.handoverAt) {
      throw new DomainError('gate_closed', '停机后的准备不能直接重新启用', {status: 409});
    }
    if (gate.handoverAt && !gate.stageKnown) {
      throw new DomainError('stage_unknown', '接替者必须先确认设备停在哪个阶段，才能决定后续步骤', {
        status: 409, desk: DESK_STATUS.ONSITE_VERIFICATION,
      });
    }
    if (this.#guardHasLeft(gate.guardPerson, at)) {
      throw new DomainError('guard_absent', '监护员已离场，不能沿用其许可', {
        status: 409, desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    const guardRole = this.#guardRoleFor(gate.guardPerson, unitId);
    const presenterRole = [...this.#roles.presenters.values()]
      .find((role) => role.person === gate.person);
    if (!presenterRole) throw new DomainError('not_substituted', '讲解员已失去本课程资格', {status: 403});

    const live = [...this.#activations.values()].filter((item) => ACTIVE_STATUSES.has(item.status));
    for (const other of live) {
      if (other.unit === unitId && other.gateId === gate.gateId && other.intent === intentId) {
        throw new DomainError(
          other.status === 'unacknowledged' ? 'device_unconfirmed' : 'already_active',
          other.status === 'unacknowledged'
            ? '同一许可仍在等待设备确认，不能重复发放'
            : '该设备上同一拆线编号已在使用',
          {
            status: 409,
            activationId: other.activationId,
            desk: other.status === 'unacknowledged' ? DESK_STATUS.DEVICE_UNCONFIRMED : undefined,
          },
        );
      }
      if (other.gateId === gate.gateId) {
        throw new DomainError('device_still_live', '同一次准备下另一台设备尚未退出', {
          status: 409, unit: other.unit, activationId: other.activationId,
        });
      }
      if (other.unit === unitId && this.#isHazardous(other, gate)) {
        throw new DomainError('unit_busy', '该设备仍在另一课程的危险模式中', {
          status: 409, activationId: other.activationId,
        });
      }
    }

    const activationId = shortId('act');
    const mode = gate.state === GATE_STATE.HANDOVER || gate.handoverAt ? 'handover' : 'guarded';
    const claims = {
      typ: 'lab.activation.grant',
      iss: 'gateway',
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      activationId,
      course: gate.course,
      site: gate.site,
      unit: unitId,
      intent: intentId,
      mode,
      actor: actor.person,
      presenter: gate.person,
      guard: gate.guardPerson,
      issuedAt: at,
      expiresAt: at + DEFAULT_GRANT_TTL_MS,
    };
    const activation = {
      activationId,
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      unit: unitId,
      intent: intentId,
      mode,
      status: 'unacknowledged',
      requestedBy: claims.actor,
      presenter: gate.person,
      guard: gate.guardPerson,
      guardRoleId: guardRole.roleId,
      issuedAt: at,
      retryUntil: at,
      supersededBy: null,
      acceptedAt: null,
      stoppedAt: null,
      stage: gate.observedStage,
      grant: grantEnvelope(this.#gatewayKey, claims),
    };
    this.#activations.set(activationId, activation);
    gate.startUnit = unitId;
    gate.activationId = activationId;
    if (gate.state === GATE_STATE.STOPPED) gate.state = GATE_STATE.HANDOVER;
    gate.history.push({type: 'activate', at, activationId, unit: unitId, mode});
    this.#append(gate, 'activate', at);
    return Object.freeze({
      decision: 'granted',
      activationId,
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      unit: unitId,
      intent: intentId,
      mode,
      grant: activation.grant,
      grantTtlMs: DEFAULT_GRANT_TTL_MS,
      note: '许可仅表示网关已同意；设备收没收要等设备签名回执。',
    });
  }

  #isHazardous(activation, gate) {
    return activation.gateId !== gate.gateId
      && (activation.mode === 'guarded' || activation.mode === 'handover');
  }

  #assertIntent(intent) {
    if (typeof intent !== 'string' || !INTENT.test(intent)) fail('invalid_input', '拆线编号格式不合法');
    return intent;
  }

  /**
   * 设备第一次没回复时的短窗口重发：仍用原机、原身份，不产生新许可。
   * 窗口过后仍无回执，只能按换机流程重新核对，而不是继续重发。
   */
  retryGrant(session, {activationId, windowMs = 15_000, at} = {}) {
    const actor = this.authenticate(session);
    const activation = this.#activations.get(assertId(activationId, 'activationId'));
    if (!activation) throw new DomainError('unknown_activation', '找不到这次许可', {status: 404});
    if (activation.requestedBy !== actor.person && activation.guard !== actor.person) {
      throw new DomainError('forbidden', '只有本次启用的讲解员或监护员能重发', {status: 403});
    }
    const window = assertInt(windowMs, 'windowMs', {min: 1, max: MAX_RETRY_WINDOW_MS});
    assertInt(at, 'at');
    if (activation.status === 'accepted') {
      throw new DomainError('already_accepted', '设备已确认收到，重发没有意义', {status: 409});
    }
    if (activation.status !== 'unacknowledged') {
      throw new DomainError('activation_closed', '该次许可已经关闭', {
        status: 409, state: activation.status,
      });
    }
    if (at > activation.issuedAt + window) {
      throw new DomainError(
        'retry_window_closed',
        '合规重发窗口已过；设备仍无回执时应登记备用机并重新核对资格',
        {status: 409, desk: DESK_STATUS.ONSITE_VERIFICATION, unit: activation.unit},
      );
    }
    const gate = this.#gates.get(activation.gateId);
    if (gate?.revokedAt) {
      throw new DomainError('license_revoked', '监护员离场后不能重发危险模式许可', {status: 409});
    }
    if (activation.guard !== null && this.#guardHasLeft(activation.guard, at)) {
      throw new DomainError('guard_absent', '监护员已离场，不能重发其许可', {
        status: 409, desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    activation.retryUntil = Math.max(activation.retryUntil, activation.issuedAt + window);
    activation.grant = grantEnvelope(this.#gatewayKey, {
      typ: 'lab.activation.grant',
      iss: 'gateway',
      gateId: activation.gateId,
      prepareId: activation.prepareId,
      activationId: activation.activationId,
      course: this.#roles.course,
      site: this.#roles.site,
      unit: activation.unit,
      intent: activation.intent,
      mode: activation.mode,
      actor: actor.person,
      presenter: activation.presenter,
      guard: activation.guard,
      issuedAt: activation.issuedAt,
      expiresAt: at + DEFAULT_GRANT_TTL_MS,
      reissuedAt: at,
    });
    gate?.history.push({type: 'retry', at, activationId: activation.activationId});
    this.#append(gate, 'retry', at);
    return Object.freeze({
      decision: 'resent',
      activationId: activation.activationId,
      unit: activation.unit,
      grant: activation.grant,
      note: '重发不等于换机；设备身份未变。',
    });
  }

  /**
   * 现场核验并登记原机已退出（例如确认已断电但回执没传到）。
   * 这是现场声明，不是设备回执，因此必须由在岗监护员提交并留下依据；
   * 只有完成这一步，备用机才可能领到同一次准备的危险模式许可。
   */
  declareUnitExit(session, {gateId, activationId, at, basis} = {}) {
    const actor = this.authenticate(session);
    const gate = this.#requireGate(gateId);
    if (!actor.kinds.includes('guard') || actor.person !== gate.guardPerson) {
      throw new DomainError('not_guard', '只有本次在岗监护员能登记原机退出', {status: 403});
    }
    if (basis !== 'onsite_verified_off' && basis !== 'unit_unusable') {
      fail('invalid_input', '必须写明现场核验依据');
    }
    assertInt(at, 'at');
    const activation = this.#activations.get(assertId(activationId, 'activationId'));
    if (!activation || activation.gateId !== gate.gateId) {
      throw new DomainError('unknown_activation', '指定的许可不属于本次准备', {status: 404});
    }
    if (activation.status === 'accepted') {
      throw new DomainError('device_still_live', '设备已确认接收许可，不能声明退出', {status: 409});
    }
    if (CLOSED_STATUSES.has(activation.status)) {
      throw new DomainError('activation_closed', '该许可已经关闭', {status: 409});
    }
    if (this.#guardHasLeft(actor.person, at)) {
      throw new DomainError('guard_absent', '监护员已离场，不能做现场声明', {status: 403});
    }
    activation.status = basis === 'onsite_verified_off' ? 'exited' : 'abandoned';
    activation.exitedAt = at;
    activation.exitBasis = basis;
    activation.declaredBy = actor.person;
    if (gate.activationId === activation.activationId) gate.activationId = null;
    if (gate.startUnit === activation.unit) gate.startUnit = null;
    gate.history.push({type: 'unit_exit', at, activationId: activation.activationId, basis});
    this.#append(gate, 'unit_exit', at);
    return Object.freeze({
      activationId: activation.activationId,
      unit: activation.unit,
      status: activation.status,
      basis,
      declaredBy: actor.person,
      note: '现场声明不是设备回执；设备真实状态仍需回执或核验。',
    });
  }

  // ---------------------------------------------------------------- 设备回执

  /** 设备签名回执。只能声明收到哪份许可、已断电、或没观察到请求。 */
  deviceReport(envelope) {
    // payload 未验签前只是字节；先按声明找到登记的密钥，再验证签名。
    const claims = decodeEnvelope(envelope);
    const unit = this.#units.units.get(claims.unit);
    if (!unit) throw new DomainError('unknown_unit', '回执来自未登记的设备', {status: 404});
    if (unit.reader !== claims.iss) {
      throw new DomainError('wrong_reader', '回执来源与设备登记不一致', {status: 403});
    }
    const key = this.#devices.get(unit.unitId);
    if (!key) throw new DomainError('device_key_missing', '设备未登记联调公钥', {status: 409});
    const value = openSigned(key, envelope, {issuer: unit.reader});
    return this.#absorbReceipt(value, envelope);
  }

  /**
   * 联调资料里的"来源 + payload + signature"回执。
   * 用资料自带的 trust 公钥验签，且只有登记过该来源的设备才能认领。
   */
  deviceReportFromProof(entry, {trust, expectReader} = {}) {
    if (entry === null || typeof entry !== 'object') fail('invalid_input', '回执必须是对象');
    const {issuer} = entry;
    if (expectReader !== undefined && issuer !== expectReader) {
      throw new DomainError('wrong_reader', '回执来源与请求指定的来源不一致', {status: 403});
    }
    const pem = trust?.[issuer];
    if (!pem) throw new DomainError('unknown_reader', '没有该来源的验签材料', {status: 404});
    // 先验签，再采信任何字段；未签名的 payload 只是字节。
    const value = openSigned(createPublicKey(pem), entry, {issuer});
    const unit = this.#units.units.get(value.unit);
    if (!unit) throw new DomainError('unknown_unit', '回执来自未登记的设备', {status: 404});
    if (unit.reader !== value.iss) {
      throw new DomainError('wrong_reader', '回执来源与设备登记不一致', {status: 403});
    }
    if (unit.publicKey && fingerprint(unit.publicKey) !== fingerprint(pem)) {
      throw new DomainError('device_identity_mismatch', '回执公钥与设备登记身份不一致', {status: 403});
    }
    return this.#absorbReceipt(value, entry);
  }

  #absorbReceipt(claims, envelope) {
    if (!RECEIPT_KINDS.has(claims.kind)) fail('invalid_proof', '未知的设备回执类型', {status: 400});
    const unitId = assertId(claims.unit, 'unit');
    const intentId = this.#assertIntent(claims.intent);
    assertInt(claims.at, 'at');
    const stage = this.#receiptStage(claims.stage);
    if (claims.course !== undefined && claims.course !== this.#roles.course) {
      throw new DomainError('wrong_course', '设备报告的当前课程与本次课程不一致', {status: 409});
    }
    if (claims.wiring !== undefined && !WIRING_STATES.has(claims.wiring)) {
      fail('invalid_proof', '设备报告的接线状态不合法', {status: 400});
    }
    const receipt = Object.freeze({
      kind: claims.kind,
      unit: unitId,
      intent: intentId,
      at: claims.at,
      reader: claims.iss,
      stage,
      envelope,
    });

    const candidates = [...this.#activations.values()]
      .filter((item) => item.unit === unitId && item.intent === intentId);
    const target = claims.activationId !== undefined
      ? candidates.find((item) => item.activationId === claims.activationId)
      : candidates.find((item) => ACTIVE_STATUSES.has(item.status));
    if (claims.activationId !== undefined && !target) {
      throw new DomainError('unknown_activation', '回执指向的许可不存在或不属于该设备', {status: 404});
    }
    const entry = Object.freeze({...receipt, activationId: target?.activationId ?? null});

    if (claims.kind === 'device_accepted') {
      if (!target) throw new DomainError('unexpected_accept', '设备声称收到了不存在的许可', {status: 409});
      if (target.status === 'accepted') {
        throw new DomainError('duplicate_accept', '同一许可已被确认', {status: 409});
      }
      if (target.status !== 'unacknowledged') {
        throw new DomainError('late_accept', '设备确认晚于许可关闭', {
          status: 409, state: target.status,
        });
      }
      target.status = 'accepted';
      target.acceptedAt = claims.at;
      if (stage !== null) target.stage = stage;
      this.#receipts.push(entry);
      const gate = this.#gates.get(target.gateId);
      gate?.history.push({type: 'device_accepted', at: claims.at, activationId: target.activationId});
      this.#append(gate, 'device_accepted', claims.at);
      return Object.freeze({
        kind: 'device_accepted', activationId: target.activationId, unit: unitId, status: target.status,
        at: claims.at,
      });
    }

    if (claims.kind === 'powered_off') {
      const gate = target ? this.#gates.get(target.gateId) : null;
      if (target && target.status === 'exited' && target.stoppedAt !== null) {
        throw new DomainError('duplicate_power_off', '同一许可的断电回执已记录', {status: 409});
      }
      if (target) {
        target.status = 'exited';
        target.stoppedAt = claims.at;
        if (stage !== null) target.stage = stage;
      }
      if (gate) {
        if (gate.state !== GATE_STATE.CLOSED) gate.state = GATE_STATE.STOPPED;
        if (gate.startUnit === unitId) gate.startUnit = null;
        gate.history.push({type: 'powered_off', at: claims.at, activationId: target.activationId});
      }
      this.#receipts.push(entry);
      this.#append(gate, 'powered_off', claims.at);
      return Object.freeze({
        kind: 'powered_off',
        activationId: target?.activationId ?? null,
        unit: unitId,
        status: target ? target.status : 'archived',
        at: claims.at,
      });
    }

    // not_observed：设备没有看到请求。它既不是停机成功，也不是可启用证明。
    if (target && target.status === 'unacknowledged') {
      target.lastMissedAt = claims.at;
    }
    this.#receipts.push(entry);
    const gate = target ? this.#gates.get(target.gateId) : null;
    gate?.history.push({type: 'not_observed', at: claims.at, activationId: target?.activationId ?? null});
    this.#append(gate, 'not_observed', claims.at);
    return Object.freeze({
      kind: 'not_observed',
      activationId: target?.activationId ?? null,
      unit: unitId,
      status: 'unconfirmed',
      at: claims.at,
      note: '设备没有观察到请求；不能据此认定已停机或已启用。',
    });
  }

  #receiptStage(stage) {
    if (stage === undefined || stage === null || stage === 'unknown' || stage === 'unreported') return null;
    if (!Number.isSafeInteger(stage) || stage < 0) fail('invalid_proof', '回执阶段编号不合法');
    return stage;
  }

  // ---------------------------------------------------------------- 停机

  /**
   * 危险步骤暂停。两种方式：
   *   offline_self_stop —— 设备按本地规则自主完成，不依赖网关连通；
   *   gateway_request  —— 网关请求设备停机，必须等设备签名回执才算完成。
   * 未收到回执前一律不报告为已停机。
   */
  requestStop(session, {gateId, at, mode = 'gateway_request', stage} = {}) {
    const actor = this.authenticate(session);
    const gate = this.#requireGate(gateId);
    if (gate.guardPerson !== actor.person) {
      throw new DomainError('not_guard', '停机必须由本次在岗的监护员发起', {status: 403});
    }
    if (mode !== 'gateway_request' && mode !== 'offline_self_stop') {
      fail('invalid_input', '未知的停机方式');
    }
    assertInt(at, 'at');
    if (this.#guardHasLeft(actor.person, at)) {
      throw new DomainError('guard_absent', '监护员已离场，应走离线自停', {status: 403});
    }
    const stopId = shortId('stop');
    const stop = {
      stopId,
      gateId: gate.gateId,
      guard: actor.person,
      mode,
      requestedAt: at,
      stage: this.#receiptStage(stage),
      state: mode === 'offline_self_stop' ? 'device_responsibility' : 'requested',
      receipt: null,
      activationId: null,
      unit: null,
    };
    this.#stops.set(stopId, stop);
    gate.stopGateId = stopId;
    const activation = gate.activationId ? this.#activations.get(gate.activationId) : null;
    if (activation) {
      if (activation.status === 'accepted') activation.status = 'stopping';
      activation.stopRequestedAt = at;
    }
    if (gate.state !== GATE_STATE.CLOSED) gate.state = GATE_STATE.STOPPING;
    gate.history.push({type: 'stop', at, stopId, mode});
    this.#append(gate, 'stop', at);
    return Object.freeze({
      stopId,
      gateId: gate.gateId,
      mode,
      state: stop.state,
      completed: false,
      note: mode === 'offline_self_stop'
        ? '离线停机由设备自行完成，网关只等回执，不依赖网络。'
        : '已请求设备停机，等设备签名回执；收到前不是已停机。',
    });
  }

  /** 后补的停机回执：按 stopId + activationId 关联到具体一次启用。 */
  stopReceipt(session, {stopId, envelope} = {}) {
    const actor = this.authenticate(session);
    const stop = this.#stops.get(assertId(stopId, 'stopId'));
    if (!stop) throw new DomainError('unknown_stop', '找不到这次停机请求', {status: 404});
    const gate = this.#gates.get(stop.gateId);
    // 回执是设备签名的证据，不是谁的批准；发起停机的人或当前在岗人都能转交。
    if (gate.guardPerson !== actor.person && stop.guard !== actor.person) {
      throw new DomainError('not_guard', '只有本次准备的在岗监护员或停机发起人能提交停机回执', {status: 403});
    }
    if (stop.state === 'confirmed_off') {
      throw new DomainError('duplicate_stop_receipt', '这次停机已有回执', {status: 409});
    }
    const value = this.deviceReport(envelope);
    if (value.kind !== 'powered_off') {
      throw new DomainError('wrong_receipt', '停机只接受设备已断电的回执', {status: 400});
    }
    stop.receipt = Object.freeze({kind: value.kind, activationId: value.activationId, at: value.at});
    stop.state = 'confirmed_off';
    stop.activationId = value.activationId ?? null;
    const activation = [...this.#activations.values()]
      .find((item) => item.activationId === value.activationId && item.gateId === gate.gateId);
    if (activation) {
      activation.stopId = stop.stopId;
      stop.unit = activation.unit;
    }
    gate.history.push({type: 'stop_receipt', at: value.at, stopId});
    this.#append(gate, 'stop_receipt', value.at);
    return Object.freeze({
      stopId,
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      state: stop.state,
      activationId: stop.activationId,
      unit: stop.unit,
      completed: true,
    });
  }

  // ---------------------------------------------------------------- 换机

  /**
   * 设备第一次没回复后，现场在"短窗口继续用原机"与"换同型号备用机"之间选。
   * 换机必须重新核对备用机身份与监护员设备资格；
   * 且只有原机的许可已明确关闭时，备用机才能领到同一次准备的危险模式许可。
   * 超时本身永远不足以把同一课程开在两台设备上。
   */
  replaceUnit(session, {gateId, unit, at, reason, previousActivationId} = {}) {
    const actor = this.authenticate(session);
    const gate = this.#requireGate(gateId);
    if (actor.person !== gate.person && actor.person !== gate.guardPerson) {
      throw new DomainError('not_party', '只有本次准备的讲解员或在岗监护员能换机', {status: 403});
    }
    if (![GATE_STATE.GUARDED, GATE_STATE.HANDOVER].includes(gate.state)) {
      throw new DomainError('guard_not_present', '换机前必须有在岗监护确认', {status: 409});
    }
    const unitId = assertId(unit, 'unit');
    const record = this.#units.units.get(unitId);
    if (!record) throw new DomainError('unknown_unit', '备用机未登记', {status: 404});
    if (record.site !== this.#roles.site) {
      throw new DomainError('wrong_site', '备用机不属于本馆点', {status: 403});
    }
    if (!this.#devices.has(unitId)) {
      throw new DomainError('device_key_missing', '备用机尚未登记自己的联调身份', {status: 409});
    }
    assertInt(at, 'at');
    if (reason !== undefined && reason !== 'no_reply' && reason !== 'unusable') {
      fail('invalid_input', '换机原因只能是设备无回复或设备不可用');
    }
    if (gate.revokedAt) {
      throw new DomainError('license_revoked', '监护员离场后不能换机启用', {
        status: 409, desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    if (this.#guardHasLeft(gate.guardPerson, at)) {
      throw new DomainError('guard_absent', '监护员已离场，不能批准换机', {
        status: 409, desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    if (gate.handoverAt && !gate.stageKnown) {
      throw new DomainError('stage_unknown', '接替者必须先确认设备停在哪个阶段，才能决定换机与后续步骤', {
        status: 409, desk: DESK_STATUS.ONSITE_VERIFICATION,
      });
    }
    for (const other of this.#activations.values()) {
      if (other.gateId === gate.gateId) continue;
      if (other.unit === unitId && ACTIVE_STATUSES.has(other.status) && this.#isHazardous(other, gate)) {
        throw new DomainError('unit_busy', '备用机仍在另一课程的危险模式中', {
          status: 409, activationId: other.activationId,
        });
      }
    }
    const prior = [...this.#activations.values()]
      .filter((item) => item.gateId === gate.gateId)
      .sort((a, b) => b.issuedAt - a.issuedAt)[0] ?? null;
    const previous = this.#liveActivationFor(gate, previousActivationId);
    const replacesId = previousActivationId ?? previous?.activationId ?? prior?.activationId ?? null;
    if (previous && previous.unit === unitId) {
      throw new DomainError('same_unit', '备用机编号与原机相同', {status: 409});
    }
    const guardRole = this.#guardRoleFor(gate.guardPerson, unitId);
    if (previous) {
      if (previous.status === 'accepted') {
        throw new DomainError('device_still_live', '原机已确认接收许可，不能把同一次准备切到另一台设备', {
          status: 409, unit: previous.unit, activationId: previous.activationId,
        });
      }
      if (previous.status === 'stopping') {
        throw new DomainError('previous_unit_stopping', '原机正在停机，等回执或现场声明退出后再换机', {
          status: 409, activationId: previous.activationId, desk: DESK_STATUS.STOPPING,
        });
      }
      // unacknowledged：原机可能已动作，仅仅超时不算退出。
      throw new DomainError(
        'previous_unit_not_exited',
        '原机尚未确认退出，不能把同一课程的危险模式开到备用机',
        {
          status: 409,
          unit: previous.unit,
          activationId: previous.activationId,
          desk: DESK_STATUS.DEVICE_UNCONFIRMED,
          next: '先由设备回执或现场声明原机已退出',
        },
      );
    }
    const activationId = shortId('act');
    const mode = gate.handoverAt ? 'handover' : 'guarded';
    const intentId = `swap-${activationId.slice(-12)}`;
    const claims = {
      typ: 'lab.activation.grant',
      iss: 'gateway',
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      activationId,
      course: gate.course,
      site: gate.site,
      unit: unitId,
      intent: intentId,
      mode,
      actor: actor.person,
      presenter: gate.person,
      guard: gate.guardPerson,
      issuedAt: at,
      expiresAt: at + DEFAULT_GRANT_TTL_MS,
      replaces: replacesId,
    };
    const activation = {
      activationId,
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      unit: unitId,
      intent: intentId,
      mode,
      status: 'unacknowledged',
      requestedBy: claims.actor,
      presenter: gate.person,
      guard: gate.guardPerson,
      guardRoleId: guardRole.roleId,
      issuedAt: at,
      retryUntil: at,
      supersededBy: null,
      acceptedAt: null,
      stoppedAt: null,
      stage: gate.observedStage,
      replaces: replacesId,
      grant: grantEnvelope(this.#gatewayKey, claims),
    };
    this.#activations.set(activationId, activation);
    gate.startUnit = unitId;
    gate.activationId = activationId;
    gate.history.push({type: 'replace_unit', at, unit: unitId, activationId, replaces: replacesId});
    this.#append(gate, 'replace_unit', at);
    return Object.freeze({
      decision: 'replaced',
      activationId,
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      unit: unitId,
      intent: intentId,
      previousActivationId: replacesId,
      grant: activation.grant,
      note: '备用机以新许可启用；原机已关闭，不再持有有效许可。',
    });
  }

  #liveActivationFor(gate, activationId) {
    if (activationId !== undefined) {
      const item = this.#activations.get(assertId(activationId, 'previousActivationId'));
      if (!item || item.gateId !== gate.gateId) {
        throw new DomainError('unknown_activation', '指定的原许可不属于本次准备', {status: 404});
      }
      return ACTIVE_STATUSES.has(item.status) ? item : null;
    }
    return [...this.#activations.values()]
      .filter((item) => item.gateId === gate.gateId && ACTIVE_STATUSES.has(item.status))
      .sort((a, b) => b.issuedAt - a.issuedAt)[0] ?? null;
  }

  // ---------------------------------------------------------------- 监护员离场与替换

  /**
   * 监护员离场。进行中的安全停机交给设备按离线规则完成，网关只等回执；
   * 后续危险步骤不得沿用离场者的许可。
   */
  guardLeave(session, {at} = {}) {
    const actor = this.authenticate(session);
    if (!actor.kinds.includes('guard')) {
      throw new DomainError('forbidden', '只有监护岗位人员能登记离场', {status: 403});
    }
    assertInt(at, 'at');
    this.#addPresence(actor.person, 'leave', at);
    const departures = [];
    for (const gate of this.#gates.values()) {
      if (gate.guardPerson !== actor.person) continue;
      if ([GATE_STATE.CLOSED, GATE_STATE.STOPPED].includes(gate.state)) continue;
      if (![GATE_STATE.GUARDED, GATE_STATE.GUARD_CONFIRMED, GATE_STATE.HANDOVER,
        GATE_STATE.STOPPING].includes(gate.state)) continue;
      const activation = gate.activationId ? this.#activations.get(gate.activationId) : null;
      if (activation && ACTIVE_STATUSES.has(activation.status)) {
        if (activation.status === 'accepted') activation.status = 'stopping';
        activation.offlineStopRequired = true;
        activation.stopRequestedAt ??= at;
      }
      gate.revokedAt = at;
      gate.guardLeftAt = at;
      if (activation && ACTIVE_STATUSES.has(activation.status)) {
        // 离场即触发离线自停，但网关不声称它已经完成：等设备自己的签名回执。
        const stopId = shortId('stop');
        this.#stops.set(stopId, {
          stopId,
          gateId: gate.gateId,
          guard: actor.person,
          mode: 'offline_self_stop',
          requestedAt: at,
          stage: null,
          state: 'device_responsibility',
          receipt: null,
          activationId: activation.activationId,
          unit: activation.unit,
          triggeredBy: 'guard_leave',
        });
        gate.stopGateId = stopId;
      }
      // 有在途停机时保持"停待确认"；没有在途动作时只撤销后续许可，
      // 不伪造一个已停机的状态。
      if (gate.state !== GATE_STATE.STOPPING && activation && ACTIVE_STATUSES.has(activation.status)) {
        gate.state = GATE_STATE.STOPPING;
      }
      departures.push({
        gateId: gate.gateId,
        activationId: activation?.activationId ?? null,
        unit: activation?.unit ?? null,
        stopState: activation && ACTIVE_STATUSES.has(activation.status)
          ? 'awaiting_offline_receipt'
          : 'not_started',
      });
      gate.history.push({type: 'guard_leave', at, activationId: activation?.activationId ?? null});
      this.#append(gate, 'guard_leave', at);
    }
    return Object.freeze({
      person: actor.person,
      at,
      gates: departures,
      note: departures.length === 0
        ? '没有进行中的监护责任。'
        : '进行中的危险步骤已转为设备离线自停；收到回执前不得视为已停机。',
    });
  }

  /** 现场核验设备所在阶段。接替者必须先知道阶段，再决定后续步骤。 */
  verifyStage(session, {gateId, stage, at, evidence} = {}) {
    const actor = this.authenticate(session);
    const gate = this.#requireGate(gateId);
    if (actor.person !== gate.guardPerson) {
      throw new DomainError('not_guard', '只有本次在岗监护员能核验设备阶段', {status: 403});
    }
    assertInt(at, 'at');
    assertInt(stage, 'stage', {min: 0, max: 1000});
    if (typeof evidence !== 'string' || evidence.length === 0) {
      fail('invalid_input', '必须写明现场核验依据');
    }
    gate.observedStage = stage;
    gate.stageKnown = true;
    gate.stageVerifiedAt = at;
    gate.stageEvidence = evidence;
    gate.history.push({type: 'stage_verified', at, stage, evidence});
    this.#append(gate, 'stage_verified', at);
    return Object.freeze({
      gateId: gate.gateId,
      stage,
      known: true,
      verifiedBy: actor.person,
      at,
    });
  }

  /**
   * 接替监护人。接替者本人及其设备资格成立时，不受原监护批准过的步骤限制；
   * 但必须先知道设备停在哪个阶段。未知阶段不会被显示成停机成功。
   */
  handover(session, {gateId, fromGuardSession, at} = {}) {
    this.authenticate(session);
    const gate = this.#requireGate(gateId);
    assertInt(at, 'at');
    if (!gate.guardPerson) {
      throw new DomainError('no_guard', '本次准备还没有在岗监护员', {status: 409});
    }
    const incoming = this.authenticate(fromGuardSession);
    if (!incoming.kinds.includes('guard')) {
      throw new DomainError('forbidden', '接替者必须具备监护资格', {status: 403});
    }
    if (incoming.person === gate.guardPerson) {
      throw new DomainError('same_guard', '接替者就是原监护员', {status: 409});
    }
    const role = this.#guardRoleFor(incoming.person, null);
    if (this.#guardHasLeft(incoming.person, at)) {
      throw new DomainError('guard_absent', '接替者当前不在场', {
        status: 409, desk: DESK_STATUS.WAITING_FOR_GUARD,
      });
    }
    if (!this.#guardHasLeft(gate.guardPerson, at)) {
      throw new DomainError('guard_present', '原监护员尚未离场，不需要接替', {status: 409});
    }
    const stage = this.#gateStage(gate);
    const previousGuard = gate.guardPerson;
    gate.guardPerson = incoming.person;
    gate.guardRoleId = role.roleId;
    gate.presentAt = at;
    gate.guardLeftAt = null;
    gate.revokedAt = null;
    gate.handoverAt = at;
    gate.history.push({
      type: 'handover', at, to: incoming.person, previousGuard, stage: stage.value,
    });
    // 新监护人从"已到场"重新开始，不继承原监护人批准过的启用。
    // 但设备停在哪个阶段是现场事实：回执/核验已知就保留，未知则保持未知。
    gate.activationId = null;
    gate.stopGateId = null;
    gate.state = GATE_STATE.HANDOVER;
    gate.stageKnown = stage.known;
    gate.observedStage = stage.known ? stage.value : null;
    gate.stageSource = stage.known ? stage.source : null;
    this.#append(gate, 'handover', at);
    return this.#gateView(gate, {stage});
  }

  #gateStage(gate) {
    // 现场核验过的阶段优先；它来自在岗人，不是从"超时"或旧许可猜的。
    if (gate.stageKnown) {
      return Object.freeze({
        value: gate.observedStage,
        known: true,
        source: gate.stageSource ?? 'onsite_verification',
        lastReceipt: null,
        stopped: gate.stageSource === 'device_receipt' && gate.observedStage !== null
          && this.#lastReceiptKind(gate) === 'powered_off',
      });
    }
    const recent = [...this.#receipts]
      .filter((item) => (gate.startUnit !== null && item.unit === gate.startUnit)
        || [...this.#activations.values()].some((act) => act.gateId === gate.gateId && act.unit === item.unit))
      .sort((a, b) => b.at - a.at)[0];
    const active = gate.activationId ? this.#activations.get(gate.activationId) : null;
    const fallbackStage = active?.stage ?? recent?.stage ?? null;
    if (fallbackStage === null) {
      return Object.freeze({
        value: null,
        known: false,
        note: '设备阶段未知：不能当成停机成功，需现场核验后再继续。',
      });
    }
    return Object.freeze({
      value: fallbackStage,
      known: true,
      source: recent ? 'device_receipt' : 'activation',
      lastReceipt: recent?.kind ?? null,
      stopped: recent?.kind === 'powered_off',
    });
  }

  #lastReceiptKind(gate) {
    const recent = [...this.#receipts]
      .filter((item) => [...this.#activations.values()]
        .some((act) => act.gateId === gate.gateId && act.unit === item.unit))
      .sort((a, b) => b.at - a.at)[0];
    return recent?.kind ?? null;
  }

  // ---------------------------------------------------------------- 查询

  /** 现场工作台：给出可启用 / 等另一位到场 / 需现场核验 / 已阻止等结果。 */
  deskView(session, {gateId, unit, at} = {}) {
    const actor = this.authenticate(session);
    const gate = this.#gates.get(assertId(gateId, 'gateId'));
    if (!gate) throw new DomainError('unknown_gate', '找不到这次准备', {status: 404});
    const unitId = unit === undefined ? gate.startUnit : assertId(unit, 'unit');
    // 未显式给时刻时，以这次准备最近一次现场动作为"现在"。
    const now = at ?? this.#gateClock(gate);

    if (gate.supersededBy) return this.#desk(gate, unitId, DESK_STATUS.CLOSED, ['superseded'], actor);
    if (gate.state === GATE_STATE.CLOSED) return this.#desk(gate, unitId, DESK_STATUS.CLOSED, ['closed'], actor);
    if (gate.state === GATE_STATE.PREPARED) {
      const reasons = ['guard_not_present'];
      if (actor.person === gate.person) reasons.push('ask_guard_to_check_in');
      return this.#desk(gate, unitId, DESK_STATUS.WAITING_FOR_GUARD, reasons, actor);
    }
    if (gate.state === GATE_STATE.STOPPING) {
      const stop = gate.stopGateId ? this.#stops.get(gate.stopGateId) : null;
      if (stop?.state === 'confirmed_off') {
        return this.#desk(gate, unitId, DESK_STATUS.STOPPED, ['stopped'], actor);
      }
      // 离线自停期间网关不通也不假装完成：只能显示"停待确认"。
      const reasons = gate.revokedAt ? ['guard_left', 'stop_unconfirmed'] : ['stop_unconfirmed'];
      return this.#desk(gate, unitId, DESK_STATUS.STOPPING, reasons, actor, {
        stopId: stop?.stopId ?? null,
      });
    }
    if (gate.handoverAt && !gate.stageKnown) {
      return this.#desk(gate, unitId, DESK_STATUS.ONSITE_VERIFICATION, ['stage_unknown'], actor, {
        stage: this.#gateStage(gate),
      });
    }
    if (gate.revokedAt) {
      return this.#desk(gate, unitId, DESK_STATUS.WAITING_FOR_GUARD, ['guard_left'], actor);
    }
    if (gate.state === GATE_STATE.STOPPED) {
      if (gate.handoverAt && gate.stageKnown) {
        return this.#desk(gate, unitId, DESK_STATUS.ACTIVATABLE, ['stage_verified'], actor);
      }
      return this.#desk(gate, unitId, DESK_STATUS.STOPPED, ['stopped'], actor);
    }
    if (!unitId) {
      return this.#desk(gate, unitId, DESK_STATUS.ONSITE_VERIFICATION, ['no_unit_selected'], actor);
    }
    const record = this.#units.units.get(unitId);
    if (!record) return this.#desk(gate, unitId, DESK_STATUS.BLOCKED, ['unknown_unit'], actor);
    if (!this.#devices.has(unitId)) {
      return this.#desk(gate, unitId, DESK_STATUS.ONSITE_VERIFICATION, ['device_identity_unregistered'], actor);
    }
    try {
      this.#guardRoleFor(gate.guardPerson, unitId);
    } catch {
      return this.#desk(gate, unitId, DESK_STATUS.ONSITE_VERIFICATION, ['guard_scope_mismatch'], actor);
    }
    const activation = gate.activationId ? this.#activations.get(gate.activationId) : null;
    if (activation) {
      if (activation.status === 'accepted') {
        return this.#desk(gate, unitId, DESK_STATUS.ACTIVE, ['device_accepted'], actor, {
          activationId: activation.activationId, stage: activation.stage ?? null,
        });
      }
      if (activation.status === 'unacknowledged') {
        return this.#desk(gate, unitId, DESK_STATUS.DEVICE_UNCONFIRMED, ['device_not_acknowledged'], actor, {
          activationId: activation.activationId, retryUntil: activation.retryUntil,
        });
      }
      if (activation.status === 'stopping') {
        return this.#desk(gate, unitId, DESK_STATUS.STOPPING, ['device_stopping'], actor, {
          activationId: activation.activationId,
        });
      }
    }
    if (this.#guardHasLeft(gate.guardPerson, now)) {
      return this.#desk(gate, unitId, DESK_STATUS.WAITING_FOR_GUARD, ['guard_left'], actor);
    }
    if (gate.handoverAt && gate.stageKnown && gate.observedStage !== null) {
      // 新班次只拿到"阶段已知"，是否继续由当事人决定，不是沿用了旧步骤。
      return this.#desk(gate, unitId, DESK_STATUS.ACTIVATABLE, ['stage_verified'], actor, {
        stage: gate.observedStage,
      });
    }
    return this.#desk(gate, unitId, DESK_STATUS.ACTIVATABLE, ['ready'], actor);
  }

  #desk(gate, unitId, status, reasons, actor, extra = {}) {
    return Object.freeze({
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      course: gate.course,
      site: gate.site,
      mode: gate.kind,
      unit: unitId ?? null,
      state: gate.state,
      status,
      reasons: Object.freeze(sortById(reasons)),
      forPerson: actor.person,
      presenter: gate.person,
      guard: gate.guardPerson,
      ...extra,
    });
  }

  /** 主管审计：已完成的现场确认各由谁担任，对应哪次准备与设备。 */
  audit({course, from, to} = {}) {
    const rows = [];
    for (const gate of this.#gates.values()) {
      if (course !== undefined && gate.course !== course) continue;
      const openedAt = gate.openedAt ?? gate.at ?? null;
      if (from !== undefined && (openedAt ?? 0) < from) continue;
      if (to !== undefined && (openedAt ?? 0) > to) continue;
      rows.push(Object.freeze({
        gateId: gate.gateId,
        prepareId: gate.prepareId,
        course: gate.course,
        site: gate.site,
        kind: gate.kind,
        state: gate.state,
        presenter: gate.person,
        presenterRoleId: gate.roleId,
        guard: gate.guardPerson ?? null,
        guardRoleId: gate.guardRoleId ?? null,
        guardConfirmedAt: gate.presentAt ?? null,
        openedAt,
        confirmed: gate.presentAt !== null,
        startUnit: gate.startUnit ?? null,
        stopGateId: gate.stopGateId ?? null,
        guardLeftAt: gate.guardLeftAt ?? null,
        handovers: gate.history.filter((item) => item.type === 'handover').length,
      }));
    }
    rows.sort((a, b) => (a.openedAt ?? 0) - (b.openedAt ?? 0) || (a.gateId < b.gateId ? -1 : 1));
    return Object.freeze(rows);
  }

  /** 停机回执追溯：后补的回执也能说明属于哪一次启用、哪台设备。 */
  stopReceipts({unit, activationId} = {}) {
    const rows = [];
    for (const stop of this.#stops.values()) {
      const gate = this.#gates.get(stop.gateId);
      const activation = stop.activationId ? this.#activations.get(stop.activationId) : null;
      const rowUnit = stop.unit ?? activation?.unit ?? null;
      if (unit !== undefined && rowUnit !== unit) continue;
      if (activationId !== undefined && stop.activationId !== activationId) continue;
      rows.push(Object.freeze({
        stopId: stop.stopId,
        gateId: stop.gateId,
        prepareId: gate?.prepareId ?? null,
        activationId: stop.activationId ?? null,
        unit: rowUnit,
        guard: stop.guard,
        mode: stop.mode,
        requestedAt: stop.requestedAt,
        state: stop.state,
        completed: stop.state === 'confirmed_off',
        receipt: stop.receipt,
      }));
    }
    rows.sort((a, b) => a.requestedAt - b.requestedAt || (a.stopId < b.stopId ? -1 : 1));
    return Object.freeze(rows);
  }

  /** 所有设备回执的追溯视图；not_observed 永远显示为未确认。 */
  receipts({unit} = {}) {
    return Object.freeze(this.#receipts
      .filter((item) => unit === undefined || item.unit === unit)
      .map((item) => Object.freeze({...item})));
  }

  // ---------------------------------------------------------------- 账本

  #append(gate, type, at) {
    const record = gate === null
      ? {type, at: at ?? null, gateId: null, prepareId: null}
      : {
        type,
        at: at ?? gate.at ?? null,
        gateId: gate.gateId,
        prepareId: gate.prepareId,
        state: gate.state,
        presenter: gate.person ?? null,
        guard: gate.guardPerson ?? null,
        unit: gate.startUnit ?? null,
        activationId: gate.activationId ?? null,
        stopGateId: gate.stopGateId ?? null,
      };
    this.#ledger.append(type, record);
  }

  /** 账本快照，供主管导出与离线核对（只读，不改变任何资格判断）。 */
  snapshot() {
    return Object.freeze({
      seq: this.#ledger.seq,
      gates: [...this.#gates.values()].map((gate) => this.#gateView(gate)),
      activations: [...this.#activations.values()].map((item) => Object.freeze({
        activationId: item.activationId,
        gateId: item.gateId,
        unit: item.unit,
        intent: item.intent,
        mode: item.mode,
        status: item.status,
        acceptedAt: item.acceptedAt,
        stoppedAt: item.stoppedAt,
        supersededBy: item.supersededBy,
      })),
      stops: this.stopReceipts(),
      receipts: this.receipts(),
      entries: this.#ledger.entries,
    });
  }

  #gateView(gate, {stage} = {}) {
    return Object.freeze({
      gateId: gate.gateId,
      prepareId: gate.prepareId,
      kind: gate.kind,
      course: gate.course,
      site: gate.site,
      unit: gate.startUnit ?? null,
      state: gate.state,
      presenter: gate.person,
      guard: gate.guardPerson ?? null,
      guardConfirmedAt: gate.presentAt ?? null,
      openedAt: gate.openedAt ?? gate.at ?? null,
      activationId: gate.activationId ?? null,
      stopGateId: gate.stopGateId ?? null,
      stageKnown: gate.stageKnown,
      supersededBy: gate.supersededBy ?? null,
      ...(stage === undefined ? {} : {stage}),
    });
  }

  #gateClock(gate) {
    let latest = gate.openedAt ?? gate.at ?? 0;
    for (const item of gate.history) {
      if (Number.isSafeInteger(item.at) && item.at > latest) latest = item.at;
    }
    return latest;
  }

  #requireGate(gateId) {
    const gate = this.#gates.get(assertId(gateId, 'gateId'));
    if (!gate) throw new DomainError('unknown_gate', '找不到这次准备', {status: 404});
    return gate;
  }

  #addPresence(person, kind, at) {
    assertId(person, 'person');
    if (kind !== 'arrive' && kind !== 'leave') fail('invalid_input', '在场事件类型不合法');
    assertInt(at, 'at');
    const list = this.#presence.get(person) ?? [];
    list.push({person, kind, at});
    this.#presence.set(person, list);
  }

  #guardHasLeft(person, at) {
    if (!person) return false;
    const last = presenceAt(this.#presence.get(person) ?? [], at);
    return last === null;
  }
}

