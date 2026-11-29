/**
 * 课程登记、设备登记与在场时间线的校验和规范化。
 *
 * 这一层只关心"登记本身是否讲得通"：课程、馆点、设备、人员身份。
 * 资格（role）、在岗（presence）、人在现场（check-in）属于不同事实，
 * 由网关分别比对，绝不互相替代。
 */

const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export class DomainError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'DomainError';
    this.code = code;
    this.details = details;
  }
}

export function fail(code, message, details) {
  throw new DomainError(code, message, details);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function assertObject(value, label) {
  if (!isPlainObject(value)) fail('invalid_input', `${label} 必须是对象`);
  return value;
}

export function assertId(value, label) {
  if (typeof value !== 'string' || !ID.test(value)) fail('invalid_input', `${label} 格式不合法`);
  return value;
}

export function assertInt(value, label, {min = 0, max = Number.MAX_SAFE_INTEGER} = {}) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    fail('invalid_input', `${label} 必须是 ${min}..${max} 的整数`);
  }
  return value;
}

function compareIds(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sortById(values) {
  return [...values].sort(compareIds);
}

function checkNoUnknownKeys(value, allowed, label) {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail('invalid_input', `${label} 含未知字段 ${key}`);
  }
}

const ROLES_KEYS = new Set(['kind', 'course', 'site', 'requiredModes', 'presenters', 'guards']);
const PRESENTER_KEYS = new Set(['roleId', 'person', 'site', 'substitution', 'courses']);
const GUARD_KEYS = new Set(['roleId', 'person', 'site', 'units']);

function checkStringArray(value, label, {allowEmpty = true} = {}) {
  if (!Array.isArray(value)) fail('invalid_roles', `${label} 必须是数组`);
  if (!allowEmpty && value.length === 0) fail('invalid_roles', `${label} 不能为空`);
  const out = value.map((item, index) => assertId(item, `${label}[${index}]`));
  return sortById(out);
}

/** 校验课程登记（training）并给出索引。讲解员可能挂靠别馆，但必须有课程临时顶班登记。 */
export function normalizeRoles(input) {
  assertObject(input, '课程登记');
  checkNoUnknownKeys(input, ROLES_KEYS, '课程登记');
  const course = assertId(input.course, 'course');
  const site = assertId(input.site, 'site');
  if (!Array.isArray(input.requiredModes) || input.requiredModes.length === 0) {
    fail('invalid_roles', 'requiredModes 不能为空');
  }
  const requiredModes = [];
  for (const mode of input.requiredModes) {
    if (mode !== 'prepare' && mode !== 'guarded') fail('invalid_roles', '未知的课程模式');
    if (!requiredModes.includes(mode)) requiredModes.push(mode);
  }
  if (!requiredModes.includes('prepare')) fail('invalid_roles', '课程必须要求准备确认');
  if (!Array.isArray(input.presenters) || !Array.isArray(input.guards)) {
    fail('invalid_roles', 'presenters 与 guards 必须是数组');
  }

  const presenters = new Map();
  for (const raw of input.presenters) {
    assertObject(raw, '讲解员资格');
    checkNoUnknownKeys(raw, PRESENTER_KEYS, '讲解员资格');
    const roleId = assertId(raw.roleId, 'roleId');
    if (presenters.has(roleId)) fail('invalid_roles', `重复的讲解员资格 ${roleId}`);
    const homeSite = assertId(raw.site, 'site');
    const substitution = raw.substitution ?? null;
    if (substitution !== null && substitution !== course) {
      fail('invalid_roles', `讲解员资格 ${roleId} 的顶班登记不覆盖本课程`);
    }
    if (homeSite !== site && substitution === null) {
      fail('invalid_roles', `讲解员资格 ${roleId} 未登记本课程的临时顶班`);
    }
    presenters.set(roleId, Object.freeze({
      roleId,
      person: assertId(raw.person, 'person'),
      site: homeSite,
      substitution,
      courses: checkStringArray(raw.courses ?? [course], 'courses'),
    }));
  }

  const guards = new Map();
  for (const raw of input.guards) {
    assertObject(raw, '监护资格');
    checkNoUnknownKeys(raw, GUARD_KEYS, '监护资格');
    const roleId = assertId(raw.roleId, 'roleId');
    if (guards.has(roleId)) fail('invalid_roles', `重复的监护资格 ${roleId}`);
    guards.set(roleId, Object.freeze({
      roleId,
      person: assertId(raw.person, 'person'),
      site: assertId(raw.site, 'site'),
      units: checkStringArray(raw.units, 'units', {allowEmpty: false}),
    }));
  }

  return Object.freeze({
    course,
    site,
    requiredModes: Object.freeze(requiredModes),
    presenters,
    guards,
  });
}

const UNIT_KEYS = new Set(['unitId', 'model', 'site', 'reader', 'publicKey', 'keyId']);

/** 校验设备登记。同型号不等于同一台设备：每台有自己的 unitId、回执来源和设备公钥。 */
export function normalizeUnits(input) {
  if (!Array.isArray(input)) fail('invalid_units', '设备登记必须是数组');
  if (input.length === 0) fail('invalid_units', '设备登记不能为空');
  const units = new Map();
  const readers = new Map();
  for (const raw of input) {
    assertObject(raw, '设备登记');
    checkNoUnknownKeys(raw, UNIT_KEYS, '设备登记');
    const unitId = assertId(raw.unitId, 'unitId');
    if (units.has(unitId)) fail('invalid_units', `重复的设备编号 ${unitId}`);
    const reader = assertId(raw.reader, 'reader');
    if (readers.has(reader)) fail('invalid_units', `回执来源 ${reader} 重复登记`);
    const publicKey = raw.publicKey ?? null;
    if (publicKey !== null && typeof publicKey !== 'string') {
      fail('invalid_units', `设备 ${unitId} 的公钥必须是 PEM 文本`);
    }
    const unit = Object.freeze({
      unitId,
      model: assertId(raw.model, 'model'),
      site: assertId(raw.site, 'site'),
      reader,
      publicKey,
      keyId: raw.keyId ?? null,
    });
    units.set(unitId, unit);
    readers.set(reader, unit);
  }
  return Object.freeze({
    units,
    readers,
    resolve: (reader) => {
      if (typeof reader !== 'string') return null;
      return readers.get(reader) ?? null;
    },
  });
}

export function comparePresence(a, b) {
  if (a.at !== b.at) return a.at - b.at;
  const rank = (event) => (event.kind === 'leave' ? 1 : 0);
  if (rank(a) !== rank(b)) return rank(a) - rank(b);
  return 0;
}

/**
 * 从在场事件流计算某人是否在"inclusive 时间点"仍在场，并给出最近一次在场区间。
 * 同一时刻既有到达也有离开时按"离开"优先：不允许利用同一拍的边界夹缝。
 */
export function presenceAt(events, at) {
  const ordered = [...events].sort(comparePresence);
  let state = null;
  for (const event of ordered) {
    if (event.at > at) break;
    if (event.kind === 'arrive') {
      state = {kind: 'arrive', at: event.at};
    } else {
      state = null;
    }
  }
  return state;
}
