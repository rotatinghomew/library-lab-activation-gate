import {Gateway, DESK_STATUS, GATE_STATE} from '../src/gateway.mjs';
import {SimulatedDevice} from '../src/device.mjs';
import {rolesFromTraining, unitsFromFixture} from '../src/fixtures.mjs';
import {generateSigningKeypair} from '../src/signing.mjs';
import {readSource} from './sources.mjs';

export const fixtures = Object.freeze({
  training: await readSource('training'),
  units: await readSource('units'),
  proofs: await readSource('equipment-proofs'),
});

export const COURSE = fixtures.training.course;
export const SITE = fixtures.training.site;

/**
 * 搭一个完整现场：网关 + 两台同型号设备 + 三位当事人的登录会话。
 * 所有测试都从同一份联调资料出发，避免"测试里的资格"和资料各说各话。
 */
export async function scene({register = true, ledger} = {}) {
  const gateway = new Gateway({
    training: fixtures.training,
    roles: rolesFromTraining(fixtures.training),
    units: unitsFromFixture(fixtures.units),
    gatewayKey: generateSigningKeypair(),
    ledger,
  });
  const main = new SimulatedDevice({
    unit: 'volta-1',
    reader: 'desk-main',
    model: 'V01',
    site: SITE,
    course: COURSE,
    gatewayPublicPem: gateway.publicPem,
  });
  const spare = new SimulatedDevice({
    unit: 'volta-2',
    reader: 'desk-spare',
    model: 'V01',
    site: SITE,
    course: COURSE,
    gatewayPublicPem: gateway.publicPem,
  });
  const liao = gateway.login('liao');
  const qi = gateway.login('qi');
  const zhu = gateway.login('zhu');
  if (register) {
    gateway.registerDevice(liao.session, {unit: 'volta-1', publicKey: main.publicPem});
    gateway.registerDevice(liao.session, {unit: 'volta-2', publicKey: spare.publicPem});
  }
  return {gateway, main, spare, liao, qi, zhu};
}

/** 开启准备并让 qi 到场确认，得到一次可启用的准备。 */
export function guardedGate(gateway, {liao, qi, at = 20, nonce = 'nonce-0123456789abcdef'} = {}) {
  const gate = gateway.prepare(liao.session, {at, gateNonce: nonce});
  gateway.confirmGuard(liao.session, {gateId: gate.gateId, guardSession: qi.session, at});
  return gate;
}

export {DESK_STATUS, GATE_STATE};
