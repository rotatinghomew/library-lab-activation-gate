import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey} from 'node:crypto';
import {Gateway} from '../src/gateway.mjs';
import {rolesFromTraining, unitsFromFixture} from '../src/fixtures.mjs';
import {generateSigningKeypair, fingerprint} from '../src/signing.mjs';
import {guardedGate, fixtures, DESK_STATUS} from '../support/scene.mjs';

/**
 * 这些用例直接使用仓库里的 equipment-proofs.json：
 * 设备身份就是资料里登记的 desk-main / desk-spare 公钥，回执也是资料里原有的签名。
 * 目的是验证对"设备实际接受了哪份许可"的处理，而不是重签一份自己的回执。
 */
function gatewayWithFixtureDevices() {
  const gateway = new Gateway({
    training: fixtures.training,
    roles: rolesFromTraining(fixtures.training),
    units: unitsFromFixture(fixtures.units),
    gatewayKey: generateSigningKeypair(),
  });
  const liao = gateway.login('liao');
  gateway.registerDevice(liao.session, {
    unit: 'volta-1', publicKey: fixtures.proofs.trust['desk-main'],
  });
  gateway.registerDevice(liao.session, {
    unit: 'volta-2', publicKey: fixtures.proofs.trust['desk-spare'],
  });
  return {gateway, liao};
}

const byKind = (kind) => fixtures.proofs.entries.find((entry) => {
  const claims = JSON.parse(Buffer.from(entry.payload, 'base64url').toString('utf8'));
  return claims.kind === kind;
});

test('资料里的回执按来源与设备身份逐份认领', async () => {
  const {gateway, liao} = gatewayWithFixtureDevices();
  const zhu = gateway.login('zhu');
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 30});
  const accepted = byKind('device_accepted');
  const result = gateway.deviceReportFromProof(accepted, {trust: fixtures.proofs.trust, expectReader: 'desk-main'});
  assert.equal(result.kind, 'device_accepted');
  assert.equal(result.unit, 'volta-1');

  const missed = byKind('not_observed');
  const missedResult = gateway.deviceReportFromProof(missed, {
    trust: fixtures.proofs.trust, expectReader: 'desk-spare',
  });
  assert.equal(missedResult.kind, 'not_observed');
  assert.equal(missedResult.status, 'unconfirmed');
  assert.equal(missedResult.activationId, null, '没观察到请求不关联任何有效许可');

  // 来源与请求指定的来源不一致：拒绝。
  assert.throws(
    () => gateway.deviceReportFromProof(accepted, {trust: fixtures.proofs.trust, expectReader: 'desk-spare'}),
    (error) => error.code === 'wrong_reader',
  );
});

test('资料里 desk-main 的 device_accepted 与后补 powered_off 属于同一次启用', async () => {
  const {gateway, liao} = gatewayWithFixtureDevices();
  const zhu = gateway.login('zhu');
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 30});

  const accepted = gateway.deviceReportFromProof(byKind('device_accepted'), {trust: fixtures.proofs.trust});
  assert.equal(accepted.activationId, act.activationId);
  assert.equal(gateway.deskView(liao.session, {gateId: gate.gateId}).status, DESK_STATUS.ACTIVE);

  const off = gateway.deviceReportFromProof(byKind('powered_off'), {trust: fixtures.proofs.trust});
  assert.equal(off.activationId, act.activationId);
  assert.equal(off.status, 'exited');
  const view = gateway.deskView(liao.session, {gateId: gate.gateId});
  assert.equal(view.status, DESK_STATUS.STOPPED, '回执是已断电，不是可启用');
  const history = gateway.receipts({unit: 'volta-1'}).map((item) => item.activationId);
  assert.deepEqual(history, [act.activationId, act.activationId]);
});

test('资料里 desk-spare 的 not_observed 不会被显示成停机成功', async () => {
  const {gateway, liao} = gatewayWithFixtureDevices();
  const zhu = gateway.login('zhu');
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-2', intent: 'power-2', at: 30});
  gateway.deviceReportFromProof(byKind('not_observed'), {trust: fixtures.proofs.trust});

  const view = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-2'});
  assert.equal(view.status, DESK_STATUS.DEVICE_UNCONFIRMED);
  assert.notEqual(view.status, DESK_STATUS.STOPPED);
  const stillUnaccepted = gateway.snapshot().activations
    .find((item) => item.activationId === act.activationId);
  assert.equal(stillUnaccepted.status, 'unacknowledged');
});

test('把 desk-main 的回执交给备用机登记时会被拒绝', async () => {
  const {gateway, liao} = gatewayWithFixtureDevices();
  // 用同一个网关，但把 volta-2 登记成 desk-main 的公钥后再提交 desk-spare 的回执。
  const swapped = new Gateway({
    training: fixtures.training,
    roles: rolesFromTraining(fixtures.training),
    units: unitsFromFixture(fixtures.units),
    gatewayKey: generateSigningKeypair(),
  });
  const session = swapped.login('liao').session;
  swapped.registerDevice(session, {unit: 'volta-2', publicKey: fixtures.proofs.trust['desk-main']});
  assert.throws(
    () => swapped.deviceReportFromProof(byKind('not_observed'), {trust: fixtures.proofs.trust}),
    (error) => error.code === 'wrong_reader' || error.code === 'device_identity_mismatch',
  );
  assert.equal(fingerprint(fixtures.proofs.trust['desk-main']).length, 16);
  assert.equal(createPublicKey(fixtures.proofs.trust['desk-spare']).asymmetricKeyType, 'ed25519');
  void gateway;
  void liao;
});
