import test from 'node:test';
import assert from 'node:assert/strict';
import {scene, guardedGate, DESK_STATUS} from '../support/scene.mjs';

test('设备第一次没回复：合规短窗口内可重发原机许可', async () => {
  const {gateway, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});

  const desk = gateway.deskView(liao.session, {gateId: gate.gateId});
  assert.equal(desk.status, DESK_STATUS.DEVICE_UNCONFIRMED);

  const resent = gateway.retryGrant(liao.session, {activationId: act.activationId, windowMs: 15, at: 24});
  assert.equal(resent.activationId, act.activationId, '重发不是新许可');
  assert.equal(resent.unit, 'volta-1');

  assert.throws(
    () => gateway.retryGrant(liao.session, {activationId: act.activationId, windowMs: 15, at: 40}),
    (error) => error.code === 'retry_window_closed',
  );
});

test('短窗口结束后不能靠重发把同一课程拖过交班', async () => {
  const {gateway, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  assert.throws(
    () => gateway.retryGrant(liao.session, {activationId: act.activationId, windowMs: 5, at: 30}),
    (error) => error.code === 'retry_window_closed',
  );
});

test('原机没回执且未明确退出时，备用机领不到同一次准备的危险模式许可', async () => {
  const {gateway, liao, zhu} = await scene();
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 30});

  // zhu 的资格覆盖 volta-2；仅凭"超时"仍然不行。
  assert.throws(
    () => gateway.replaceUnit(liao.session, {
      gateId: gate.gateId, unit: 'volta-2', at: 31, reason: 'no_reply',
    }),
    (error) => error.code === 'previous_unit_not_exited',
  );

  // 现场由在岗监护员核验原机已退出后，备用机才能以新许可启用。
  gateway.declareUnitExit(zhu.session, {
    gateId: gate.gateId, activationId: act.activationId, at: 31, basis: 'onsite_verified_off',
  });
  const desk = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-2'});
  assert.equal(desk.status, DESK_STATUS.ACTIVATABLE);

  const swapped = gateway.replaceUnit(liao.session, {
    gateId: gate.gateId, unit: 'volta-2', at: 32, reason: 'no_reply',
    previousActivationId: act.activationId,
  });
  assert.notEqual(swapped.activationId, act.activationId);
  assert.equal(swapped.unit, 'volta-2');
  const oldState = gateway.snapshot().activations.find((item) => item.activationId === act.activationId);
  assert.equal(oldState.status, 'exited');
});

test('原机已确认收到许可时，绝不能把同一次准备切到备用机', async () => {
  const {gateway, main, liao, zhu} = await scene();
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 30});
  gateway.deviceReport(main.receive(act.grant, {at: 30}));
  assert.throws(
    () => gateway.replaceUnit(liao.session, {
      gateId: gate.gateId, unit: 'volta-2', at: 31, reason: 'no_reply',
    }),
    (error) => error.code === 'device_still_live',
  );
});

test('换机要重新核对备用机身份与监护资格', async () => {
  const {gateway, liao, qi, main} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  main.setOffline();

  // qi 的监护资格只覆盖 volta-1，不能给 volta-2 发许可。
  gateway.declareUnitExit(qi.session, {
    gateId: gate.gateId, activationId: act.activationId, at: 22, basis: 'onsite_verified_off',
  });
  assert.throws(
    () => gateway.replaceUnit(liao.session, {
      gateId: gate.gateId, unit: 'volta-2', at: 23, reason: 'no_reply',
    }),
    (error) => error.code === 'guard_scope_mismatch',
  );
  const desk = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-2'});
  assert.equal(desk.status, DESK_STATUS.ONSITE_VERIFICATION);
});

test('备用机身份必须重新登记：未登记公钥的机器不能领许可', async () => {
  const {gateway, liao, zhu, main} = await scene({register: false});
  gateway.registerDevice(liao.session, {unit: 'volta-1', publicKey: main.publicPem});
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 30});
  gateway.deviceReport(main.receive(act.grant, {at: 30}));
  // volta-2 从未登记公钥，即使监护资格覆盖也不能启用。
  assert.throws(
    () => gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-2', intent: 'power-2', at: 31}),
    (error) => error.code === 'device_key_missing',
  );
});

test('同型号不等于同一台：拿原机回执冒充备用机不被接受', async () => {
  const {gateway, main, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  const receipt = main.receive(act.grant, {at: 22});
  const claims = JSON.parse(Buffer.from(receipt.payload, 'base64url').toString('utf8'));
  const forged = {
    payload: Buffer.from(JSON.stringify({...claims, unit: 'volta-2'}), 'utf8').toString('base64url'),
    signature: receipt.signature,
  };
  assert.throws(
    () => gateway.deviceReport(forged),
    (error) => error.code === 'wrong_reader' || error.code === 'bad_signature',
  );
});
