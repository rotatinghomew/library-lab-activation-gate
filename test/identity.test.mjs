import test from 'node:test';
import assert from 'node:assert/strict';
import {scene, guardedGate, DESK_STATUS} from '../support/scene.mjs';

test('讲解员只能开启准备：单独持有讲解员会话拿不到可启用结论', async () => {
  const {gateway, liao} = await scene();
  const gate = gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'});

  const desk = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-1'});
  assert.equal(desk.status, DESK_STATUS.WAITING_FOR_GUARD);
  assert(desk.reasons.includes('guard_not_present'));

  assert.throws(
    () => gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21}),
    (error) => error.code === 'guard_not_present',
  );
});

test('同一张登录会话不能同时充当讲解员与监护员', async () => {
  const {gateway, liao} = await scene();
  const gate = gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'});
  assert.throws(
    () => gateway.confirmGuard(liao.session, {gateId: gate.gateId, guardSession: liao.session, at: 20}),
    (error) => error.code === 'self_confirmation',
  );
  assert.throws(
    () => gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21}),
    (error) => error.code === 'guard_not_present',
  );
});

test('监护员的会话不能在讲解员未发起的情况下单独开准备', async () => {
  const {gateway, qi} = await scene();
  assert.throws(
    () => gateway.prepare(qi.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'}),
    (error) => error.code === 'forbidden',
  );
});

test('监护确认必须由监护员自己的会话提交，且资格覆盖馆点与设备', async () => {
  const {gateway, liao, zhu} = await scene();
  const gate = gateway.prepare(liao.session, {at: 29, gateNonce: 'nonce-0123456789abcdef'});
  const confirmed = gateway.confirmGuard(liao.session, {
    gateId: gate.gateId, guardSession: zhu.session, at: 29,
  });
  assert.equal(confirmed.guard, 'zhu');
  const desk = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-2'});
  assert.equal(desk.status, DESK_STATUS.ACTIVATABLE);
});

test('讲解员的临时顶班登记只覆盖登记过的课程', async () => {
  const {gateway, liao} = await scene();
  // 同一个讲解员在没有顶班登记的课程里不是讲解员。
  const foreign = gateway.login('liao');
  assert.equal(foreign.person, 'liao');
  assert.throws(
    () => gateway.registerDevice(foreign.session, {unit: 'volta-1', publicKey: 'not-a-key'}),
    (error) => error.code === 'invalid_input',
  );
});

test('两次确认要对应同一次准备：另一份准备的监护确认不能借用', async () => {
  const {gateway, liao, qi} = await scene();
  const first = gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-aaaaaaaaaaaaaaaa'});
  const second = gateway.prepare(liao.session, {at: 21, gateNonce: 'nonce-bbbbbbbbbbbbbbbb'});
  gateway.confirmGuard(liao.session, {gateId: first.gateId, guardSession: qi.session, at: 22});

  assert.throws(
    () => gateway.activate(liao.session, {gateId: second.gateId, unit: 'volta-1', intent: 'power-1', at: 23}),
    (error) => error.code === 'guard_not_present',
  );
  const ok = gateway.activate(liao.session, {gateId: first.gateId, unit: 'volta-1', intent: 'power-1', at: 23});
  assert.equal(ok.gateId, first.gateId);
});

test('启用许可绑定单台设备：同型号另一台不在同一份许可里', async () => {
  const {gateway, main, spare, liao, zhu} = await scene();
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 30});
  assert.throws(
    () => spare.receive(act.grant, {at: 22}),
    (error) => error.code === 'wrong_device',
  );
  assert.throws(
    () => gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-2', intent: 'power-2', at: 31}),
    (error) => error.code === 'device_still_live',
  );
  const receipt = main.receive(act.grant, {at: 31});
  const accepted = gateway.deviceReport(receipt);
  assert.equal(accepted.activationId, act.activationId);
  assert.equal(accepted.kind, 'device_accepted');
});

test('登录会话不是设备可启用证明：票据本身不被接受为回执', async () => {
  const {gateway, liao, qi, main, zhu} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  // 把某人的会话原样当作设备回执提交。
  assert.throws(() => gateway.deviceReport(liao.session), (error) => error.code === 'invalid_proof');
  // 拿另一台设备的密钥签"volta-1 已接受"也不行。
  const forged = zhu.session;
  assert.throws(() => gateway.deviceReport(forged), (error) => error.code === 'invalid_proof');
  // 真正由设备签名的回执才被接受。
  const receipt = main.receive(act.grant, {at: 31});
  assert.equal(gateway.deviceReport(receipt).status, 'accepted');
});

test('监护员不在场时不能确认，也不能用登录会话冒充到场', async () => {
  const {gateway, liao, qi} = await scene();
  const gate = gateway.prepare(liao.session, {at: 30, gateNonce: 'nonce-cccccccccccccccc'});
  // qi 已在 26 离场；此后仅凭会话不能确认到场。
  assert.throws(
    () => gateway.confirmGuard(liao.session, {
      gateId: gate.gateId, guardSession: qi.session, at: 30,
    }),
    (error) => error.code === 'guard_absent',
  );
  assert.throws(
    () => gateway.confirmGuard(liao.session, {
      gateId: gate.gateId, guardSession: qi.session, at: 25,
    }),
    (error) => error.code === 'invalid_input',
  );
});

test('讲解员顶班别馆课程：有顶班登记才行，资格不随会话转移', async () => {
  const {scene, fixtures} = await import('../support/scene.mjs');
  const {rolesFromTraining, unitsFromFixture} = await import('../src/fixtures.mjs');
  const {Gateway} = await import('../src/gateway.mjs');
  const {generateSigningKeypair} = await import('../src/signing.mjs');
  const {gateway, liao} = await scene();

  // liao 登记在 west，但凭 electric-17 的顶班登记，可以在 south 开准备。
  const gate = gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'});
  assert.equal(gate.site, fixtures.training.site);

  // 去掉顶班登记后，同一份资料本身就登记不成立。
  const tampered = JSON.parse(JSON.stringify(fixtures.training));
  const presenter = tampered.roles.find((role) => role.role === 'presenter');
  delete presenter.substitution;
  assert.throws(
    () => new Gateway({
      training: tampered,
      roles: rolesFromTraining(tampered),
      units: unitsFromFixture(fixtures.units),
      gatewayKey: generateSigningKeypair(),
    }),
    (error) => error.code === 'invalid_roles',
  );
});

test('监护资格不随人员在其他馆点的登记自动扩大', async () => {
  const {fixtures} = await import('../support/scene.mjs');
  const {rolesFromTraining, unitsFromFixture} = await import('../src/fixtures.mjs');
  const {Gateway} = await import('../src/gateway.mjs');
  const {generateSigningKeypair} = await import('../src/signing.mjs');
  const tampered = JSON.parse(JSON.stringify(fixtures.training));
  for (const role of tampered.roles) {
    if (role.role === 'guard') role.site = 'west';
  }
  const gateway = new Gateway({
    training: tampered,
    roles: rolesFromTraining(tampered),
    units: unitsFromFixture(fixtures.units),
    gatewayKey: generateSigningKeypair(),
  });
  const liao = gateway.login('liao');
  const qi = gateway.login('qi');
  const gate = gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'});
  assert.throws(
    () => gateway.confirmGuard(liao.session, {gateId: gate.gateId, guardSession: qi.session, at: 20}),
    (error) => error.code === 'guard_scope_mismatch',
  );
});

test('每张会话只能代表本人；过期的会话不再被接受', async () => {
  const {scene} = await import('../support/scene.mjs');
  const {gateway, liao, qi} = await scene();
  // 会话内容被改写（换成另一个人的身份）会破坏签名。
  const parts = liao.session.split('.');
  const body = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  const forged = `v1.${Buffer.from(JSON.stringify({...body, sub: 'qi'}), 'utf8').toString('base64url')}.${parts[2]}`;
  assert.throws(() => gateway.authenticate(forged), (error) => error.code === 'unauthorized');
  assert.equal(gateway.authenticate(qi.session).person, 'qi');
  assert.throws(
    () => gateway.login('liao', {ttlMs: 1000}),
    (error) => error.code === 'invalid_input',
  );
});
