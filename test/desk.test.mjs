import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, readFileSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Ledger} from '../src/ledger.mjs';
import {scene, guardedGate, DESK_STATUS, fixtures} from '../support/scene.mjs';
import {generateSigningKeypair} from '../src/signing.mjs';

test('工作台给当事人可区分的结果：可启用 / 等另一位到场 / 需现场核验', async () => {
  const {gateway, liao, qi, zhu} = await scene();
  const gate = gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'});

  const beforeGuard = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-1'});
  assert.equal(beforeGuard.status, DESK_STATUS.WAITING_FOR_GUARD);
  assert.equal(beforeGuard.forPerson, 'liao');

  gateway.confirmGuard(liao.session, {gateId: gate.gateId, guardSession: qi.session, at: 20});
  const ready = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-1'});
  assert.equal(ready.status, DESK_STATUS.ACTIVATABLE);

  const scope = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-2'});
  assert.equal(scope.status, DESK_STATUS.ONSITE_VERIFICATION);
  assert(scope.reasons.includes('guard_scope_mismatch'));

  // qi 在 26 离场后，工作台不再显示可启用，而是"等另一位到场"。
  const afterLeave = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-1', at: 27});
  assert.equal(afterLeave.status, DESK_STATUS.WAITING_FOR_GUARD);
  assert(afterLeave.reasons.includes('guard_left'));

  // 换班前不把离场者的资格算给旁人。
  const zhuSees = gateway.deskView(zhu.session, {gateId: gate.gateId, unit: 'volta-1', at: 27});
  assert.equal(zhuSees.status, DESK_STATUS.WAITING_FOR_GUARD);
});

test('主管能查到已完成的现场确认各由谁担任', async () => {
  const {gateway, liao, zhu} = await scene();
  const first = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const second = gateway.prepare(liao.session, {at: 30, gateNonce: 'nonce-fedcba9876543210'});
  gateway.confirmGuard(liao.session, {gateId: second.gateId, guardSession: zhu.session, at: 30});

  const rows = gateway.audit({course: fixtures.training.course});
  assert.equal(rows.length, 2);
  assert.equal(rows[0].gateId, first.gateId);
  assert.equal(rows[0].presenter, 'liao');
  assert.equal(rows[0].guard, 'zhu');
  assert.equal(rows[0].guardConfirmedAt, 29);
  assert.equal(rows[1].prepareId, 'prep-2');
  assert.equal(rows[1].presenterRoleId !== null, true);
  assert.equal(rows[1].guardRoleId !== null, true);
});

test('设备后补的停机回执能说明属于哪一次启用', async () => {
  const {gateway, main, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  gateway.deviceReport(main.receive(act.grant, {at: 22}));
  const stop = gateway.requestStop(qi.session, {gateId: gate.gateId, at: 23, mode: 'gateway_request'});

  // 设备离线完成停机，回执后补。
  const receipt = main.powerOff({at: 40});
  const recorded = gateway.stopReceipt(qi.session, {stopId: stop.stopId, envelope: receipt});

  const [row] = gateway.stopReceipts({activationId: act.activationId});
  assert.equal(row.stopId, stop.stopId);
  assert.equal(row.activationId, act.activationId);
  assert.equal(row.prepareId, gate.prepareId);
  assert.equal(row.unit, 'volta-1');
  assert.equal(row.guard, 'qi');
  assert.equal(row.completed, true);
  assert.equal(recorded.state, 'confirmed_off');
});

test('同样的回执不能重复提交为两次停机', async () => {
  const {gateway, main, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  gateway.deviceReport(main.receive(act.grant, {at: 22}));
  const stop = gateway.requestStop(qi.session, {gateId: gate.gateId, at: 23});
  const receipt = main.powerOff({at: 24});
  gateway.stopReceipt(qi.session, {stopId: stop.stopId, envelope: receipt});
  assert.throws(
    () => gateway.stopReceipt(qi.session, {stopId: stop.stopId, envelope: receipt}),
    (error) => error.code === 'duplicate_stop_receipt' || error.code === 'late_accept',
  );
});

test('账本原子落盘，重放后仍能对出谁确认了什么', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'lab-gate-'));
  const path = join(dir, 'ledger.json');
  const ledger = Ledger.open(path);
  const {gateway, liao, qi} = await scene({ledger});
  const gate = guardedGate(gateway, {liao, qi});

  const stored = JSON.parse(readFileSync(path, 'utf8'));
  assert(stored.entries.length >= 2);
  assert.equal(stored.entries.at(-1).seq, stored.seq);

  // 重开账本：记录仍在，序号连续。
  const reopened = Ledger.open(path);
  assert.equal(reopened.seq, stored.seq);
  const types = reopened.entries.map((entry) => entry.type);
  assert.deepEqual(types.slice(0, 2), ['prepare', 'guard_confirm']);
  assert.equal(reopened.entries[1].guard, 'qi');
  assert.equal(reopened.entries[1].gateId, gate.gateId);
});

test('账本写不进去时，现场确认不生效', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'lab-gate-ro-'));
  const blocker = join(dir, 'not-a-directory');
  writeFileSync(blocker, 'x');
  const ledger = new Ledger(join(blocker, 'ledger.json'));
  const gateway = new (await import('../src/gateway.mjs')).Gateway({
    training: fixtures.training,
    roles: (await import('../src/fixtures.mjs')).rolesFromTraining(fixtures.training),
    units: (await import('../src/fixtures.mjs')).unitsFromFixture(fixtures.units),
    gatewayKey: generateSigningKeypair(),
    ledger,
  });
  const liao = gateway.login('liao');
  assert.throws(
    () => gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'}),
    (error) => error.code === 'ledger_unavailable',
  );
  // 没有落盘就没有准备记录。
  assert.equal(gateway.audit().length, 0);
});

test('HTTP 层：人会话与设备签名回执各走各的入口', async () => {
  const {createGatewayServer} = await import('../src/http.mjs');
  const {Gateway} = await import('../src/gateway.mjs');
  const {rolesFromTraining, unitsFromFixture} = await import('../src/fixtures.mjs');
  const gateway = new Gateway({
    training: fixtures.training,
    roles: rolesFromTraining(fixtures.training),
    units: unitsFromFixture(fixtures.units),
    gatewayKey: generateSigningKeypair(),
  });
  const {SimulatedDevice} = await import('../src/device.mjs');
  const main = new SimulatedDevice({
    unit: 'volta-1', reader: 'desk-main', site: 'south', course: fixtures.training.course,
    gatewayPublicPem: gateway.publicPem,
  });
  const server = createGatewayServer({gateway});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = async (method, path, {session, body} = {}) => {
    const response = await fetch(`${base}${path}`, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(session ? {authorization: `Bearer ${session}`} : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return {status: response.status, body: await response.json()};
  };
  try {
    const liao = await call('POST', '/v1/login', {body: {person: 'liao'}});
    const qi = await call('POST', '/v1/login', {body: {person: 'qi'}});
    assert.equal(liao.status, 201);
    assert.equal((await call('POST', '/v1/devices/volta-1/identity', {
      session: liao.body.session, body: {publicKey: main.publicPem},
    })).status, 200);

    const prepared = await call('POST', '/v1/gates', {
      session: liao.body.session, body: {at: 20, gateNonce: 'nonce-0123456789abcdef'},
    });
    assert.equal(prepared.status, 201);

    // 没有监护会话，启用被拒，并给出"等另一位到场"。
    const denied = await call('POST', `/v1/gates/${prepared.body.gateId}/activations`, {
      session: liao.body.session, body: {unit: 'volta-1', intent: 'power-1', at: 21},
    });
    assert.equal(denied.status, 409);
    assert.equal(denied.body.error.code, 'guard_not_present');
    assert.equal(denied.body.error.details.desk, 'waiting_for_guard');

    await call('POST', `/v1/gates/${prepared.body.gateId}/guard-confirmation`, {
      session: liao.body.session, body: {guardSession: qi.body.session, at: 20},
    });
    const granted = await call('POST', `/v1/gates/${prepared.body.gateId}/activations`, {
      session: liao.body.session, body: {unit: 'volta-1', intent: 'power-1', at: 21},
    });
    assert.equal(granted.status, 201);

    // 用人的会话冒充设备回执：拒绝。
    const fake = await call('POST', '/v1/device-reports', {body: {envelope: liao.body.session}});
    assert.equal(fake.status, 400);

    const receipt = main.receive(granted.body.grant, {at: 22});
    const accepted = await call('POST', '/v1/device-reports', {body: {envelope: receipt}});
    assert.equal(accepted.status, 202);
    assert.equal(accepted.body.status, 'accepted');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
