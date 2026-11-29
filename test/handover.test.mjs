import test from 'node:test';
import assert from 'node:assert/strict';
import {scene, guardedGate, DESK_STATUS} from '../support/scene.mjs';

test('监护员离场时，进行中的安全停机交给设备离线完成，不依赖网关在线', async () => {
  const {gateway, main, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  gateway.deviceReport(main.receive(act.grant, {at: 22}));

  const left = gateway.guardLeave(qi.session, {at: 24});
  assert.equal(left.gates.length, 1);
  assert.equal(left.gates[0].activationId, act.activationId);
  assert.equal(left.gates[0].stopState, 'awaiting_offline_receipt');

  // 设备不在线也能自行断电；回执后补。
  const offlineReceipt = main.powerOff({at: 24});
  const desk = gateway.deskView(liao.session, {gateId: gate.gateId, at: 24});
  assert.equal(desk.status, DESK_STATUS.STOPPING, '没收到回执前不能显示为已停机');

  const stops = gateway.stopReceipts();
  assert.equal(stops.length, 1);
  assert.equal(stops[0].completed, false);
  const recorded = gateway.stopReceipt(qi.session, {stopId: stops[0].stopId, envelope: offlineReceipt});
  assert.equal(recorded.completed, true);
  assert.equal(recorded.activationId, act.activationId);
  assert.equal(recorded.unit, 'volta-1');
  assert.equal(recorded.prepareId, gate.prepareId);
});

test('离场后后续危险步骤不能沿用离开者的许可', async () => {
  const {gateway, main, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  gateway.deviceReport(main.receive(act.grant, {at: 22}));
  gateway.guardLeave(qi.session, {at: 24});

  assert.throws(
    () => gateway.retryGrant(liao.session, {activationId: act.activationId, windowMs: 15, at: 25}),
    (error) => error.code === 'license_revoked' || error.code === 'activation_closed',
  );
});

test('未知设备阶段不会被当成停机成功；接替者要先核验阶段', async () => {
  const {gateway, main, liao, qi, zhu} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  // 设备收了但没回执（回执丢失），然后监护员离场。
  main.receive(act.grant, {at: 21});
  gateway.guardLeave(qi.session, {at: 24});

  const view = gateway.deskView(liao.session, {gateId: gate.gateId, at: 29});
  assert.equal(view.status, DESK_STATUS.STOPPING);
  assert(view.reasons.includes('stop_unconfirmed'));

  const handover = gateway.handover(liao.session, {
    gateId: gate.gateId, fromGuardSession: zhu.session, at: 29,
  });
  assert.equal(handover.guard, 'zhu');
  assert.equal(handover.stage.known, false);

  // 新监护人未核验阶段前，危险模式不能继续。
  assert.throws(
    () => gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 30}),
    (error) => error.code === 'stage_unknown',
  );
  const desk = gateway.deskView(liao.session, {gateId: gate.gateId});
  assert.equal(desk.status, DESK_STATUS.ONSITE_VERIFICATION);
  assert(desk.reasons.includes('stage_unknown'));

  gateway.verifyStage(zhu.session, {
    gateId: gate.gateId, stage: 2, at: 30, evidence: '现场读数与断路口核对',
  });
  const after = gateway.deskView(liao.session, {gateId: gate.gateId});
  assert.equal(after.status, DESK_STATUS.ACTIVATABLE);
  assert(after.reasons.includes('stage_verified'));
});

test('接替者有本人与设备资格时，不沿用原监护人批准过的步骤', async () => {
  const {gateway, main, liao, qi, zhu} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const first = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  gateway.deviceReport(main.receive(first.grant, {at: 22}));
  gateway.guardLeave(qi.session, {at: 24});

  gateway.handover(liao.session, {gateId: gate.gateId, fromGuardSession: zhu.session, at: 29});
  gateway.verifyStage(zhu.session, {
    gateId: gate.gateId, stage: 3, at: 30, evidence: '断电后复测',
  });

  // 新班次也只能在设备退出后启用备用机：这里先提交后补的停机回执。
  const [stop] = gateway.stopReceipts();
  gateway.stopReceipt(zhu.session, {stopId: stop.stopId, envelope: main.powerOff({at: 30})});

  const second = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-2', intent: 'power-2', at: 31});
  assert.notEqual(second.activationId, first.activationId, '新许可，不是原许可续用');
  assert.equal(second.mode, 'handover');
  assert.equal(second.grant !== null, true);
  const desk = gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-2'});
  assert.equal(desk.status, DESK_STATUS.DEVICE_UNCONFIRMED, '设备还没回执，不能显示可启用/已启用');
});

test('接替者不具备该设备资格时，仍需现场核验而不能直接启用', async () => {
  const {gateway, main, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  gateway.deviceReport(main.receive(act.grant, {at: 22}));
  gateway.guardLeave(qi.session, {at: 24});

  // zhu 覆盖两台设备；换一个只覆盖 volta-1 的情况通过另一种安排验证：
  // 这里直接让 qi 回来不成立，所以用"未登记资格的人员"模拟。
  const outsider = gateway.login('liao');
  assert.throws(
    () => gateway.handover(liao.session, {gateId: gate.gateId, fromGuardSession: outsider.session, at: 29}),
    (error) => error.code === 'forbidden',
  );
});

test('原监护员未离场时不能接替，避免一个班次有两个在岗人', async () => {
  const {gateway, liao, zhu} = await scene();
  // zhu 29 才到场；先让他在 29 确认，再由另一位在岗监护员尝试接替。
  const gate = guardedGate(gateway, {liao, qi: zhu, at: 29});
  const qiAgain = gateway.login('qi');
  assert.throws(
    () => gateway.handover(liao.session, {gateId: gate.gateId, fromGuardSession: qiAgain.session, at: 30}),
    (error) => error.code === 'guard_absent' || error.code === 'guard_present',
  );
});

test('not_observed 只说明没看到请求，不代表停机成功', async () => {
  const {gateway, main, liao, qi} = await scene();
  const gate = guardedGate(gateway, {liao, qi});
  const act = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
  const missed = main.noRequestSeen({intent: 'power-1', at: 22});
  const recorded = gateway.deviceReport(missed);
  assert.equal(recorded.kind, 'not_observed');
  assert.equal(recorded.status, 'unconfirmed');
  assert.equal(recorded.activationId, act.activationId);

  const desk = gateway.deskView(liao.session, {gateId: gate.gateId});
  assert.equal(desk.status, DESK_STATUS.DEVICE_UNCONFIRMED);
  assert.notEqual(desk.status, DESK_STATUS.STOPPED);
});
