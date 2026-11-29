import test from 'node:test';
import assert from 'node:assert/strict';
import {scene, guardedGate, DESK_STATUS} from '../support/scene.mjs';

/**
 * 现场用的双人工具层：两个人各自的会话都要出现。
 * 只给一张会话时，不论这个人有什么资格，都得不到设备许可。
 */
test('工具层激活必须同时拿到两张不同的会话', async () => {
  const {DeskTool} = await import('../src/policy.mjs');
  const {gateway, liao, qi} = await scene();
  const tool = new DeskTool(gateway);
  const gate = guardedGate(gateway, {liao, qi});

  assert.throws(
    () => tool.activate({presenterSession: liao.session, gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21}),
    (error) => error.code === 'two_person_required',
  );
  assert.throws(
    () => tool.activate({
      presenterSession: liao.session,
      guardSession: liao.session,
      gateId: gate.gateId,
      unit: 'volta-1',
      intent: 'power-1',
      at: 21,
    }),
    (error) => error.code === 'self_confirmation',
  );

  const granted = tool.activate({
    presenterSession: liao.session,
    guardSession: qi.session,
    gateId: gate.gateId,
    unit: 'volta-1',
    intent: 'power-1',
    at: 21,
  });
  assert.equal(granted.decision, 'granted');
});

test('工具层不接受与本次准备无关的人的第二张会话', async () => {
  const {DeskTool} = await import('../src/policy.mjs');
  const {gateway, liao, qi, zhu} = await scene();
  const tool = new DeskTool(gateway);
  const gate = guardedGate(gateway, {liao, qi});

  // zhu 有资格但并不是这次确认的监护员。
  assert.throws(
    () => tool.activate({
      presenterSession: liao.session,
      guardSession: zhu.session,
      gateId: gate.gateId,
      unit: 'volta-1',
      intent: 'power-1',
      at: 21,
    }),
    (error) => error.code === 'not_gate_guard',
  );
});

test('工具层视图只反映会话本人的视角', async () => {
  const {DeskTool} = await import('../src/policy.mjs');
  const {gateway, liao} = await scene();
  const tool = new DeskTool(gateway);
  const gate = gateway.prepare(liao.session, {at: 20, gateNonce: 'nonce-0123456789abcdef'});
  const view = tool.view({session: liao.session, gateId: gate.gateId, unit: 'volta-1'});
  assert.equal(view.status, DESK_STATUS.WAITING_FOR_GUARD);
  assert.equal(view.forPerson, 'liao');
  assert(view.reasons.includes('ask_guard_to_check_in'));
});
