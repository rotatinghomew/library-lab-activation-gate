#!/usr/bin/env node
import {gatewayFromConfig} from '../src/config.mjs';
import {SimulatedDevice} from '../src/device.mjs';
import {readSource} from '../support/sources.mjs';

/**
 * 本地联调演示：一次讲解员 + 监护员的现场确认，到设备签名回执，
 * 再到监护员离场、离线停机、接班和备用机。
 *
 * 所有输出都是网关的判定结果，不是预设脚本；改动条件会得到不同结果。
 */
const training = await readSource('training');
const units = await readSource('units');
const gateway = gatewayFromConfig({training, units});
const main = new SimulatedDevice({
  unit: 'volta-1', reader: 'desk-main', site: training.site, course: training.course,
  gatewayPublicPem: gateway.publicPem,
});
const spare = new SimulatedDevice({
  unit: 'volta-2', reader: 'desk-spare', site: training.site, course: training.course,
  gatewayPublicPem: gateway.publicPem,
});

const log = (title, value) => {
  process.stdout.write(`\n## ${title}\n${JSON.stringify(value, null, 2)}\n`);
};

const liao = gateway.login('liao');
const qi = gateway.login('qi');
const zhu = gateway.login('zhu');

gateway.registerDevice(liao.session, {unit: 'volta-1', publicKey: main.publicPem});
gateway.registerDevice(liao.session, {unit: 'volta-2', publicKey: spare.publicPem});
log('设备登记', [
  {unit: 'volta-1', reader: 'desk-main'},
  {unit: 'volta-2', reader: 'desk-spare'},
]);

const gate = gateway.prepare(liao.session, {at: 20, gateNonce: 'demo-nonce-0123456789'});
log('讲解员开启准备', gate);
log('监护员到场前的工作台', gateway.deskView(liao.session, {gateId: gate.gateId, unit: 'volta-1'}));

try {
  gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
} catch (error) {
  log('只有讲解员会话时启用被拒', {code: error.code, message: error.message});
}

gateway.confirmGuard(liao.session, {gateId: gate.gateId, guardSession: qi.session, at: 20});
const activation = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-1', intent: 'power-1', at: 21});
log('两人各自确认后发许可', {
  activationId: activation.activationId,
  unit: activation.unit,
  note: activation.note,
});

const accepted = main.receive(activation.grant, {at: 22});
log('设备签名回执', gateway.deviceReport(accepted));
log('工作台', gateway.deskView(liao.session, {gateId: gate.gateId}));

const leave = gateway.guardLeave(qi.session, {at: 24});
log('监护员离场：安全停机交给设备离线完成', leave);
log('离场后的工作台（未收到回执，不显示已停机）',
  gateway.deskView(liao.session, {gateId: gate.gateId, at: 24}));

const offlineReceipt = main.powerOff({at: 24});
const [stop] = gateway.stopReceipts();
log('后补停机回执', gateway.stopReceipt(qi.session, {stopId: stop.stopId, envelope: offlineReceipt}));

const handover = gateway.handover(liao.session, {
  gateId: gate.gateId, fromGuardSession: zhu.session, at: 29,
});
log('接班：先说明设备停在哪个阶段', handover.stage);
log('接班后工作台', gateway.deskView(liao.session, {gateId: gate.gateId}));

// 现场再核对一次实际断路口，登记为后续步骤唯一依据。
gateway.verifyStage(zhu.session, {
  gateId: gate.gateId, stage: 3, at: 30, evidence: '现场读数与断路口核对',
});
const next = gateway.activate(liao.session, {gateId: gate.gateId, unit: 'volta-2', intent: 'power-2', at: 31});
log('核验阶段后由新班次发新许可', {
  activationId: next.activationId,
  unit: next.unit,
  mode: next.mode,
});

log('主管审计', gateway.audit());
log('停机回执追溯', gateway.stopReceipts());
