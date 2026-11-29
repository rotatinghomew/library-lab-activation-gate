import {DomainError} from './model.mjs';

/**
 * 工作台工具层的护栏。工具调用与 HTTP 接口共用同一个网关，
 * 但工具层额外要求"两位当事人各自的登录会话"分别出现。
 *
 * 只给其中一个人的登录会话，无论他有什么资格，都不能得到可启用结论：
 *   - 讲解员的会话只能开启准备，不能代替监护员到场；
 *   - 监护员的会话只能确认自己的到场，不能代替讲解员发起；
 *   - 任何一张会话都不携带设备许可。
 */
export class DeskTool {
  #gateway;

  constructor(gateway) {
    this.#gateway = gateway;
  }

  /** 现场工作台读视图；身份只认会话，不认调用方自报。 */
  view({session, gateId, unit, at}) {
    return this.#gateway.deskView(session, {gateId, unit, at});
  }

  /**
   * 启用危险模式。必须同时提供讲解员与监护员各自的登录会话；
   * 网关再核对两位是否就是本次准备/确认的当事人，以及监护资格是否覆盖该设备。
   */
  activate({presenterSession, guardSession, gateId, unit, intent, at}) {
    if (!presenterSession || !guardSession) {
      throw new DomainError('two_person_required', '启用危险模式需要讲解员与监护员各自的登录会话', {
        status: 403,
        desk: 'waiting_for_guard',
      });
    }
    if (presenterSession === guardSession) {
      throw new DomainError('self_confirmation', '两个人的确认不能来自同一张会话', {status: 403});
    }
    const presenter = this.#gateway.authenticate(presenterSession);
    const guard = this.#gateway.authenticate(guardSession);
    const view = this.#gateway.deskView(presenterSession, {gateId, unit, at});
    if (view.presenter !== presenter.person) {
      throw new DomainError('not_gate_owner', '讲解员会话不是本次准备的发起人', {status: 403});
    }
    if (view.guard !== guard.person) {
      throw new DomainError('not_gate_guard', '监护员会话不是本次确认的在岗人', {
        status: 403,
        desk: 'onsite_verification',
      });
    }
    return this.#gateway.activate(presenterSession, {gateId, unit, intent, at});
  }
}
