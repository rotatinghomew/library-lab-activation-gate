# 设计说明

## 目标

让"设备启用"这件事的每个结论都能追溯到三类彼此独立的事实：

| 事实 | 来源 | 不能被什么替代 |
| --- | --- | --- |
| 人在现场同意 | 讲解员、监护员各自用自己的登录会话提交 | 顶班登记、资格、同僚的会话 |
| 人员具有作业资格 | 课程登记中的角色、馆点、设备范围 | 登录会话、签到记录 |
| 设备实际接受许可 | 设备私钥签名的回执，绑定 `activationId` | 网关签发的许可、人的会话、超时 |

登录会话只解析出身份。它没有、也不会携带"可启用"结论。

## 模块

- `src/model.mjs`：交换数据校验、在场时间线、规范身份。
- `src/auth.mjs`：HMAC 会话票据，本地联调用；只承担身份认证。
- `src/signing.mjs`：Ed25519 许可与回执信封，`keyId` 用公钥指纹。
- `src/ledger.mjs`：追加式本地账本，先 `probe()` 再改内存，原子替换落盘。
- `src/gateway.mjs`：准备、监护确认、启用、重发、换机、停机、接班、工作台、审计。
- `src/device.mjs`：设备模拟端，持有自己的私钥，验证网关许可并返回签名回执。
- `src/http.mjs` / `bin/serve.mjs`：本地联调 HTTP 服务。
- `src/fixtures.mjs` / `src/config.mjs` / `support/scene.mjs`：把 `data/` 资料映射为网关输入。
- `bin/demo.mjs`：可重复运行的现场演示。

## 一次准备的生命周期

```
prepared ──confirmGuard/guardArrive──▶ guarded
   │                                     │
   │                                     ├─activate──▶ 许可(unacknowledged)
   │                                     │                 │
   │                                     │        device_accepted ──▶ accepted
   │                                     │                 │
   │                                     │              requestStop
   │                                     │                 ▼
   │                                     │             stopping ──powered_off──▶ stopped
   │                                     │
   │                                guardLeave ──▶ stopping（离线自停，待回执）
   │                                                │
   │                                          handover ──▶ handover
   │                                                │
   │                                    stage_unknown / verifyStage
```

`unit` 只在许可里出现。一次准备同一时刻只能有一台设备持有有效许可：
`gate.replace` / `activation` 都会检查同一次准备下的其它在途许可。

## 换机的判定顺序

1. 准备必须处于 `guarded` 或 `handover`，且在岗监护员未离场。
2. 备用机必须在登记表内、属于本馆点、已登记自己的公钥。
3. 监护资格必须覆盖备用机。
4. 原机许可状态：
   - `accepted`：拒绝（原机已收许可，不能同一次准备换机）；
   - `stopping`：拒绝（等停机回执或现场退出声明）；
   - `unacknowledged`：拒绝，除非已有 `powered_off` 回执或现场声明退出；
   - 已 `exited/abandoned`：允许，签发新 `activationId` 的许可。
5. 新许可的 `replaces` 指向原许可；审计能看出换机链条。

超时只影响"重发窗口"，永远不构成退出证明。

## 未知阶段

`#gateStage` 依次看：现场核验记录 → 设备回执 → 许可上的阶段。
都没有时返回 `{known: false}`。接班后工作台显示 `onsite_verification`，
`activate` 返回 `stage_unknown`。`verifyStage` 必须写明现场依据，才会把阶段标为已知。

## 账本

- `Ledger.append` 先写临时文件、`fsync`、再 `rename`；失败则抛出且内存不变。
- `Gateway.prepare` 在创建任何内存记录前调用 `Ledger.probe()`。
- 账本只用于审计与导出，不作为授权判断的输入：重启后的资格判断仍需重新走现场确认。

## 已知边界

- `POST /v1/login` 是本地联调桩，生产应替换为统一身份源；会话 HMAC 密钥每次启动随机生成。
- 在场时间线来自 `training.presence` 与运行中的签到/离场事件；真实部署应接入门禁。
- 设备模拟端不做物理动作，只模拟"接受许可 / 断电 / 没看到请求"三种可签名的观察。
