# 科普教具人员与设备许可

讲解组、现场监护岗位及设备模拟端使用的身份和状态资料。这里没有实际设备控制。

## 在本机读取资料

使用 Node.js 22 和 npm。没有第三方依赖。

```sh
npm ci --offline --no-audit
npm run sources
npm test
```

`npm run sources` 列出合成交换资料，后接文件名可查看完整内容。资料字段的含义见 [交换契约](exchange.md)。

## 身份确认与设备许可服务

| 入口 | 用途 |
| --- | --- |
| `npm run demo` | 完整走一遍：两人现场确认 → 设备回执 → 监护员离场 → 离线停机 → 接班换机 |
| `npm run serve` | 起本地联调 HTTP 服务（默认 `127.0.0.1` 随机端口，可用 `PORT`/`HOST` 指定） |
| `npm test` | 契约测试与现场情景测试 |

`npm run serve` 可传入一个 JSON 配置路径；缺省时直接读取 `data/training.json` 与
`data/units.json`。设备不预置公钥，联调开始后由讲解员会话调用
`POST /v1/devices/:unit/identity` 登记设备自己的 Ed25519 公钥；换机时备用机必须重新登记。

### 三条互不替代的事实

1. **人在现场同意**：讲解员开启准备（`POST /v1/gates`），监护员本人用自己的登录会话确认到场
   （`POST /v1/gates/:gateId/guard-confirmation` 或 `guard-arrival`）。
   任何一张登录会话都只代表其本人；同一张会话不能同时充当两个人。
2. **人员具有作业资格**：课程登记里的角色、馆点、设备范围。讲解员可凭顶班登记临时接别馆的课；
   监护资格只覆盖登记过的设备和馆点。资格与会话、签到互不替代。
3. **设备实际接受了哪份许可**：网关签发 Ed25519 许可，`activationId` 绑定一次准备、
   一次启用和单台设备；设备用自己的私钥签回 `device_accepted` / `powered_off` / `not_observed`。
   许可只代表网关同意，设备有没有收到，以设备签名回执为准。

### 现场结果

工作台（`GET /v1/gates/:gateId/desk`）对当事人返回可区分的结果：
`activatable`（可启用）、`waiting_for_guard`（请等另一位到场）、
`onsite_verification`（需现场核验）、`device_unconfirmed`（设备未回执）、
`stopping`（停待确认，≠ 已停机）、`active`、`stopped`、`closed`。

### 设备没回复时

- **短窗口内继续用原机**：`POST /v1/activations/:id/retry`，只重发原许可，不产生新许可。
- **换同型号备用机**：`POST /v1/gates/:gateId/unit-replacement`。备用机要重新登记身份，
  监护资格要覆盖备用机；且原机必须已有 `powered_off` 回执，或由在岗监护员现场声明退出
  （`POST /v1/gates/:gateId/unit-exit`）。**仅仅超时不足以把同一课程的危险模式开在两台设备上。**

### 监护员离场与换班

监护员离场（`POST /v1/guards/leave`）后，进行中的危险步骤转为设备离线自停，
不依赖网关连通；网关只等回执，未收到回执前一律显示 `stopping`。
后续危险步骤不得沿用离场者的许可。接替者（`POST /v1/gates/:gateId/handover`）
本人及设备资格成立时不受原监护人已批准步骤限制，但必须先知道设备停在哪个阶段：
设备阶段未知时工作台显示 `onsite_verification`，需 `POST /v1/gates/:gateId/stage-verification`
现场核验后，新班次才能发新许可。未知状态不会被显示成停机成功。

### 审计

- `GET /v1/audit`：每一次现场确认的讲解员、监护员、确认时刻、准备编号与设备。
- `GET /v1/stops`：停机请求与后补回执，含 `stopId`、`activationId`、`prepareId`、`unit` 与完成状态。
- 本地账本（`ledgerPath` 配置项）原子追加、可重放；写不进去时现场确认不生效。

协议细节与模块划分见 [docs/design.md](docs/design.md)。
