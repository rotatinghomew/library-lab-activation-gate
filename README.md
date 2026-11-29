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
