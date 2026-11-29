# 交换契约

`training` 的 course、site、unit 分别是课程、馆点与设备实体。role 指该次行动的资格，substitution 为讲解员的临时顶班登记，guard 的资质适用于相应设备和馆点。课程准备确认与危险模式启用分开。
`units` 提供登记设备、回路、许可及状态回执输入。许可与一次准备、一次启用和单个设备相关。device_accepted 表示设备收过启用，powered_off 表示已处于断电，not_observed 表示相应回执端尚无观察。reader 限定有权提报的回执来源。离线停机由设备自行负责；联调只交换状态及模拟许可。

`equipment-proofs` 对应三份现场设备回包。
联调签名采用 Ed25519，payload 保存实际签名的 UTF-8 JSON 字节，payload 和 signature 用 base64url。trust 保存来源的公开验签材料。
