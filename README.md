# payment-webhook-starter · 支付回调验签＋幂等最小可跑示例

支付 Webhook（XD-Webhook-v1，RSA-SHA256）接收端的**最小正确形状**：原始字节验签 → `eventId` 幂等去重 → 业务失败返回 5xx 让平台重试。零依赖（Node ≥18），一个文件起服务，自测含 RSA 签名往返。

> **为什么需要一个 starter**：回调接引最常见的两类事故是「丢单」（验签写错、把平台重试当成攻击拦掉）和「重复发货」（重投没去重、或去重与业务没在同一事务里）。这个仓把三条红线用可运行的代码钉住，抄形状即可，不用重新踩坑。

## 三条红线（代码里逐条对应）

| # | 红线 | 症状（违反时） | 代码落点 |
| --- | --- | --- | --- |
| 1 | `rawBody` 必须是**收到的原始字节** | 先 `JSON.parse` 再重新序列化，键序/空白一变，验签必败 | `src/server.js` 先收 `Buffer` 再验签，验签后才 `JSON.parse` |
| 2 | 六个 `X-XD-Webhook-*` 取值一律来自 **header**，不从 body 取 | 从 body 取字段拼规范串，攻击者可伪造 | `src/verify.js` 只读投递头 |
| 3 | 幂等：同 `eventId` 只处理一次，且**去重占位与业务同事务同提交** | 重投重复发货；或「先干活后占位」并发下执行两次 | `src/server.js` `runOnce` 合同 + README 伪代码 |

规范串固定 7 行（`XD-Webhook-v1` / eventId / eventType / timestamp / nonce / keyId / **原始字节 SHA-256**），签名 RSA-SHA256、Base64。公钥来自平台固定文档页，**不从报文里取**。

## 跑起来

```bash
# 1) 起接收端（平台公钥放在环境变量指向的文件里）
XD_WEBHOOK_PUBLIC_KEY_PATH=./platform_public_key.pem PORT=8080 node src/server.js

# 2) 自测（不需要任何密钥，RSA 密钥对测试内现生成）
npm test           # node --test test/：签名往返、篡改必败、缺头必败、重放必败、幂等
```

接真实平台时只改三处：`/webhook` 路径按平台后台配置的地址、公钥换成平台文档页给出的 PEM、`runOnce` 换成你的数据库实现（合同见下）。

## 幂等落账合同（生产实现照这个抄）

```
runOnce(eventId, record, run)：
  1) 事务内先向「已处理事件表」插 eventId 行（eventId 建唯一索引）；
     唯一键冲突 ⇒ 回滚并返回 { state:'duplicate' }，不执行 run；
  2) 同一事务内执行 run()（订单/退款状态迁移 + 交付动作）；
  3) 提交成功 ⇒ { state:'processed' }；run 抛错 ⇒ 整体回滚（去重行一并回滚），
     错误抛给调用方——平台重试即可重新处理。
一句话：先占位、再干活、同事务、同提交。
```

两类常见反例（本仓自测把它们钉住了）：

- 去重查询/标记**不 await**——异步存储下 Promise 恒为真值，事件被整体跳过；
- **先执行业务、后写去重标记**——并发投递同一事件会执行业务两次；只加唯一索引不够，冲突发生在业务已经跑完之后。

## 配套

- 事件字段与投递语义（重试/退避/事件类型清单）：[Webhook 文档](https://xdfair.cn/docs/webhook/) · [验签与去重](https://xdfair.cn/docs/webhook-verification/)
- 请求侧签名（调平台 API 时用）：[xiaodou-open-platform](https://github.com/xiaodou-official/xiaodou-open-platform)（含四语言签名示例与 golden 向量）
- 易支付协议家族（MD5 插件面）客户端：[epay-sdk-nodejs](https://github.com/xiaodou-official/epay-sdk-nodejs)

## English

`payment-webhook-starter` is a minimal, correct-by-construction receiver for `XD-Webhook-v1` payment callbacks (RSA-SHA256): verify over the **raw request bytes**, deduplicate by the `X-XD-Webhook-Event-Id` header, and reply `5xx` on business failure so the platform retries. Zero dependencies (Node ≥18); tests generate an RSA keypair locally and cover sign→verify roundtrip, byte-level tampering, missing headers, replayed signatures, and idempotent handling.

The idempotency contract for production: in one transaction, insert the `eventId` row (unique index) **first**, run the business logic **second**, commit both **together** — "reserve the slot, then do the work, in the same transaction, in the same commit."

Docs: <https://xdfair.cn/docs/webhook/> · Platform API & request signing: <https://github.com/xiaodou-official/xiaodou-open-platform>

## License

MIT © 2026 宇智人工智能（深圳）有限公司
