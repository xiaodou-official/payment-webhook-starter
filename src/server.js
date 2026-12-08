'use strict';

/**
 * 支付回调（XD-Webhook-v1）最小可跑接收端：原始字节 → 验签 → 幂等去重 → 应答。
 * 零依赖（Node ≥18 内置 http），直接 `node src/server.js` 起在 127.0.0.1:8080。
 *
 * 三条红线（违反任何一条，出问题时都是「丢单」或「重复发货」）：
 *   1) rawBody 必须是收到的原始字节——验签算的是原始字节的 SHA-256；
 *      「先 JSON.parse 再重新 stringify」会因键序/空白差异验签必败。
 *   2) 六个投递头（X-XD-Webhook-*）全部取自 header，不从 body 取。
 *   3) 幂等：同一 eventId 只处理一次，且「去重占位」与「业务执行」同事务同提交。
 *
 * 本文件的内存去重仅作演示形状；生产换成关系库时按下方 runOnce 合同实现。
 */

const http = require('node:http');
const { verifyWebhook } = require('./verify');

/**
 * 幂等落账合同（生产实现要求：唯一索引 + 事务）：
 *   1) 事务内先向「已处理事件表」插入 eventId 行（eventId 建唯一索引）；
 *      唯一键冲突 ⇒ 回滚并返回 { state: 'duplicate' }，不执行 run；
 *   2) 同一事务内执行 run()（订单/退款状态迁移 + 交付动作）；
 *   3) 提交成功 ⇒ { state: 'processed' }；run 抛错 ⇒ 整体回滚（去重行一并回滚），
 *      错误抛给调用方——平台重试即可重新处理。
 * 一句话：**先占位、再干活、同事务、同提交**。
 *
 * 常见反例（症状，别抄）：
 *   - 去重查询/标记不 await——Promise 恒为真值，事件被整体跳过；
 *   - 先执行业务、后写去重标记——并发投递同一事件会执行业务两次；
 *     只加唯一索引不够，冲突发生在业务已经跑完之后。
 */
function createMemoryRunOnce() {
  const seen = new Map();
  return async function runOnce(eventId, record, run) {
    if (seen.has(eventId)) return { state: 'duplicate' };
    seen.set(eventId, record); // 先占位
    await run(record);          // 再干活（演示无事务；生产按上方合同换库）
    return { state: 'processed' };
  };
}

const PLATFORM_PUBLIC_KEY_PEM = process.env.XD_WEBHOOK_PUBLIC_KEY_PATH
  ? require('node:fs').readFileSync(process.env.XD_WEBHOOK_PUBLIC_KEY_PATH, 'utf8')
  : '';

function readRawBody(req, { maxBytes = 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function createServer({ platformPublicKeyPem = PLATFORM_PUBLIC_KEY_PEM, runOnce = createMemoryRunOnce() } = {}) {
  return http.createServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/webhook') {
      res.writeHead(404).end();
      return;
    }
    let rawBody;
    try {
      rawBody = await readRawBody(req);
    } catch (error) {
      res.writeHead(error.statusCode || 400).end();
      return;
    }

    // 红线 1/2：原始字节 + 头取值，验签 fail-closed。
    if (!verifyWebhook({ headers: req.headers, rawBody, platformPublicKeyPem })) {
      res.writeHead(401, { 'content-type': 'text/plain; charset=utf-8' }).end('invalid signature');
      return;
    }

    let event;
    try {
      event = JSON.parse(rawBody.toString('utf8')); // 验签之后才解析
    } catch (_error) {
      res.writeHead(400).end();
      return;
    }

    const eventId = String(req.headers['x-xd-webhook-event-id'] || '');
    try {
      const outcome = await runOnce(eventId, event, async (payload) => {
        // 业务放这里：按 payload.type 分派订单/退款状态迁移 + 交付动作。
        // 抛错 ⇒ 5xx ⇒ 平台按退避重投；重投会再次走到这里（幂等占位保证只执行一次）。
        console.log('processed event:', payload.type, 'eventId=', eventId);
      });
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }).end('ok');
      if (outcome.state === 'duplicate') console.log('duplicate skipped:', eventId);
    } catch (error) {
      console.error('handler failed, ask platform to retry:', error.message);
      res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' }).end('retry later');
    }
  });
}

if (require.main === module) {
  if (!PLATFORM_PUBLIC_KEY_PEM) {
    console.error('缺少平台公钥：设 XD_WEBHOOK_PUBLIC_KEY_PATH=<pem 路径> 后再启动');
    process.exit(1);
  }
  const port = Number(process.env.PORT || 8080);
  createServer().listen(port, '127.0.0.1', () => {
    console.log(`webhook starter listening on http://127.0.0.1:${port}/webhook`);
  });
}

module.exports = { createServer, createMemoryRunOnce, readRawBody };
