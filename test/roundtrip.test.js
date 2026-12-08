'use strict';

// 自测（node --test test/）：RSA 密钥对本机生成，签名→验签往返 + 篡改必败 + 幂等去重。
//   node --test test/

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { buildWebhookSigningString, verifyWebhook, WEBHOOK_HEADERS } = require('../src/verify');
const { createMemoryRunOnce } = require('../src/server');

function generateKeyPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function signDelivery({ privateKey, eventId, eventType, timestamp, nonce, keyId, rawBody }) {
  const signingString = buildWebhookSigningString({ eventId, eventType, timestamp, nonce, keyId, rawBody });
  return crypto.createSign('RSA-SHA256').update(signingString, 'utf8').sign(privateKey, 'base64');
}

function deliveryHeaders({ signature, eventId = 'evt_202612090001', eventType = 'payment.succeeded', timestamp = '1797513600', nonce = 'n0nce6f1c2f7a9d0', keyId = 'mkid_example000001', signatureOverride }) {
  return {
    [WEBHOOK_HEADERS.SIGNATURE]: signatureOverride ?? signature,
    [WEBHOOK_HEADERS.KEY_ID]: keyId,
    [WEBHOOK_HEADERS.TIMESTAMP]: timestamp,
    [WEBHOOK_HEADERS.NONCE]: nonce,
    [WEBHOOK_HEADERS.EVENT_ID]: eventId,
    [WEBHOOK_HEADERS.EVENT_TYPE]: eventType,
  };
}

const RAW_BODY = Buffer.from('{"type":"payment.succeeded","orderId":"order_A1","amountFen":110}', 'utf8');

test('验签往返：本机签 → 本机验通过', async () => {
  const { privateKey, publicKey } = generateKeyPair();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const signature = signDelivery({ privateKey, eventId: 'evt_202612090001', eventType: 'payment.succeeded', timestamp: '1797513600', nonce: 'n0nce6f1c2f7a9d0', keyId: 'mkid_example000001', rawBody: RAW_BODY });
  assert.equal(verifyWebhook({ headers: deliveryHeaders({ signature }), rawBody: RAW_BODY, platformPublicKeyPem: publicKeyPem }), true);
});

test('验签：改一个字节（金额）即败——原始字节红线', async () => {
  const { privateKey, publicKey } = generateKeyPair();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const signature = signDelivery({ privateKey, eventId: 'evt_2', eventType: 'payment.succeeded', timestamp: '1797513600', nonce: 'n2', keyId: 'kid2', rawBody: RAW_BODY });
  const tampered = Buffer.from(RAW_BODY.toString('utf8').replace('"amountFen":110', '"amountFen":990'), 'utf8');
  assert.equal(verifyWebhook({ headers: deliveryHeaders({ signature }), rawBody: tampered, platformPublicKeyPem: publicKeyPem }), false);
});

test('验签：缺任一投递头即败（fail-closed，不抛错）', async () => {
  const { privateKey, publicKey } = generateKeyPair();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const signature = signDelivery({ privateKey, eventId: 'evt_3', eventType: 'payment.succeeded', timestamp: '1797513600', nonce: 'n3', keyId: 'kid3', rawBody: RAW_BODY });
  const headers = deliveryHeaders({ signature });
  delete headers[WEBHOOK_HEADERS.NONCE];
  assert.equal(verifyWebhook({ headers, rawBody: RAW_BODY, platformPublicKeyPem: publicKeyPem }), false);
});

test('验签：重放同一签名但换 body 的 eventId 头 → 规范串变化必败', async () => {
  const { privateKey, publicKey } = generateKeyPair();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const signature = signDelivery({ privateKey, eventId: 'evt_4', eventType: 'payment.succeeded', timestamp: '1797513600', nonce: 'n4', keyId: 'kid4', rawBody: RAW_BODY });
  assert.equal(verifyWebhook({ headers: deliveryHeaders({ signature, eventId: 'evt_other' }), rawBody: RAW_BODY, platformPublicKeyPem: publicKeyPem }), false);
});

test('幂等：同 eventId 第二次是 duplicate，不执行业务', async () => {
  const runOnce = createMemoryRunOnce();
  let runs = 0;
  const first = await runOnce('evt_x', { type: 'payment.succeeded' }, async () => { runs += 1; });
  const second = await runOnce('evt_x', { type: 'payment.succeeded' }, async () => { runs += 1; });
  assert.deepEqual(first.state, 'processed');
  assert.deepEqual(second.state, 'duplicate');
  assert.equal(runs, 1);
});

test('幂等合同：业务抛错时错误向上抛（平台重试面），生产实现须连去重行一起回滚', async () => {
  const runOnce = createMemoryRunOnce();
  await assert.rejects(() => runOnce('evt_y', {}, async () => { throw new Error('boom'); }), /boom/);
  // 演示实现的重试语义：内存占位已存在 ⇒ 再投按 duplicate 跳过。
  // 生产关系库实现按 README「同事务、同提交」合同回滚占位，让重试能重新处理。
  const second = await runOnce('evt_y', {}, async () => { throw new Error('should not run'); });
  assert.deepEqual(second.state, 'duplicate');
});
