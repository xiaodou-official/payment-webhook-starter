'use strict';

/**
 * XD-Webhook-v1 事件验签（Node.js，零依赖）。
 *
 * 规范串固定 7 行：
 *   XD-Webhook-v1
 *   {EVENT_ID}
 *   {EVENT_TYPE}
 *   {TIMESTAMP}
 *   {NONCE}
 *   {KEY_ID}
 *   {SHA256_HEX(rawBody)}
 *
 * 六个取值一律来自投递头（X-XD-Webhook-*），**不要**从 body 里取；
 * rawBody 必须是**收到的原始字节**（未经 JSON 解析再序列化）。
 * 签名算法 RSA-SHA256，签名值 Base64。任何异常或不符一律 false（fail-closed）。
 */

const crypto = require('node:crypto');

const WEBHOOK_SIGNATURE_VERSION = 'XD-Webhook-v1';

const WEBHOOK_HEADERS = Object.freeze({
  SIGNATURE: 'x-xd-webhook-signature',
  KEY_ID: 'x-xd-webhook-key-id',
  TIMESTAMP: 'x-xd-webhook-timestamp',
  NONCE: 'x-xd-webhook-nonce',
  EVENT_ID: 'x-xd-webhook-event-id',
  EVENT_TYPE: 'x-xd-webhook-event-type',
});

function sha256Hex(rawBody) {
  const body = rawBody === undefined || rawBody === null
    ? Buffer.alloc(0)
    : (Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8'));
  return crypto.createHash('sha256').update(body).digest('hex');
}

function buildWebhookSigningString({ eventId, eventType, timestamp, nonce, keyId, rawBody }) {
  for (const [name, value] of Object.entries({ eventId, eventType, timestamp, nonce, keyId })) {
    if (value === undefined || value === null || String(value) === '') {
      throw new Error(`缺少事件字段: ${name}`);
    }
  }
  return [
    WEBHOOK_SIGNATURE_VERSION,
    String(eventId),
    String(eventType),
    String(timestamp),
    String(nonce),
    String(keyId),
    sha256Hex(rawBody),
  ].join('\n');
}

/**
 * 验签。
 * @param {object} p
 * @param {object} p.headers 任意风格的 headers（按名大小写不敏感查找）
 * @param {string|Buffer} p.rawBody 收到的原始请求体字节
 * @param {string} p.platformPublicKeyPem 平台公钥（来自固定文档页，不从报文里取）
 */
function verifyWebhook({ headers, rawBody, platformPublicKeyPem }) {
  try {
    const header = (name) => {
      if (typeof headers.get === 'function') {
        const raw = headers.get(name);
        return raw === undefined || raw === null ? '' : String(raw).trim();
      }
      const wanted = String(name).toLowerCase();
      for (const key of Object.keys(headers || {})) {
        if (key.toLowerCase() === wanted) {
          const raw = headers[key];
          return raw === undefined || raw === null ? '' : String(raw).trim();
        }
      }
      return '';
    };
    const signatureBase64 = header(WEBHOOK_HEADERS.SIGNATURE);
    const signingString = buildWebhookSigningString({
      eventId: header(WEBHOOK_HEADERS.EVENT_ID),
      eventType: header(WEBHOOK_HEADERS.EVENT_TYPE),
      timestamp: header(WEBHOOK_HEADERS.TIMESTAMP),
      nonce: header(WEBHOOK_HEADERS.NONCE),
      keyId: header(WEBHOOK_HEADERS.KEY_ID),
      rawBody,
    });
    return crypto
      .createVerify('RSA-SHA256')
      .update(signingString, 'utf8')
      .verify(platformPublicKeyPem, signatureBase64, 'base64');
  } catch (_error) {
    return false;
  }
}

module.exports = {
  WEBHOOK_SIGNATURE_VERSION,
  WEBHOOK_HEADERS,
  buildWebhookSigningString,
  sha256Hex,
  verifyWebhook,
};
