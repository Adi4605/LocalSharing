import crypto from 'node:crypto';
import { parseBearerToken } from '../relay/oauth.js';
import { getPlanLimits } from './plans.js';

export const STRIPE_WEBHOOK_PATH = '/webhooks/stripe';
const MAX_WEBHOOK_BYTES = 256 * 1024;
const MAX_CHECKOUT_BODY_BYTES = 2048;

function sendJson(res, statusCode, body) {
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

function readRawBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let settled = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limitBytes) {
        settled = true;
        const err = new Error('Payload Too Large');
        err.statusCode = 413;
        req.pause();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function isHttpUrl(raw) {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function verifyStripeSignature(
  rawBody,
  signatureHeader,
  webhookSecret,
  { toleranceSeconds = 300, nowSeconds = Math.floor(Date.now() / 1000) } = {}
) {
  if (!webhookSecret || typeof webhookSecret !== 'string') {
    return { valid: false, error: 'Webhook secret not configured' };
  }
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, error: 'Missing Stripe-Signature header' };
  }

  let timestamp = null;
  const signatures = [];
  for (const part of signatureHeader.split(',')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === 't') timestamp = val;
    else if (key === 'v1' && /^[0-9a-f]{64}$/i.test(val)) signatures.push(val.toLowerCase());
  }

  if (!timestamp || !/^\d+$/.test(timestamp) || signatures.length === 0) {
    return { valid: false, error: 'Malformed Stripe-Signature header' };
  }

  const tsNum = Number(timestamp);
  if (Math.abs(nowSeconds - tsNum) > toleranceSeconds) {
    return { valid: false, error: 'Webhook timestamp outside tolerance' };
  }

  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  for (const sigHex of signatures) {
    const sigBuf = Buffer.from(sigHex, 'hex');
    if (sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(expectedBuf, sigBuf)) {
      return { valid: true, timestamp: tsNum };
    }
  }

  return { valid: false, error: 'Invalid webhook signature' };
}

export function signStripePayloadForTest(rawBody, webhookSecret, timestamp = Math.floor(Date.now() / 1000)) {
  const sig = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestamp}.${rawBody}`, 'utf8')
    .digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

export function createStripeService({
  secretKey,
  webhookSecret,
  priceId,
  billingStore,
  authStore,
  fetchFn = fetch,
  apiBase = 'https://api.stripe.com',
  toleranceSeconds = 300,
  now = () => Date.now(),
} = {}) {
  if (!billingStore) {
    throw new Error('billingStore is required');
  }
  if (secretKey && !secretKey.startsWith('sk_test_')) {
    throw new Error('Only Stripe test-mode keys (sk_test_*) are allowed');
  }

  async function createCheckoutSession({ userId, userEmail, successUrl, cancelUrl }) {
    if (!secretKey || !priceId) {
      throw new Error('Stripe test mode is not configured');
    }
    if (!isHttpUrl(successUrl) || !isHttpUrl(cancelUrl)) {
      throw new Error('successUrl and cancelUrl must be valid HTTP(S) URLs');
    }

    const params = new URLSearchParams();
    params.set('mode', 'subscription');
    params.set('line_items[0][price]', priceId);
    params.set('line_items[0][quantity]', '1');
    params.set('client_reference_id', userId);
    params.set('metadata[userId]', userId);
    params.set('subscription_data[metadata][userId]', userId);
    params.set('success_url', successUrl);
    params.set('cancel_url', cancelUrl);
    if (userEmail) params.set('customer_email', userEmail);

    const res = await fetchFn(`${apiBase}/v1/checkout/sessions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${secretKey}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });
    if (!res.ok) {
      throw new Error(`Stripe checkout creation failed (HTTP ${res.status})`);
    }
    const data = await res.json();
    if (data?.livemode === true) {
      throw new Error('Refusing live-mode Stripe checkout session');
    }
    return { sessionId: data.id, url: data.url };
  }

  async function applyStripeEvent(event) {
    const type = event?.type;
    const obj = event?.data?.object;
    if (!obj || typeof obj !== 'object') return;

    if (type === 'checkout.session.completed') {
      const userId = obj.client_reference_id || obj.metadata?.userId;
      if (userId) {
        await billingStore.setUserPlan(userId, {
          plan: 'paid',
          status: 'active',
          stripeCustomerId: typeof obj.customer === 'string' ? obj.customer : null,
          stripeSubscriptionId: typeof obj.subscription === 'string' ? obj.subscription : null,
        });
      }
      return;
    }

    if (type === 'customer.subscription.created' || type === 'customer.subscription.updated') {
      const customerId = typeof obj.customer === 'string' ? obj.customer : null;
      const userId = obj.metadata?.userId || (await billingStore.getUserIdByCustomerId(customerId));
      if (!userId) return;
      const status = String(obj.status || '');
      const isPaid = status === 'active' || status === 'trialing';
      await billingStore.setUserPlan(userId, {
        plan: isPaid ? 'paid' : 'free',
        status: status || (isPaid ? 'active' : 'free'),
        stripeCustomerId: customerId,
        stripeSubscriptionId: typeof obj.id === 'string' ? obj.id : null,
      });
      return;
    }

    if (type === 'customer.subscription.deleted') {
      const customerId = typeof obj.customer === 'string' ? obj.customer : null;
      const userId = obj.metadata?.userId || (await billingStore.getUserIdByCustomerId(customerId));
      if (!userId) return;
      await billingStore.setUserPlan(userId, {
        plan: 'free',
        status: 'canceled',
        stripeCustomerId: customerId,
        stripeSubscriptionId: typeof obj.id === 'string' ? obj.id : null,
      });
    }
  }

  async function handleWebhook(req, res) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed' });
      return;
    }
    let rawBody;
    try {
      rawBody = await readRawBody(req, MAX_WEBHOOK_BYTES);
    } catch (err) {
      const status = err.statusCode || 400;
      res.writeHead(status, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        connection: 'close',
      });
      res.end(JSON.stringify({ error: err.message }), () => req.destroy());
      return;
    }

    const sigCheck = verifyStripeSignature(rawBody, req.headers['stripe-signature'], webhookSecret, {
      toleranceSeconds,
      nowSeconds: Math.floor(now() / 1000),
    });
    if (!sigCheck.valid) {
      sendJson(res, 400, { error: sigCheck.error });
      return;
    }

    let event;
    try {
      event = JSON.parse(rawBody);
    } catch {
      sendJson(res, 400, { error: 'Invalid JSON payload' });
      return;
    }

    if (!event || typeof event.id !== 'string' || typeof event.type !== 'string') {
      sendJson(res, 400, { error: 'Invalid Stripe event' });
      return;
    }
    if (event.livemode === true) {
      sendJson(res, 400, { error: 'Live-mode events are rejected in test mode' });
      return;
    }

    if (await billingStore.hasProcessedEvent(event.id)) {
      sendJson(res, 200, { ok: true, duplicate: true });
      return;
    }

    await applyStripeEvent(event);
    await billingStore.markEventProcessed(event.id);
    sendJson(res, 200, { ok: true });
  }

  function handleRequest(req, res) {
    let parsed;
    try {
      parsed = new URL(req.url || '/', 'http://localhost');
    } catch {
      return false;
    }

    if (parsed.pathname === STRIPE_WEBHOOK_PATH) {
      handleWebhook(req, res);
      return true;
    }

    if (parsed.pathname === '/api/billing' && req.method === 'GET') {
      (async () => {
        if (!authStore) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        const verified = await authStore.verifyToken(parseBearerToken(req.headers.authorization));
        if (!verified) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        const record = await billingStore.getUserPlan(verified.user.id);
        sendJson(res, 200, {
          plan: record.plan,
          status: record.status,
          limits: getPlanLimits(record.plan),
        });
      })();
      return true;
    }

    if (parsed.pathname === '/api/billing/checkout' && req.method === 'POST') {
      (async () => {
        if (!authStore) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        const verified = await authStore.verifyToken(parseBearerToken(req.headers.authorization));
        if (!verified) {
          sendJson(res, 401, { error: 'Unauthorized' });
          return;
        }
        let body;
        try {
          body = JSON.parse(await readRawBody(req, MAX_CHECKOUT_BODY_BYTES));
        } catch {
          sendJson(res, 400, { error: 'Invalid JSON body' });
          return;
        }
        try {
          const session = await createCheckoutSession({
            userId: verified.user.id,
            userEmail: verified.user.email,
            successUrl: body?.successUrl,
            cancelUrl: body?.cancelUrl,
          });
          sendJson(res, 200, session);
        } catch (err) {
          sendJson(res, 400, { error: err.message });
        }
      })();
      return true;
    }

    return false;
  }

  return {
    createCheckoutSession,
    handleWebhook,
    handleRequest,
  };
}
