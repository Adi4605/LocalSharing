import assert from 'node:assert/strict';
import http from 'node:http';
import { afterEach, describe, it } from 'node:test';
import { PLANS, checkShareLimit, createMemoryBillingStore, getPlanLimits } from '../src/billing/plans.js';
import {
  STRIPE_WEBHOOK_PATH,
  createStripeService,
  signStripePayloadForTest,
  verifyStripeSignature,
} from '../src/billing/stripe.js';
import { createMemoryAuthStore } from '../src/relay/auth-store.js';
import { createRelayServer } from '../src/relay/server.js';
import { startTunnel } from '../src/tunnel.js';

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

describe('free/paid plans and Stripe test-mode billing with verified webhooks', () => {
  const cleanups = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()();
    }
  });

  it('defines free and paid limits and rejects live Stripe keys', () => {
    assert.ok(PLANS.free.maxActiveShares < PLANS.paid.maxActiveShares);
    assert.ok(PLANS.free.maxExpiryMs < PLANS.paid.maxExpiryMs);
    assert.ok(PLANS.free.maxCommentsPerShare < PLANS.paid.maxCommentsPerShare);
    assert.equal(getPlanLimits('unknown').id, 'free');

    const now = 1_000_000;
    assert.equal(checkShareLimit({ plan: 'free', activeShareCount: 2, now }).allowed, false);
    assert.equal(
      checkShareLimit({ plan: 'free', activeShareCount: 0, requestedExpiresAt: now + 5 * 3600_000, now }).allowed,
      false
    );
    assert.equal(
      checkShareLimit({ plan: 'paid', activeShareCount: 2, requestedExpiresAt: now + 5 * 3600_000, now }).allowed,
      true
    );

    assert.throws(
      () =>
        createStripeService({
          secretKey: 'sk_live_not_allowed',
          billingStore: createMemoryBillingStore(),
        }),
      /sk_test_/
    );
  });

  it('verifies Stripe HMAC signatures and rejects tampered or stale webhooks', () => {
    const secret = 'whsec_test_secret_123';
    const body = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed' });
    const nowSec = 1_700_000_000;

    const validHeader = signStripePayloadForTest(body, secret, nowSec);
    assert.equal(verifyStripeSignature(body, validHeader, secret, { nowSeconds: nowSec }).valid, true);
    assert.equal(verifyStripeSignature(`${body} `, validHeader, secret, { nowSeconds: nowSec }).valid, false);
    assert.equal(verifyStripeSignature(body, '', secret, { nowSeconds: nowSec }).valid, false);

    const staleHeader = signStripePayloadForTest(body, secret, nowSec - 600);
    assert.equal(verifyStripeSignature(body, staleHeader, secret, { nowSeconds: nowSec }).valid, false);
  });

  it('enforces plan limits on relay and upgrades/downgrades via verified test-mode webhooks', async () => {
    const upstream = http.createServer((req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    const upstreamPort = await listen(upstream);
    cleanups.push(() => close(upstream));

    const authStore = createMemoryAuthStore();
    const billingStore = createMemoryBillingStore();
    const alice = await authStore.upsertGithubUser({
      githubId: 7,
      login: 'alice',
      email: 'alice@example.com',
    });
    const aliceTok = await authStore.issueToken(alice.id, 'cli');

    const webhookSecret = 'whsec_relay_test_456';
    const stripe = createStripeService({
      secretKey: 'sk_test_fake_key',
      webhookSecret,
      priceId: 'price_test_pro',
      billingStore,
      authStore,
      fetchFn: async (url, init) => {
        assert.equal(url, 'https://api.stripe.com/v1/checkout/sessions');
        assert.equal(init.headers.authorization, 'Bearer sk_test_fake_key');
        return new Response(
          JSON.stringify({ id: 'cs_test_1', url: 'https://checkout.stripe.com/test/1', livemode: false }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      },
    });

    const relay = createRelayServer({
      baseDomain: 'share.local',
      scheme: 'http',
      authStore,
      billingStore,
      billing: stripe,
      pingIntervalMs: 0,
    });
    const relayPort = await listen(relay.server);
    cleanups.push(() => close(relay.server));

    // Billing endpoint requires auth.
    assert.equal((await fetch(`http://127.0.0.1:${relayPort}/api/billing`)).status, 401);

    const planRes = await (
      await fetch(`http://127.0.0.1:${relayPort}/api/billing`, {
        headers: { Authorization: `Bearer ${aliceTok.token}` },
      })
    ).json();
    assert.equal(planRes.plan, 'free');

    // Checkout session created in test mode.
    const checkoutRes = await fetch(`http://127.0.0.1:${relayPort}/api/billing/checkout`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceTok.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        successUrl: 'https://app.share.example.com/ok',
        cancelUrl: 'https://app.share.example.com/cancel',
      }),
    });
    assert.equal(checkoutRes.status, 200);
    assert.equal((await checkoutRes.json()).sessionId, 'cs_test_1');

    // Free plan allows 2 active shares; 3rd share is blocked.
    const t1 = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      token: aliceTok.token,
      reconnect: false,
    });
    cleanups.push(() => t1.close());
    const t2 = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      token: aliceTok.token,
      reconnect: false,
    });
    cleanups.push(() => t2.close());

    await assert.rejects(
      startTunnel(`http://127.0.0.1:${upstreamPort}`, {
        provider: 'relay',
        relayUrl: `ws://127.0.0.1:${relayPort}`,
        token: aliceTok.token,
        reconnect: false,
      }),
      /plan allows at most 2/i
    );

    // Rejects unsigned webhook and live-mode webhook.
    const unsignedPayload = JSON.stringify({
      id: 'evt_bad',
      livemode: false,
      type: 'checkout.session.completed',
      data: { object: { client_reference_id: alice.id, customer: 'cus_1', subscription: 'sub_1' } },
    });
    assert.equal(
      (
        await fetch(`http://127.0.0.1:${relayPort}${STRIPE_WEBHOOK_PATH}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: unsignedPayload,
        })
      ).status,
      400
    );

    const livePayload = JSON.stringify({
      id: 'evt_live',
      livemode: true,
      type: 'checkout.session.completed',
      data: { object: { client_reference_id: alice.id, customer: 'cus_1', subscription: 'sub_1' } },
    });
    assert.equal(
      (
        await fetch(`http://127.0.0.1:${relayPort}${STRIPE_WEBHOOK_PATH}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'stripe-signature': signStripePayloadForTest(livePayload, webhookSecret),
          },
          body: livePayload,
        })
      ).status,
      400
    );

    // Signed test-mode webhook upgrades Alice to paid (and duplicate replay is ignored).
    const upgradePayload = JSON.stringify({
      id: 'evt_upgrade_1',
      livemode: false,
      type: 'checkout.session.completed',
      data: { object: { client_reference_id: alice.id, customer: 'cus_1', subscription: 'sub_1' } },
    });
    const upgradeSig = signStripePayloadForTest(upgradePayload, webhookSecret);
    const upgradeRes = await fetch(`http://127.0.0.1:${relayPort}${STRIPE_WEBHOOK_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': upgradeSig },
      body: upgradePayload,
    });
    assert.equal(upgradeRes.status, 200);

    const dupRes = await fetch(`http://127.0.0.1:${relayPort}${STRIPE_WEBHOOK_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'stripe-signature': upgradeSig },
      body: upgradePayload,
    });
    assert.equal(dupRes.status, 200);
    assert.equal((await dupRes.json()).duplicate, true);

    // Alice can now open a 3rd active share with >2h expiry.
    const t3 = await startTunnel(`http://127.0.0.1:${upstreamPort}`, {
      provider: 'relay',
      relayUrl: `ws://127.0.0.1:${relayPort}`,
      token: aliceTok.token,
      expiresAt: Date.now() + 24 * 3600_000,
      reconnect: false,
    });
    cleanups.push(() => t3.close());
    assert.equal(relay.getActiveShareCount(), 3);

    // Subscription deletion downgrades Alice back to free.
    const deletePayload = JSON.stringify({
      id: 'evt_del_1',
      livemode: false,
      type: 'customer.subscription.deleted',
      data: { object: { id: 'sub_1', customer: 'cus_1', status: 'canceled' } },
    });
    const delRes = await fetch(`http://127.0.0.1:${relayPort}${STRIPE_WEBHOOK_PATH}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'stripe-signature': signStripePayloadForTest(deletePayload, webhookSecret),
      },
      body: deletePayload,
    });
    assert.equal(delRes.status, 200);
    assert.equal((await billingStore.getUserPlan(alice.id)).plan, 'free');
  });
});
