export const PLANS = Object.freeze({
  free: Object.freeze({
    id: 'free',
    maxActiveShares: 2,
    maxExpiryMs: 2 * 60 * 60 * 1000,
    maxCommentsPerShare: 50,
    maxBytesPerShare: 25 * 1024 * 1024,
    maxRequestsPerWindow: 60,
  }),
  paid: Object.freeze({
    id: 'paid',
    maxActiveShares: 25,
    maxExpiryMs: 7 * 24 * 60 * 60 * 1000,
    maxCommentsPerShare: 1000,
    maxBytesPerShare: 1024 * 1024 * 1024,
    maxRequestsPerWindow: 600,
  }),
});

export function getPlanLimits(planId) {
  return PLANS[planId] ?? PLANS.free;
}

export function checkShareLimit({
  plan = 'free',
  activeShareCount = 0,
  requestedExpiresAt,
  now = Date.now(),
}) {
  const limits = getPlanLimits(plan);

  if (activeShareCount >= limits.maxActiveShares) {
    return {
      allowed: false,
      code: 'plan_limit_shares',
      error: `${limits.id} plan allows at most ${limits.maxActiveShares} active share(s)`,
    };
  }

  if (requestedExpiresAt !== undefined && requestedExpiresAt !== null) {
    const expMs =
      requestedExpiresAt instanceof Date ? requestedExpiresAt.getTime() : Number(requestedExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= now) {
      return {
        allowed: false,
        code: 'invalid_expiry',
        error: 'expiresAt must be a valid future timestamp',
      };
    }
    if (expMs - now > limits.maxExpiryMs) {
      return {
        allowed: false,
        code: 'plan_limit_expiry',
        error: `${limits.id} plan limits share duration to ${Math.round(limits.maxExpiryMs / 3_600_000)}h`,
      };
    }
  }

  return { allowed: true, limits };
}

export function createMemoryBillingStore({ now = () => Date.now() } = {}) {
  const plansByUserId = new Map();
  const userIdByCustomerId = new Map();
  const processedEvents = new Set();

  async function getUserPlan(userId) {
    const existing = plansByUserId.get(userId);
    if (!existing) {
      return {
        userId,
        plan: 'free',
        status: 'free',
        stripeCustomerId: null,
        stripeSubscriptionId: null,
        updatedAt: null,
      };
    }
    return { ...existing };
  }

  async function setUserPlan(
    userId,
    { plan = 'free', status = plan, stripeCustomerId = null, stripeSubscriptionId = null }
  ) {
    if (!userId) throw new Error('userId is required');
    const resolvedPlan = plan === 'paid' ? 'paid' : 'free';
    const record = {
      userId,
      plan: resolvedPlan,
      status: String(status || resolvedPlan),
      stripeCustomerId: stripeCustomerId || null,
      stripeSubscriptionId: stripeSubscriptionId || null,
      updatedAt: new Date(now()).toISOString(),
    };
    plansByUserId.set(userId, record);
    if (stripeCustomerId) {
      userIdByCustomerId.set(stripeCustomerId, userId);
    }
    return { ...record };
  }

  async function getUserIdByCustomerId(stripeCustomerId) {
    if (!stripeCustomerId) return null;
    return userIdByCustomerId.get(stripeCustomerId) ?? null;
  }

  async function hasProcessedEvent(eventId) {
    return typeof eventId === 'string' && processedEvents.has(eventId);
  }

  async function markEventProcessed(eventId) {
    if (typeof eventId === 'string' && eventId) {
      if (processedEvents.size >= 10_000) {
        processedEvents.delete(processedEvents.values().next().value);
      }
      processedEvents.add(eventId);
    }
  }

  return {
    getUserPlan,
    setUserPlan,
    getUserIdByCustomerId,
    hasProcessedEvent,
    markEventProcessed,
  };
}
