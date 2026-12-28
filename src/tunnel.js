import { startCloudflaredTunnel } from './tunnels/cloudflared.js';
import { startRelayTunnel } from './tunnels/relay.js';

const providers = {
  cloudflared: startCloudflaredTunnel,
  relay: startRelayTunnel,
};

export function startTunnel(localUrl, { provider = 'cloudflared', ...options } = {}) {
  const start = providers[provider];
  if (!start) {
    throw new Error(`Unknown tunnel provider: ${provider}`);
  }
  return start(localUrl, options);
}
