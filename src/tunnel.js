import { startCloudflaredTunnel } from './tunnels/cloudflared.js';

const providers = {
  cloudflared: startCloudflaredTunnel,
};

export function startTunnel(localUrl, { provider = 'cloudflared', ...options } = {}) {
  const start = providers[provider];
  if (!start) {
    throw new Error(`Unknown tunnel provider: ${provider}`);
  }
  return start(localUrl, options);
}
