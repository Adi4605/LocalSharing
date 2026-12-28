import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_CREDENTIALS_PATH = path.join(os.homedir(), '.localsharing', 'credentials.json');

export function saveCredentials(filePath = DEFAULT_CREDENTIALS_PATH, { relayUrl, token, login }) {
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${resolved}.tmp`;
  const payload = `${JSON.stringify({ relayUrl, token, login, savedAt: new Date().toISOString() }, null, 2)}\n`;
  fs.writeFileSync(tmp, payload, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, resolved);
  try {
    fs.chmodSync(resolved, 0o600);
  } catch {
    // Best-effort on Windows.
  }
  return resolved;
}

export function loadCredentials(filePath = DEFAULT_CREDENTIALS_PATH) {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    if (!parsed || typeof parsed.token !== 'string' || !parsed.token) return null;
    return parsed;
  } catch {
    return null;
  }
}
