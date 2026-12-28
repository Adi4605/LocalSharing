import { spawn } from 'node:child_process';

const TRY_CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i;

export function startCloudflaredTunnel(
  localUrl,
  { bin = 'cloudflared', spawnFn = spawn, timeoutMs = 30000, onExit } = {}
) {
  return new Promise((resolve, reject) => {
    const child = spawnFn(bin, ['tunnel', '--url', localUrl], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let settled = false;
    let exited = false;
    let closing = false;
    let outputTail = '';
    let closePromise = null;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      close().finally(() => {
        reject(new Error(`Timed out waiting for cloudflared tunnel URL after ${timeoutMs}ms`));
      });
    }, timeoutMs);
    timer.unref?.();

    function close() {
      if (closePromise) return closePromise;
      closing = true;
      clearTimeout(timer);

      if (exited || child.exitCode !== null || child.signalCode !== null) {
        closePromise = Promise.resolve();
        return closePromise;
      }

      closePromise = new Promise((done) => {
        const forceTimer = setTimeout(() => {
          if (!exited && child.exitCode === null && child.signalCode === null) {
            child.kill('SIGKILL');
          }
        }, 5000);
        forceTimer.unref?.();

        const finish = () => {
          clearTimeout(forceTimer);
          done();
        };

        child.once('exit', finish);
        child.once('error', finish);
        if (!child.kill('SIGTERM')) {
          finish();
        }
      });

      return closePromise;
    }

    function handleChunk(chunk) {
      const text = chunk.toString('utf8');
      if (settled) return;

      outputTail = (outputTail + text).slice(-2000);
      const match = outputTail.match(TRY_CLOUDFLARE_URL_RE);
      if (match) {
        settled = true;
        clearTimeout(timer);
        resolve({ url: match[0], close });
      }
    }

    child.stdout?.on('data', handleChunk);
    child.stderr?.on('data', handleChunk);

    child.once('error', (err) => {
      exited = true;
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        const message =
          err.code === 'ENOENT'
            ? `${bin} not found in PATH. Install cloudflared to create a public tunnel.`
            : err.message;
        reject(new Error(message, { cause: err }));
      }
    });

    child.once('exit', (code, signal) => {
      exited = true;
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        const detail = outputTail.trim();
        reject(
          new Error(
            `cloudflared exited before providing a URL (code ${code}, signal ${signal})${detail ? `: ${detail}` : ''}`
          )
        );
        return;
      }
      if (!closing && onExit) {
        onExit(code, signal);
      }
    });
  });
}
