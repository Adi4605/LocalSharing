import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';
import { startShare } from '../src/cli.js';
import { startTunnel } from '../src/tunnel.js';

function createFakeChild() {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.exitCode = null;
  child.signalCode = null;
  child.killedWith = [];
  child.kill = (signal) => {
    child.killedWith.push(signal);
    if (child.exitCode !== null || child.signalCode !== null) return false;
    child.signalCode = signal;
    setImmediate(() => child.emit('exit', null, signal));
    return true;
  };
  return child;
}

describe('tunnel adapter', () => {
  it('starts cloudflared, parses split URL from stderr, and closes cleanly', async () => {
    let seenCmd;
    let seenArgs;
    const child = createFakeChild();

    const tunnel = await startTunnel('http://127.0.0.1:4321', {
      spawnFn: (cmd, args) => {
        seenCmd = cmd;
        seenArgs = args;
        setImmediate(() => {
          child.stderr.write('Your quick Tunnel has been created! https://ab-');
          setImmediate(() => {
            child.stderr.write('cd.trycloudflare.com\n');
          });
        });
        return child;
      },
    });

    assert.equal(seenCmd, 'cloudflared');
    assert.deepEqual(seenArgs, ['tunnel', '--url', 'http://127.0.0.1:4321']);
    assert.equal(tunnel.url, 'https://ab-cd.trycloudflare.com');

    await tunnel.close();
    assert.deepEqual(child.killedWith, ['SIGTERM']);

    // Idempotent second close
    await tunnel.close();
    assert.deepEqual(child.killedWith, ['SIGTERM']);
  });

  it('rejects cleanly when cloudflared is missing', async () => {
    const child = createFakeChild();

    await assert.rejects(
      startTunnel('http://127.0.0.1:4321', {
        spawnFn: () => {
          setImmediate(() => {
            const err = new Error('spawn ENOENT');
            err.code = 'ENOENT';
            child.emit('error', err);
          });
          return child;
        },
      }),
      /not found in PATH/i
    );
  });

  it('rejects when cloudflared exits before printing a URL', async () => {
    const child = createFakeChild();

    await assert.rejects(
      startTunnel('http://127.0.0.1:4321', {
        spawnFn: () => {
          setImmediate(() => {
            child.stderr.write('failed to connect');
            child.exitCode = 1;
            child.emit('exit', 1, null);
          });
          return child;
        },
      }),
      /exited before providing a URL \(code 1, signal null\): failed to connect/
    );
  });

  it('invokes onExit only for unexpected post-start exits', async () => {
    const child = createFakeChild();
    let exitInfo = null;

    const tunnel = await startTunnel('http://127.0.0.1:4321', {
      onExit: (code, signal) => {
        exitInfo = { code, signal };
      },
      spawnFn: () => {
        setImmediate(() => {
          child.stderr.write('https://live-test.trycloudflare.com\n');
        });
        return child;
      },
    });

    child.exitCode = 2;
    child.emit('exit', 2, null);
    assert.deepEqual(exitInfo, { code: 2, signal: null });
    await tunnel.close();
  });

  it('rejects unknown tunnel providers', () => {
    assert.throws(() => startTunnel('http://127.0.0.1:4321', { provider: 'nope' }), /Unknown tunnel provider/);
  });

  it('startShare starts proxy and tunnel together and shuts both down on close', async () => {
    const upstream = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ url: req.url, host: req.headers.host }));
    });
    const upstreamPort = await new Promise((resolve) => {
      upstream.listen(0, '127.0.0.1', () => resolve(upstream.address().port));
    });

    let capturedLocalUrl = null;
    let tunnelClosed = false;

    const session = await startShare(upstreamPort, {
      startTunnel: async (localUrl) => {
        capturedLocalUrl = localUrl;
        return {
          url: 'https://share-test.trycloudflare.com',
          close: async () => {
            tunnelClosed = true;
          },
        };
      },
    });

    try {
      assert.equal(capturedLocalUrl, session.proxyUrl);
      assert.equal(session.tunnelUrl, 'https://share-test.trycloudflare.com');

      const login = await fetch(`${session.proxyUrl}/__share/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: session.password }),
      });
      assert.equal(login.status, 200);
      const cookie = login.headers.get('set-cookie').split(';')[0];

      const res = await fetch(`${session.proxyUrl}/ping`, { headers: { Cookie: cookie } });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.url, '/ping');
      assert.equal(body.host, `127.0.0.1:${upstreamPort}`);

      await session.close();
      assert.equal(tunnelClosed, true);
      await assert.rejects(fetch(`${session.proxyUrl}/ping`, { headers: { Cookie: cookie } }));
    } finally {
      await session.close();
      upstream.closeAllConnections?.();
      await new Promise((resolve) => upstream.close(resolve));
    }
  });

  it('startShare closes proxy if tunnel fails to start', async () => {
    let closedAfterError = false;
    await assert.rejects(
      startShare(4000, {
        startTunnel: async (localUrl) => {
          const err = new Error('boom');
          err.localUrl = localUrl;
          throw err;
        },
      }),
      (err) => {
        closedAfterError = Boolean(err.localUrl);
        return err.message === 'boom';
      }
    );
    assert.equal(closedAfterError, true);
  });
});
