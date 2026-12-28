import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { describe, it } from 'node:test';

describe('publish-ready CLI package, landing page, and draft legal docs', () => {
  it('CLI package downloads zero runtime dependencies and has no install scripts', () => {
    const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));

    assert.equal(pkg.engines?.node, '>=20');
    assert.equal(pkg.bin?.share, './src/cli.js');
    assert.ok(fs.existsSync(pkg.bin.share));

    // Zero runtime dependencies — CLI downloads nothing unexpected.
    assert.equal(Object.keys(pkg.dependencies || {}).length, 0);

    // No lifecycle scripts that execute code on install.
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish']) {
      assert.equal(pkg.scripts?.[hook], undefined, `Unexpected lifecycle script: ${hook}`);
    }

    assert.ok(Array.isArray(pkg.files) && pkg.files.length > 0);
    assert.equal(pkg.peerDependenciesMeta?.pg?.optional, true);

    // Verify npm pack tarball excludes secrets, tests, migrations, deploy, and site.
    const packCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    const rawPack = execFileSync(packCmd, ['pack', '--dry-run', '--json'], {
      encoding: 'utf8',
      shell: process.platform === 'win32',
    });
    const packInfo = JSON.parse(rawPack)[0];
    const packedPaths = packInfo.files.map((f) => f.path);
    assert.ok(packedPaths.includes('src/cli.js'));
    assert.ok(packedPaths.includes('src/proxy.js'));
    assert.ok(packedPaths.includes('src/tunnels/relay.js'));
    for (const forbidden of ['.env', '.env.example', 'comments.json', 'test/', 'deploy/', 'scripts/', 'migrations/', 'site/']) {
      assert.equal(
        packedPaths.some((p) => p === forbidden || p.startsWith(forbidden)),
        false,
        `Forbidden path found in tarball: ${forbidden}`
      );
    }
  });

  it('landing page has no external scripts/CDNs and legal docs are clearly marked as draft for review', () => {
    const indexHtml = fs.readFileSync('site/index.html', 'utf8');
    const privacyHtml = fs.readFileSync('site/privacy.html', 'utf8');
    const termsHtml = fs.readFileSync('site/terms.html', 'utf8');
    const css = fs.readFileSync('site/styles.css', 'utf8');

    assert.ok(css.length > 100);
    for (const html of [indexHtml, privacyHtml, termsHtml]) {
      assert.doesNotMatch(html, /<script\b/i);
      assert.doesNotMatch(html, /https?:\/\/(?!relay\.share\.example\.com)/i);
    }

    assert.match(indexHtml, /privacy\.html/);
    assert.match(indexHtml, /terms\.html/);

    assert.match(privacyHtml, /DRAFT/i);
    assert.match(privacyHtml, /LEGAL REVIEW/i);
    assert.match(termsHtml, /DRAFT/i);
    assert.match(termsHtml, /LEGAL REVIEW/i);
  });
});
