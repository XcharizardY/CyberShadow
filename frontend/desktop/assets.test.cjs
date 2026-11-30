const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { resolveDesktopAsset } = require('./assets.cjs');

test('resolves paths beneath the bundled frontend', () => {
  assert.equal(resolveDesktopAsset('C:/CyberShadow/frontend', '/assets/app.js'), path.resolve('C:/CyberShadow/frontend/assets/app.js'));
  assert.equal(resolveDesktopAsset('C:/CyberShadow/frontend', '/'), path.resolve('C:/CyberShadow/frontend/index.html'));
});

test('rejects plain and encoded traversal outside the bundled frontend', () => {
  for (const pathname of ['/../../secret.txt', '/%2e%2e/%2e%2e/secret.txt', '/%5c%5csecret.txt']) {
    assert.throws(() => resolveDesktopAsset('C:/CyberShadow/frontend', pathname));
  }
});

test('rejects malformed percent encoding', () => {
  assert.throws(() => resolveDesktopAsset('C:/CyberShadow/frontend', '/assets/%2'));
});
