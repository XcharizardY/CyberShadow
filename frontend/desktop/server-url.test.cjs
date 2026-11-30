const test = require('node:test');
const assert = require('node:assert/strict');
const { validateCompanyServerUrl } = require('./server-url.cjs');

test('accepts HTTPS origins and normalizes the trailing slash', () => {
  assert.equal(validateCompanyServerUrl(' https://company.example.com/ '), 'https://company.example.com');
  assert.equal(validateCompanyServerUrl('https://company.example.com:8443'), 'https://company.example.com:8443');
});

test('allows plaintext only for loopback development servers', () => {
  assert.equal(validateCompanyServerUrl('http://localhost:8000'), 'http://localhost:8000');
  assert.equal(validateCompanyServerUrl('http://127.0.0.1:8000'), 'http://127.0.0.1:8000');
  assert.equal(validateCompanyServerUrl('http://[::1]:8000'), 'http://[::1]:8000');
});

test('rejects non-HTTPS public origins and non-network schemes', () => {
  assert.throws(() => validateCompanyServerUrl('http://company.example.com'), /must use HTTPS/);
  assert.throws(() => validateCompanyServerUrl('file:///C:/private'), /must use HTTPS/);
});

test('rejects credentials, paths, queries, fragments, malformed values and oversized values', () => {
  for (const value of [
    'https://user:password@company.example.com',
    'https://company.example.com/app',
    'https://company.example.com/?token=x',
    'https://company.example.com/#section',
    'not an address',
    `https://${'a'.repeat(2050)}.example.com`,
  ]) assert.throws(() => validateCompanyServerUrl(value));
});
