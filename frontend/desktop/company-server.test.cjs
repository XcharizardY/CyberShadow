const test = require('node:test');
const assert = require('node:assert/strict');
const { confirmCompanyServer } = require('./company-server.cjs');

const companyResponse = { ok: true, json: async () => ({ workspace_type: 'COMPANY' }) };

test('accepts a Company API and does not cache the provider check', async () => {
  let request;
  await confirmCompanyServer('https://company.example.com', async (...args) => {
    request = args;
    return companyResponse;
  });
  assert.equal(request[0], 'https://company.example.com/api/v1/auth/providers');
  assert.equal(request[1].cache, 'no-store');
  assert.equal(request[1].headers.Accept, 'application/json');
  assert.equal(request[1].signal.aborted, false);
});

test('rejects a reachable server that is not a Company workspace', async () => {
  await assert.rejects(
    confirmCompanyServer('https://company.example.com', async () => ({
      ok: true,
      json: async () => ({ workspace_type: 'PERSONAL' }),
    })),
    /not set up as a Company workspace/,
  );
});

test('reports non-CyberShadow HTTP responses without saving or exposing response contents', async () => {
  await assert.rejects(
    confirmCompanyServer('https://company.example.com', async () => ({ ok: false, status: 404, json: async () => ({ detail: 'internal path' }) })),
    (error) => error.message.includes('could not verify') && !error.message.includes('internal path'),
  );
});

test('reports malformed server responses as a correctable address error', async () => {
  await assert.rejects(
    confirmCompanyServer('https://company.example.com', async () => ({ ok: true, json: async () => { throw new SyntaxError('bad json'); } })),
    /did not return a valid CyberShadow response/,
  );
});

test('gives a retry message when the server cannot be reached', async () => {
  await assert.rejects(
    confirmCompanyServer('https://company.example.com', async () => { throw new TypeError('fetch failed'); }),
    /could not reach that server.*try again/,
  );
});

test('gives a shorter timeout message when a check expires', async () => {
  await assert.rejects(
    confirmCompanyServer('https://company.example.com', async () => { throw Object.assign(new Error('timed out'), { name: 'TimeoutError' }); }),
    /connection took too long.*try again/,
  );
});
