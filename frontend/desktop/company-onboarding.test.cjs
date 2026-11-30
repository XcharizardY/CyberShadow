const test = require('node:test');
const assert = require('node:assert/strict');

const onboardingModule = import('../src/company-onboarding.mjs');

function memoryStorage() {
  const values = new Map();
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
  };
}

test('uses one dismissal key for equivalent Company origins and keeps accounts separate', async () => {
  const { companyGettingStartedKey } = await onboardingModule;
  assert.equal(companyGettingStartedKey('https://company.example.com/', 4), companyGettingStartedKey('https://COMPANY.example.com', 4));
  assert.notEqual(companyGettingStartedKey('https://company.example.com', 4), companyGettingStartedKey('https://company.example.com', 5));
  assert.notEqual(companyGettingStartedKey('https://company.example.com', 4), companyGettingStartedKey('https://other.example.com', 4));
});

test('remembers dismissal only for the matching account on the matching server', async () => {
  const { dismissCompanyGettingStarted, isCompanyGettingStartedDismissed } = await onboardingModule;
  const storage = memoryStorage();
  const getStorage = () => storage;

  assert.equal(isCompanyGettingStartedDismissed('https://company.example.com', 4, getStorage), false);
  assert.equal(dismissCompanyGettingStarted('https://company.example.com', 4, getStorage), true);
  assert.equal(isCompanyGettingStartedDismissed('https://company.example.com', 4, getStorage), true);
  assert.equal(isCompanyGettingStartedDismissed('https://company.example.com', 5, getStorage), false);
  assert.equal(isCompanyGettingStartedDismissed('https://other.example.com', 4, getStorage), false);
});

test('storage access failures leave the guide available and do not block dismissal', async () => {
  const { dismissCompanyGettingStarted, isCompanyGettingStartedDismissed } = await onboardingModule;
  const unavailable = () => { throw new Error('storage unavailable'); };
  assert.equal(isCompanyGettingStartedDismissed('https://company.example.com', 4, unavailable), false);
  assert.equal(dismissCompanyGettingStarted('https://company.example.com', 4, unavailable), false);
  assert.equal(isCompanyGettingStartedDismissed('https://company.example.com', 4, () => ({ getItem() { throw new Error('blocked'); } })), false);
  assert.equal(dismissCompanyGettingStarted('https://company.example.com', 4, () => ({ setItem() { throw new Error('quota'); } })), false);
});

test('keeps an empty API origin separate from an explicit Company origin', async () => {
  const { companyGettingStartedKey } = await onboardingModule;
  assert.notEqual(companyGettingStartedKey('', 4), companyGettingStartedKey('http://localhost:8000', 4));
});

test('does not claim a dismissal was saved when storage is unavailable', async () => {
  const { dismissCompanyGettingStarted } = await onboardingModule;
  assert.equal(dismissCompanyGettingStarted('https://company.example.com', 4, () => undefined), false);
});
