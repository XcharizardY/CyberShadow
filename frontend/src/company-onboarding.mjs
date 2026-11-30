const DISMISSED_VALUE = 'dismissed';
const KEY_PREFIX = 'cybershadow:company-getting-started';

export function companyGettingStartedKey(companyOrigin, userId) {
  let origin = String(companyOrigin || '').trim();
  try {
    origin = new URL(origin).origin;
  } catch {
    // Keep a non-URL development origin isolated instead of sharing one empty key.
  }
  return `${KEY_PREFIX}:${encodeURIComponent(origin)}:${encodeURIComponent(String(userId))}`;
}

export function isCompanyGettingStartedDismissed(companyOrigin, userId, getStorage = () => globalThis.localStorage) {
  try {
    return getStorage()?.getItem(companyGettingStartedKey(companyOrigin, userId)) === DISMISSED_VALUE;
  } catch {
    return false;
  }
}

export function dismissCompanyGettingStarted(companyOrigin, userId, getStorage = () => globalThis.localStorage) {
  try {
    const storage = getStorage();
    if (!storage) return false;
    storage.setItem(companyGettingStartedKey(companyOrigin, userId), DISMISSED_VALUE);
    return true;
  } catch {
    return false;
  }
}
