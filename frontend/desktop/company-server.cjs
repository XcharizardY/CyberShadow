const COMPANY_PROVIDERS_PATH = '/api/v1/auth/providers';
const CONNECTION_TIMEOUT_MS = 10_000;

function unreachableMessage(error) {
  if (error?.name === 'TimeoutError' || error?.name === 'AbortError') {
    return 'The connection took too long. Check the server address and try again.';
  }
  return 'CyberShadow could not reach that server. Check the address and your internet connection, then try again.';
}

async function confirmCompanyServer(origin, fetchImpl = globalThis.fetch) {
  let response;
  try {
    response = await fetchImpl(`${origin}${COMPANY_PROVIDERS_PATH}`, {
      headers: { Accept: 'application/json' },
      cache: 'no-store',
      signal: AbortSignal.timeout(CONNECTION_TIMEOUT_MS),
    });
  } catch (error) {
    throw new Error(unreachableMessage(error));
  }

  if (!response.ok) {
    throw new Error('CyberShadow could not verify that server. Check the address with your company administrator.');
  }

  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error('That address did not return a valid CyberShadow response. Check it with your company administrator.');
  }

  if (result?.workspace_type !== 'COMPANY') {
    throw new Error('That server is not set up as a Company workspace. Check the address with your company administrator.');
  }
  return true;
}

module.exports = { confirmCompanyServer };
