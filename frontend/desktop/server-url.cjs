function validateCompanyServerUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) throw new Error('Enter a valid Company server address.');
  let parsed;
  try { parsed = new URL(value.trim()); } catch { throw new Error('Enter a valid Company server address, such as https://company.example.com.'); }
  const localHost = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname.toLowerCase());
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && localHost)) {
    throw new Error('Company servers must use HTTPS. HTTP is allowed only for localhost testing.');
  }
  if (!parsed.hostname || parsed.username || parsed.password || !['', '/'].includes(parsed.pathname) || parsed.search || parsed.hash) {
    throw new Error('Enter only the server origin, without a path, username, password, or extra address values.');
  }
  return parsed.origin;
}

module.exports = { validateCompanyServerUrl };
