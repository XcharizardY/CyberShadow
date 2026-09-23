import { defineConfig, loadEnv } from 'vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const apiUrl = (env.VITE_API_URL || '').trim().replace(/\/+$/, '');
  const apiOrigin = apiUrl ? new URL(apiUrl).origin : '';
  const apiProxyTarget = env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:8000';
  const connectSources = [
    "'self'",
    ...(apiOrigin ? [apiOrigin] : []),
    'ws://localhost:5173',
    'ws://127.0.0.1:5173',
    'ws://localhost:5175',
    'ws://127.0.0.1:5175',
  ];
  const CSP = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    `connect-src ${connectSources.join(' ')}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');

  return {
    plugins: [{
      name: 'cybershadow-csp',
      transformIndexHtml(html) {
        return html.replace('__CYBERSHADOW_CSP__', CSP);
      },
    }],
    server: {
      proxy: {
        '/api': { target: apiProxyTarget },
        '/health': { target: apiProxyTarget },
      },
      headers: {
        'Content-Security-Policy': CSP,
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      },
    },
  };
});
