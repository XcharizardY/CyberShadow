import { defineConfig } from 'vite';

export default defineConfig(() => {
  const CSP = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    "connect-src 'self'",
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
  };
});
