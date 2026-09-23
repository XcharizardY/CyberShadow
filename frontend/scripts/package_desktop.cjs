// Assemble the built frontend and frozen API into one Electron Windows distribution.
const { packager } = require('@electron/packager');
const path = require('node:path');

async function main() {
  const payload = process.env.CYBERSHADOW_DESKTOP_PAYLOAD_DIR;
  if (!payload) throw new Error('CYBERSHADOW_DESKTOP_PAYLOAD_DIR must point to the prepared backend/frontend payload.');

  await packager({
    dir: path.resolve(__dirname, '..'),
    out: path.resolve(__dirname, '..', '..', 'dist', 'desktop'),
    name: 'CyberShadow',
    appVersion: '0.2.0',
    icon: path.resolve(__dirname, '..', 'desktop', 'cybershadow.ico'),
    platform: 'win32',
    arch: 'x64',
    overwrite: true,
    prune: true,
    asar: true,
    extraResource: [path.resolve(payload)],
    appCopyright: 'Copyright CyberShadow',
  });
}

main().catch((error) => {
  console.error(`Windows desktop packaging failed: ${error.message}`);
  process.exitCode = 1;
});
