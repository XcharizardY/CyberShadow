// Assemble the built frontend and frozen API into one Electron Windows distribution.
const { packager } = require('@electron/packager');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function findCachedElectronZip(root, filename) {
  if (!fs.existsSync(root)) return undefined;
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const candidate = path.join(root, entry.name);
    if (entry.isFile() && entry.name === filename) return root;
    if (entry.isDirectory()) {
      const found = findCachedElectronZip(candidate, filename);
      if (found) return found;
    }
  }
  return undefined;
}

async function main() {
  const payload = process.env.CYBERSHADOW_DESKTOP_PAYLOAD_DIR;
  if (!payload) throw new Error('CYBERSHADOW_DESKTOP_PAYLOAD_DIR must point to the prepared backend/frontend payload.');

  const electronVersion = require('electron/package.json').version;
  const electronZip = `electron-v${electronVersion}-win32-x64.zip`;
  const cacheRoots = process.platform === 'win32'
    ? [
      process.env.ELECTRON_CACHE,
      path.join(process.env.LOCALAPPDATA || '', 'electron', 'Cache'),
      path.join(os.homedir(), 'AppData', 'Local', 'electron', 'Cache'),
    ].filter(Boolean)
    : [process.env.ELECTRON_CACHE, path.join(os.homedir(), '.cache', 'electron')].filter(Boolean);
  const electronZipDir = cacheRoots
    .map((root) => findCachedElectronZip(root, electronZip))
    .find(Boolean);
  if (electronZipDir) console.log(`Using cached Electron ${electronVersion} from ${electronZipDir}`);

  await packager({
    dir: path.resolve(__dirname, '..'),
    out: path.resolve(__dirname, '..', '..', 'dist', 'desktop'),
    name: 'CyberShadow',
    appVersion: '0.2.0',
    electronVersion,
    electronZipDir,
    icon: path.resolve(__dirname, '..', 'desktop', 'cybershadow.ico'),
    platform: 'win32',
    arch: 'x64',
    overwrite: true,
    prune: true,
    asar: true,
    // A developer's .env.local must never be copied into an app shared with other people.
    ignore: [new RegExp('[/\\\\]\\.env(?:\\..*)?$', 'i')],
    extraResource: [path.resolve(payload)],
    appCopyright: 'Copyright CyberShadow',
  });
}

main().catch((error) => {
  console.error(`Windows desktop packaging failed: ${error.message}`);
  process.exitCode = 1;
});
