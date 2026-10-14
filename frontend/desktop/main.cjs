// Electron owns the sandboxed desktop window and manages the loopback-only API child.
const { app, BrowserWindow, safeStorage } = require('electron');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

// Set this before app readiness so the database and protected secret use a stable, readable folder name.
app.setName('CyberShadow');
app.setAppUserModelId('com.cybershadow.desktop');

let serverProcess;
let appWindow;
let apiOrigin;
let startupToken;

// Keep operating-system launch variables needed by Python while dropping unrelated parent secrets.
function childEnvironment() {
  const inherited = {};
  for (const key of ['PATH', 'Path', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE']) {
    if (process.env[key]) inherited[key] = process.env[key];
  }
  return inherited;
}

function localSecrets() {
  // Persist only an OS-protected secret so sessions remain valid after the desktop app restarts.
  const secretFile = path.join(app.getPath('userData'), 'desktop-secret.bin');
  if (fs.existsSync(secretFile)) return safeStorage.decryptString(fs.readFileSync(secretFile));
  if (!safeStorage.isEncryptionAvailable()) throw new Error('Windows credential protection is unavailable.');
  const secret = crypto.randomBytes(48).toString('base64url');
  fs.writeFileSync(secretFile, safeStorage.encryptString(secret), { mode: 0o600 });
  return secret;
}

async function unusedPort() {
  return await new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const port = probe.address().port;
      probe.close((error) => error ? reject(error) : resolve(port));
    });
  });
}

function serverCommand(port) {
  if (app.isPackaged) {
    const bundled = path.join(process.resourcesPath, 'desktop-payload', 'backend', 'CyberShadowServer.exe');
    return { command: bundled, args: ['--port', String(port)], cwd: app.getPath('userData') };
  }
  const workspace = path.resolve(__dirname, '..', '..');
  return {
    command: process.env.PYTHON || 'python',
    args: ['-m', 'app.desktop_server', '--port', String(port)],
    cwd: workspace,
    env: { ...childEnvironment(), PYTHONPATH: path.join(workspace, 'backend') },
  };
}

async function waitForServer(url) {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (serverProcess?.exitCode !== null && serverProcess?.exitCode !== undefined) {
      throw new Error('The local CyberShadow service stopped during startup.');
    }
    try {
      const response = await fetch(url, {
        headers: { 'X-CyberShadow-Startup-Token': startupToken },
        signal: AbortSignal.timeout(1200),
      });
      if (response.ok) return;
    } catch { /* The child is not ready yet; retry until the bounded startup deadline. */ }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error('CyberShadow did not start. Check the desktop app logs.');
}

async function openWindow() {
  const port = await unusedPort();
  apiOrigin = `http://127.0.0.1:${port}`;
  startupToken = crypto.randomBytes(32).toString('base64url');
  const launch = serverCommand(port);
  serverProcess = spawn(launch.command, launch.args, {
    cwd: launch.cwd,
    env: {
      ...childEnvironment(),
      ...launch.env,
      CYBERSHADOW_MODE: 'LOCAL',
      CYBERSHADOW_WORKSPACE_TYPE: 'PERSONAL',
      CYBERSHADOW_JWT_SECRET: localSecrets(),
      CYBERSHADOW_DESKTOP_STARTUP_TOKEN: startupToken,
      CYBERSHADOW_DATABASE_URL: `sqlite:///${path.join(app.getPath('userData'), 'cybershadow.db').replaceAll('\\', '/')}`,
      CYBERSHADOW_FRONTEND_DIST: app.isPackaged
        ? path.join(process.resourcesPath, 'desktop-payload', 'frontend')
        : path.resolve(__dirname, '..', 'dist'),
    },
    windowsHide: true,
    stdio: 'ignore',
  });
  await waitForServer(`${apiOrigin}/api/v1/desktop/ready`);

  appWindow = new BrowserWindow({
    width: 1420,
    height: 920,
    minWidth: 900,
    minHeight: 640,
    title: 'CyberShadow',
    icon: path.join(__dirname, 'cybershadow.ico'),
    autoHideMenuBar: true,
    backgroundColor: '#101319',
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  appWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  appWindow.webContents.on('will-navigate', (event, destination) => {
    try {
      const target = new URL(destination);
      const origin = new URL(apiOrigin);
      if (target.origin !== origin.origin) event.preventDefault();
    } catch {
      event.preventDefault();
    }
  });
  await appWindow.loadURL(apiOrigin);
}

app.whenReady().then(openWindow).catch((error) => {
  console.error('CyberShadow startup failed:', error.message);
  app.quit();
});

app.on('before-quit', () => {
  if (serverProcess && serverProcess.exitCode === null) serverProcess.kill();
});

app.on('window-all-closed', () => app.quit());
