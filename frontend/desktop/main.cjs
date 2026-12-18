// Electron owns the sandboxed desktop window and manages either a local Personal service
// or a secure connection to a shared Company server.
const { app, BrowserWindow, Menu, ipcMain, safeStorage, protocol } = require('electron');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const pathToFileURL = require('node:url').pathToFileURL;
const { validateCompanyServerUrl } = require('./server-url.cjs');
const { confirmCompanyServer } = require('./company-server.cjs');
const { resolveDesktopAsset } = require('./assets.cjs');

// Set this before app readiness so the database and protected secret use a stable, readable folder name.
app.setName('CyberShadow');
app.setAppUserModelId('com.cybershadow.desktop');

let serverProcess;
let appWindow;
let apiOrigin;
let startupToken;
let connectionWindow;
let connectionWindowError = '';

protocol.registerSchemesAsPrivileged([{
  scheme: 'cybershadow',
  privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true, stream: true },
}]);

const serverUrlFile = () => path.join(app.getPath('userData'), 'company-server-url');

function savedCompanyServerUrl() {
  if (!fs.existsSync(serverUrlFile())) return '';
  return validateCompanyServerUrl(fs.readFileSync(serverUrlFile(), 'utf8'));
}

function saveCompanyServerUrl(value) {
  const target = serverUrlFile();
  const temporary = `${target}.tmp`;
  fs.writeFileSync(temporary, `${value}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, target);
}

function makeWindow() {
  return new BrowserWindow({
    width: 1420,
    height: 920,
    minWidth: 900,
    minHeight: 640,
    title: 'CyberShadow',
    icon: path.join(__dirname, 'cybershadow.ico'),
    autoHideMenuBar: false,
    backgroundColor: '#101319',
    webPreferences: { preload: path.join(__dirname, 'app-preload.cjs'), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
}

function frontendRoot() {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'desktop-payload', 'frontend')
    : path.resolve(__dirname, '..', 'dist');
}

function registerDesktopProtocol() {
  protocol.handle('cybershadow', async (request) => {
    try {
      const url = new URL(request.url);
      if (url.hostname !== 'app') return new Response('Not found', { status: 404 });
      const root = frontendRoot();
      let target = resolveDesktopAsset(root, url.pathname);
      if (fs.existsSync(target) && fs.statSync(target).isDirectory()) target = path.join(target, 'index.html');
      if (!fs.existsSync(target) || !fs.statSync(target).isFile()) return new Response('Not found', { status: 404 });
      if (path.basename(target).toLowerCase() === 'index.html') {
        const html = fs.readFileSync(target, 'utf8')
          .replaceAll('__CYBERSHADOW_API_ORIGIN__', apiOrigin || '')
          .replace("connect-src 'self'", `connect-src 'self' ${apiOrigin || "'none'"}`);
        return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
      }
      const contentTypes = {
        '.css': 'text/css; charset=utf-8',
        '.html': 'text/html; charset=utf-8',
        '.ico': 'image/x-icon',
        '.js': 'text/javascript; charset=utf-8',
        '.json': 'application/json',
        '.png': 'image/png',
        '.svg': 'image/svg+xml',
        '.webp': 'image/webp',
        '.woff': 'font/woff',
        '.woff2': 'font/woff2',
      };
      return new Response(fs.readFileSync(target), {
        headers: { 'Content-Type': contentTypes[path.extname(target).toLowerCase()] || 'application/octet-stream' },
      });
    } catch {
      return new Response('Not found', { status: 404 });
    }
  });
}

function applyNavigationLimit(window, origin) {
  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  window.webContents.on('will-navigate', (event, destination) => {
    try {
      const target = new URL(destination);
      if (target.origin !== origin) event.preventDefault();
    } catch {
      event.preventDefault();
    }
  });
}

function stopLocalService() {
  if (serverProcess && serverProcess.exitCode === null) serverProcess.kill();
  serverProcess = undefined;
  apiOrigin = undefined;
  startupToken = undefined;
}

async function openRemoteWorkspace(origin, verified = false) {
  if (!verified) await confirmCompanyServer(origin);
  stopLocalService();
  apiOrigin = origin;
  const previousWindow = appWindow;
  appWindow = makeWindow();
  applyNavigationLimit(appWindow, 'cybershadow://app');
  await appWindow.loadURL('cybershadow://app/index.html');
  if (previousWindow && !previousWindow.isDestroyed()) previousWindow.close();
}

function openConnectionWindow(errorMessage = '') {
  connectionWindowError = errorMessage;
  if (connectionWindow && !connectionWindow.isDestroyed()) {
    connectionWindow.focus();
    return;
  }
  connectionWindow = new BrowserWindow({
    width: 620,
    height: 620,
    minWidth: 520,
    minHeight: 560,
    title: 'Connect to a Company workspace',
    autoHideMenuBar: true,
    backgroundColor: '#101319',
    webPreferences: {
      preload: path.join(__dirname, 'connection-preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  connectionWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  connectionWindow.webContents.on('will-navigate', (event, destination) => {
    const allowedFile = pathToFileURL(path.join(__dirname, 'connect.html')).href;
    if (destination !== allowedFile) event.preventDefault();
  });
  connectionWindow.on('closed', () => { connectionWindow = undefined; });
  connectionWindow.loadFile(path.join(__dirname, 'connect.html'));
}

function installWorkspaceMenu() {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    {
      label: 'Workspace',
      submenu: [
        { label: 'Connect to a Company server…', click: () => openConnectionWindow() },
        {
          label: 'Use local workspace on this computer',
          click: async () => {
            try {
              fs.rmSync(serverUrlFile(), { force: true });
              await openLocalWorkspace();
            } catch (error) {
              openConnectionWindow(error.message || 'CyberShadow could not open the Personal workspace.');
            }
          },
        },
        { type: 'separator' },
        { role: 'quit' },
      ],
    },
  ]));
}

ipcMain.handle('chat-notifications:set-enabled', (event, enabled) => {
  if (event.sender !== appWindow?.webContents || typeof enabled !== 'boolean') throw new Error('Not available');
  appWindow.webContents.setBackgroundThrottling(!enabled);
  return true;
});

ipcMain.handle('chat-notifications:focus-room', (event, roomKey) => {
  if (event.sender !== appWindow?.webContents || typeof roomKey !== 'string' || !/^(group|direct):\d+$/.test(roomKey)) {
    throw new Error('Not available');
  }
  if (appWindow.isMinimized()) appWindow.restore();
  appWindow.show();
  appWindow.focus();
  return true;
});

ipcMain.handle('company-connect:get-state', (event) => {
  if (event.sender !== connectionWindow?.webContents) throw new Error('Not available');
  let url = '';
  try { url = savedCompanyServerUrl(); } catch { /* The user can replace an invalid saved address here. */ }
  return { url, error: connectionWindowError };
});

ipcMain.handle('company-connect:connect', async (event, value) => {
  if (event.sender !== connectionWindow?.webContents) throw new Error('Not available');
  const origin = validateCompanyServerUrl(value);
  await confirmCompanyServer(origin);
  saveCompanyServerUrl(origin);
  connectionWindowError = '';
  await openRemoteWorkspace(origin, true);
  connectionWindow?.close();
  return true;
});

ipcMain.handle('company-connect:personal', async (event) => {
  if (event.sender !== connectionWindow?.webContents) throw new Error('Not available');
  fs.rmSync(serverUrlFile(), { force: true });
  await openLocalWorkspace();
  connectionWindow?.close();
  return true;
});

ipcMain.handle('local-folders:pick', async (event) => {
  if (event.sender !== appWindow?.webContents || desktopWorkspaceType() !== 'PERSONAL') throw new Error('Not available');
  const { dialog } = require('electron');
  const result = await dialog.showOpenDialog(appWindow, {
    title: 'Choose a folder for the assistant to access',
    properties: ['openDirectory', 'createDirectory'],
    buttonLabel: 'Grant access',
    message: 'The assistant will be able to list, search, read, and propose edits to files in this folder and its subfolders.',
  });
  if (result.canceled || !result.filePaths.length) return { canceled: true };
  return { canceled: false, path: result.filePaths[0] };
});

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

function desktopWorkspaceType() {
  const profileFile = path.join(app.getPath('userData'), 'workspace-type');
  try {
    return fs.readFileSync(profileFile, 'ascii').trim() === 'COMPANY' ? 'COMPANY' : 'PERSONAL';
  } catch {
    return 'PERSONAL';
  }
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

async function openLocalWorkspace() {
  if (serverProcess && serverProcess.exitCode === null && apiOrigin) {
    if (appWindow && !appWindow.isDestroyed()) {
      await appWindow.loadURL(apiOrigin);
    } else {
      appWindow = makeWindow();
      applyNavigationLimit(appWindow, new URL(apiOrigin).origin);
      await appWindow.loadURL(apiOrigin);
    }
    return;
  }
  const port = await unusedPort();
  apiOrigin = `http://127.0.0.1:${port}`;
  startupToken = crypto.randomBytes(32).toString('base64url');
  const databasePath = path.join(app.getPath('userData'), 'cybershadow.db');
  const launch = serverCommand(port);
  serverProcess = spawn(launch.command, launch.args, {
    cwd: launch.cwd,
    env: {
      ...childEnvironment(),
      ...launch.env,
      CYBERSHADOW_MODE: 'LOCAL',
      CYBERSHADOW_WORKSPACE_TYPE: desktopWorkspaceType(),
      ...(desktopWorkspaceType() === 'PERSONAL' ? { CYBERSHADOW_AGENT_LOCAL_FOLDERS_ENABLED: '1' } : {}),
      // Provider redirects target hosted callback URLs and are not supported inside this desktop shell.
      CYBERSHADOW_PUBLIC_URL: '',
      CYBERSHADOW_GOOGLE_CLIENT_ID: '',
      CYBERSHADOW_GOOGLE_CLIENT_SECRET: '',
      CYBERSHADOW_OIDC_ISSUER: '',
      CYBERSHADOW_OIDC_AUTHORIZATION_ENDPOINT: '',
      CYBERSHADOW_OIDC_TOKEN_ENDPOINT: '',
      CYBERSHADOW_OIDC_JWKS_URI: '',
      CYBERSHADOW_OIDC_CLIENT_ID: '',
      CYBERSHADOW_OIDC_CLIENT_SECRET: '',
      CYBERSHADOW_DESKTOP_WORKSPACE_FILE: path.join(app.getPath('userData'), 'workspace-type'),
      CYBERSHADOW_JWT_SECRET: localSecrets(),
      CYBERSHADOW_DESKTOP_STARTUP_TOKEN: startupToken,
      // Only the explicit "use local workspace" action reaches this function. Initialize when the file does not
      // exist yet; an existing workspace always opens without this one-time provisioning flag.
      ...(!fs.existsSync(databasePath) ? { CYBERSHADOW_INITIALIZE_DATABASE: '1' } : {}),
      CYBERSHADOW_DATABASE_URL: `sqlite:///${databasePath.replaceAll('\\', '/')}`,
      CYBERSHADOW_FRONTEND_DIST: app.isPackaged
        ? path.join(process.resourcesPath, 'desktop-payload', 'frontend')
        : path.resolve(__dirname, '..', 'dist'),
    },
    windowsHide: true,
    stdio: 'ignore',
  });
  await waitForServer(`${apiOrigin}/api/v1/desktop/ready`);

  const previousWindow = appWindow;
  appWindow = makeWindow();
  applyNavigationLimit(appWindow, new URL(apiOrigin).origin);
  await appWindow.loadURL(apiOrigin);
  if (previousWindow && !previousWindow.isDestroyed()) previousWindow.close();
}

app.whenReady().then(async () => {
  registerDesktopProtocol();
  installWorkspaceMenu();
  try {
    const configuredOrigin = savedCompanyServerUrl();
    if (configuredOrigin) await openRemoteWorkspace(configuredOrigin);
    else if (fs.existsSync(path.join(app.getPath('userData'), 'cybershadow.db'))) await openLocalWorkspace();
    else openConnectionWindow();
  } catch (error) { openConnectionWindow(error.message || 'Could not connect to the saved Company server.'); }
}).catch((error) => {
  console.error('CyberShadow startup failed:', error.message);
  app.quit();
});

app.on('before-quit', () => {
  stopLocalService();
});

app.on('window-all-closed', () => app.quit());
