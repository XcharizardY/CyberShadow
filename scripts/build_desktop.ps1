# Build the React client, freeze the API service, and create an unpacked Windows desktop app.
$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$frontend = Join-Path $workspace 'frontend'
$backend = Join-Path $workspace 'backend'
$dist = Join-Path $workspace 'frontend\dist'
$python = if ($env:CYBERSHADOW_PYTHON) { $env:CYBERSHADOW_PYTHON } else { 'python' }

if (-not (Test-Path (Join-Path $dist 'index.html'))) {
  throw 'Frontend build is missing. Run npm run build from the frontend folder first.'
}

$pythonProbe = & $python -c "import PyInstaller, fastapi, uvicorn; print('desktop backend dependencies available')"
if ($LASTEXITCODE -ne 0) {
  throw 'The selected Python needs the backend runtime dependencies and PyInstaller. Set CYBERSHADOW_PYTHON to that interpreter.'
}

$buildRoot = Join-Path $env:TEMP ("cybershadow-frozen-" + [guid]::NewGuid().ToString('N'))
$workRoot = Join-Path $env:TEMP 'cybershadow-pyinstaller'
& $python -m PyInstaller --noconfirm --clean --onedir --name CyberShadowServer `
  --paths $backend --distpath $buildRoot --workpath $workRoot --specpath $workRoot `
  --hidden-import app.main `
  (Join-Path $backend 'app\desktop_server.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller could not freeze the API service.' }

$payloadRoot = Join-Path $env:TEMP ("cybershadow-build-" + [guid]::NewGuid().ToString('N'))
$payload = Join-Path $payloadRoot 'desktop-payload'
$null = New-Item -ItemType Directory -Path (Join-Path $payload 'backend') -Force
$null = New-Item -ItemType Directory -Path (Join-Path $payload 'frontend') -Force
Get-ChildItem -LiteralPath (Join-Path $buildRoot 'CyberShadowServer') | Copy-Item -Destination (Join-Path $payload 'backend') -Recurse -Force
Get-ChildItem -LiteralPath $dist | Copy-Item -Destination (Join-Path $payload 'frontend') -Recurse -Force

try {
  $env:CYBERSHADOW_DESKTOP_PAYLOAD_DIR = $payload
  Push-Location $frontend
  try {
    & node scripts/package_desktop.cjs
    if ($LASTEXITCODE -ne 0) { throw 'Electron could not package CyberShadow.' }
  } finally {
    Pop-Location
  }
} finally {
  $tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
  $payloadPath = [IO.Path]::GetFullPath($payloadRoot)
  $frozenPath = [IO.Path]::GetFullPath($buildRoot)
  if (-not $payloadPath.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or $payloadPath -notmatch '^.*\\cybershadow-build-[0-9a-f]{32}$') {
    throw 'Refusing to remove the desktop payload outside its generated temporary directory.'
  }
  if (-not $frozenPath.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or $frozenPath -notmatch '^.*\\cybershadow-frozen-[0-9a-f]{32}$') {
    throw 'Refusing to remove the frozen backend outside its generated temporary directory.'
  }
  Remove-Item -LiteralPath $payloadPath -Recurse -Force
  Remove-Item -LiteralPath $frozenPath -Recurse -Force -ErrorAction SilentlyContinue
  Remove-Item Env:\CYBERSHADOW_DESKTOP_PAYLOAD_DIR -ErrorAction SilentlyContinue
}

Write-Output "Windows app created under $(Join-Path $workspace 'dist\desktop'). Run scripts\install_desktop.ps1 to add it to this account."
