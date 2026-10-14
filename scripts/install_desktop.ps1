# Install the already packaged app for the current Windows user and add Start menu/desktop shortcuts.
param([switch]$NoDesktopShortcut)
$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source = Join-Path $workspace 'dist\desktop\CyberShadow-win32-x64'
if (-not (Test-Path (Join-Path $source 'CyberShadow.exe'))) {
  throw 'Packaged app not found. Run npm run desktop:package from the frontend folder first.'
}

$programs = Join-Path $env:LOCALAPPDATA 'Programs\CyberShadow'
$target = Join-Path $programs 'CyberShadow-win32-x64'
$menu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\CyberShadow.lnk'
$shell = New-Object -ComObject WScript.Shell
$null = New-Item -ItemType Directory -Path $target -Force
Get-ChildItem -LiteralPath $source | Copy-Item -Destination $target -Recurse -Force

$shortcut = $shell.CreateShortcut($menu)
$shortcut.TargetPath = Join-Path $target 'CyberShadow.exe'
$shortcut.WorkingDirectory = $target
$shortcut.Description = 'Private knowledge workspace'
$shortcut.Save()
if (-not $NoDesktopShortcut) {
  $desktop = [Environment]::GetFolderPath('Desktop')
  $shortcut = $shell.CreateShortcut((Join-Path $desktop 'CyberShadow.lnk'))
  $shortcut.TargetPath = Join-Path $target 'CyberShadow.exe'
  $shortcut.WorkingDirectory = $target
  $shortcut.Description = 'Private knowledge workspace'
  $shortcut.Save()
}
Write-Output "CyberShadow installed to $target"
