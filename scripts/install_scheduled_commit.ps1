#Requires -Version 5.1
<#
.SYNOPSIS
    Installs or removes the CyberShadow three-day checkpoint commit task.

.DESCRIPTION
    Registers a Windows Scheduled Task that runs scripts/scheduled_commit.ps1 every N days at the
    requested local time. The default is every 3 days at 18:15, after the three-day window opens.
    The runner refuses to commit again until N days have passed since the newest commit, and the
    installer points core.hooksPath at scripts/hooks so a manual commit inside the window is refused
    too. Both guards keep the history to one commit per window.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_scheduled_commit.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_scheduled_commit.ps1 -Time 18:15 -StartDate 2026-11-24

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_scheduled_commit.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$TaskName = 'CyberShadow scheduled commit',
    [string]$Time = '18:15',
    [ValidateRange(1, 365)]
    [int]$DaysInterval = 3,
    [datetime]$StartDate = [datetime]::Today,
    [switch]$Uninstall,
    [switch]$RunNow
)

$ErrorActionPreference = 'Stop'

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed scheduled task '$TaskName'."
    } else {
        Write-Host "Scheduled task '$TaskName' is not installed."
    }

    $repoRoot = Split-Path -Parent $PSScriptRoot
    $hooksDir = Join-Path $repoRoot 'scripts/hooks'
    $configured = & git -C $repoRoot config --get core.hooksPath 2>$null
    if ($LASTEXITCODE -eq 0 -and $configured) {
        $configuredPath = [System.IO.Path]::GetFullPath([string]$configured)
        $expectedPath = [System.IO.Path]::GetFullPath($hooksDir)
        if ($configuredPath -eq $expectedPath) {
            & git -C $repoRoot config --unset core.hooksPath
            Write-Host 'Removed the pre-commit checkpoint guard.'
        }
    }
    return
}

$parsedTime = [datetime]::MinValue
$formats = [string[]]@('HH:mm', 'H:mm')
if (-not [datetime]::TryParseExact(
        $Time,
        $formats,
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::None,
        [ref]$parsedTime)) {
    throw "Time must use 24-hour HH:mm format, for example 18:15."
}

$scriptPath = Join-Path $PSScriptRoot 'scheduled_commit.ps1'
if (-not (Test-Path -LiteralPath $scriptPath)) {
    throw "Missing script: $scriptPath"
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$hooksDir = Join-Path $repoRoot 'scripts/hooks'
if (-not (Test-Path -LiteralPath (Join-Path $hooksDir 'pre-commit'))) {
    throw "Missing hook: $(Join-Path $hooksDir 'pre-commit')"
}
& git -C $repoRoot config --local core.hooksPath $hooksDir
if ($LASTEXITCODE -ne 0) {
    throw "Could not set core.hooksPath to $hooksDir."
}

$at = $StartDate.Date.Add($parsedTime.TimeOfDay)
$now = Get-Date
if ($at -lt $now) {
    # Keep the chosen time of day and interval phase instead of firing immediately.
    $steps = [math]::Ceiling(($now - $at).TotalDays / $DaysInterval)
    $at = $at.AddDays($steps * $DaysInterval)
}
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $powershell)) {
    throw "Windows PowerShell was not found at $powershell"
}

$action = New-ScheduledTaskAction `
    -Execute $powershell `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`" -IntervalDays $DaysInterval"

$trigger = New-ScheduledTaskTrigger -Daily -DaysInterval $DaysInterval -At $at

$settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Limited

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Settings $settings `
    -Principal $principal `
    -Description 'Commits CyberShadow changes and pushes main to GitHub every three days.' `
    -Force | Out-Null

$info = Get-ScheduledTaskInfo -TaskName $TaskName
Write-Host "Registered scheduled task '$TaskName' for $identity."
Write-Host "Schedule: every $DaysInterval day(s) at $($at.ToString('HH:mm')) local time, first run $($at.ToString('yyyy-MM-dd'))."
Write-Host "Next run: $($info.NextRunTime)"
Write-Host "Runner:   powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`" -IntervalDays $DaysInterval"
Write-Host "Log:      $(Join-Path (Split-Path -Parent $PSScriptRoot) '.git\scheduled-commit.log')"

if ($RunNow) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Started '$TaskName' now."
}
