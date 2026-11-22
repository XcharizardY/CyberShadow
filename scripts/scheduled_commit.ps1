#Requires -Version 5.1
<#
.SYNOPSIS
    Creates a scheduled checkpoint commit for the CyberShadow repository and pushes it to GitHub.

.DESCRIPTION
    Intended to be run by Windows Task Scheduler. The script:
      1. verifies the repository and branch;
      2. refuses to run during a merge, rebase, cherry-pick, revert or unmerged index;
      3. refuses to create a checkpoint before $IntervalDays have passed since the newest commit;
      4. when due, stages every non-ignored change and unstages a force-added ignored path;
      5. commits once with a timestamp only when something changed;
      6. pushes local main whenever it is ahead of origin/main, even on a not-due run.

    The interval gate is what keeps a catch-up run from creating a second commit too soon: the task may
    wake after sleep, a missed schedule or a manual run, but it commits only when the window has elapsed.
    No state file is needed because the newest commit is the anchor.

    No empty commits are created. If a push fails, the commit remains local and the next run retries the
    push. The log is written to .git/scheduled-commit.log so it is never committed.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\scheduled_commit.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [string]$Repository = '',
    [string]$Branch = 'main',
    [string]$Remote = 'origin',
    [ValidateRange(1, 365)]
    [int]$IntervalDays = 3,
    [switch]$Force,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$script:LogPath = $null

if ([string]::IsNullOrWhiteSpace($Repository)) {
    $Repository = if ($PSScriptRoot) {
        Split-Path -Parent $PSScriptRoot
    } else {
        (Get-Location).Path
    }
}

# Never let an unattended run block on a credential prompt. A cached credential is required for pushes.
$env:GIT_TERMINAL_PROMPT = '0'

function Invoke-Git {
    param([string[]]$GitArgs)

    # Git writes normal push progress to stderr. Windows PowerShell can turn redirected native stderr
    # into a terminating error while $ErrorActionPreference is Stop, so relax it only around the call
    # and decide success from the exit code instead.
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & git -C $Repository @GitArgs 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
    }

    if ($exitCode -ne 0) {
        throw "git $($GitArgs -join ' ') failed: $($output -join ' ')"
    }
    return @($output)
}

function Invoke-GitText {
    param([string[]]$GitArgs)

    return ((Invoke-Git -GitArgs $GitArgs) -join "`n").Trim()
}

function Get-IgnoredPaths {
    param([string[]]$Paths)

    $ignored = New-Object System.Collections.Generic.List[string]
    foreach ($path in $Paths) {
        if ([string]::IsNullOrWhiteSpace($path)) {
            continue
        }

        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $null = & git -C $Repository check-ignore --no-index -- $path 2>$null
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousPreference
        }

        # check-ignore exits 1 when the path is not ignored, which is the normal path.
        if ($exitCode -eq 0) {
            $ignored.Add($path)
        } elseif ($exitCode -gt 1) {
            throw "git check-ignore failed for '$path' with exit code $exitCode."
        }
    }
    return @($ignored)
}

function Get-CheckpointWindow {
    param([int]$Days)

    try {
        $iso = Invoke-GitText -GitArgs @('log', '-1', '--format=%cI')
    } catch {
        $iso = ''
    }

    if ([string]::IsNullOrWhiteSpace($iso)) {
        return [pscustomobject]@{
            HasCommit = $false
            HeadAt    = $null
            DueAt     = $null
            Due       = $true
        }
    }

    $headAt = [DateTimeOffset]::Parse($iso, [System.Globalization.CultureInfo]::InvariantCulture)
    $dueAt = $headAt.AddDays($Days)
    # Task Scheduler can start a few minutes before the previous commit's exact time.
    $due = [DateTimeOffset]::Now -ge $dueAt.AddMinutes(-10)
    return [pscustomobject]@{
        HasCommit = $true
        HeadAt    = $headAt
        DueAt     = $dueAt
        Due       = $due
    }
}

function Format-CheckpointTime {
    param($Value)

    if ($null -eq $Value) {
        return 'none'
    }
    return ([DateTimeOffset]$Value).LocalDateTime.ToString('yyyy-MM-dd HH:mm')
}

function Assert-CleanCheckpointState {
    param([string]$GitDir)

    # A scheduled run must never stage or commit into an operation that a person is still resolving. The markers
    # below are the authoritative in-progress signals; the index check catches a conflict whose operation marker was
    # removed but whose unmerged entries remain.
    $markers = [ordered]@{
        'MERGE_HEAD'       = 'a merge'
        'rebase-merge'     = 'a rebase'
        'rebase-apply'     = 'a rebase'
        'CHERRY_PICK_HEAD' = 'a cherry-pick'
        'REVERT_HEAD'      = 'a revert'
        'sequencer'        = 'a multi-commit cherry-pick or revert'
    }
    foreach ($marker in $markers.Keys) {
        if (Test-Path -LiteralPath (Join-Path $GitDir $marker)) {
            throw "Refusing to run during $($markers[$marker]): $marker exists. Finish or abort it before the checkpoint."
        }
    }

    $unmerged = @(Invoke-Git -GitArgs @('ls-files', '--unmerged') | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_)
    })
    if ($unmerged.Count -gt 0) {
        # Each unmerged entry is "<mode> <sha> <stage>\t<path>"; report distinct paths, not index internals.
        $paths = @($unmerged | ForEach-Object { ($_ -split "`t")[-1] } | Sort-Object -Unique)
        throw "Refusing to run with an unmerged index: $($paths -join ', '). Resolve the conflicts and commit or abort before the checkpoint."
    }
}

function Write-Log {
    param([string]$Message)

    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Message
    Add-Content -LiteralPath $script:LogPath -Value $line -Encoding utf8
    Write-Output $line
}

try {
    if (-not (Test-Path -LiteralPath (Join-Path $Repository '.git'))) {
        throw "Not a Git repository: $Repository"
    }

    $gitDir = Invoke-GitText -GitArgs @('rev-parse', '--absolute-git-dir')
    $script:LogPath = Join-Path $gitDir 'scheduled-commit.log'

    $currentBranch = Invoke-GitText -GitArgs @('rev-parse', '--abbrev-ref', 'HEAD')
    if ($currentBranch -ne $Branch) {
        throw "Expected branch '$Branch' but '$currentBranch' is checked out; refusing to commit."
    }

    Assert-CleanCheckpointState -GitDir $gitDir

    $remoteUrl = Invoke-GitText -GitArgs @('remote', 'get-url', $Remote)
    $window = Get-CheckpointWindow -Days $IntervalDays
    $isDue = $Force -or $window.Due

    if ($window.HasCommit) {
        Write-Log "Newest commit: $(Format-CheckpointTime $window.HeadAt). Next checkpoint due: $(Format-CheckpointTime $window.DueAt)."
    } else {
        Write-Log 'No commits yet; the first checkpoint is due now.'
    }
    if ($Force) {
        Write-Log "Forced run; the $IntervalDays-day checkpoint window is being ignored."
    }

    if ($DryRun) {
        $status = @(Invoke-Git -GitArgs @(
            'status', '--porcelain', '--untracked-files=all'
        ) | Where-Object { $_ -ne '' })
        Write-Log "Dry run in $Repository on $Branch ($remoteUrl)."
        Write-Log "Checkpoint due: $isDue. Changes waiting: $($status.Count)."
        foreach ($line in $status) {
            Write-Output $line
        }
        exit 0
    }

    if ($isDue) {
        # Ignored paths are skipped by `git add -A`; only a deliberate `git add -f` can stage one. Detect those
        # added paths with `git check-ignore` and unstage them, so a checkpoint never includes local-only files.
        Invoke-Git -GitArgs @('add', '-A', '--', '.') | Out-Null
        $added = @(Invoke-Git -GitArgs @('diff', '--cached', '--name-only', '--diff-filter=A') | Where-Object { $_ -ne '' })
        $ignoredStaged = @(Get-IgnoredPaths -Paths $added)
        if ($ignoredStaged.Count -gt 0) {
            Invoke-Git -GitArgs (@('reset', '-q', '--') + $ignoredStaged) | Out-Null
            Write-Log "Unstaged ignored path(s): $($ignoredStaged -join ', ')"
        }
        $staged = @(Invoke-Git -GitArgs @('diff', '--cached', '--name-only') | Where-Object { $_ -ne '' })

        if ($staged.Count -gt 0) {
            $message = 'chore: scheduled checkpoint {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm')
            $previousCommitFlag = $env:CYBERSHADOW_CHECKPOINT_COMMIT
            $previousCommitDays = $env:CYBERSHADOW_CHECKPOINT_DAYS
            $env:CYBERSHADOW_CHECKPOINT_COMMIT = '1'
            $env:CYBERSHADOW_CHECKPOINT_DAYS = [string]$IntervalDays
            try {
                Invoke-Git -GitArgs @(
                    'commit', '-m', $message, '-m', 'Automated three-day checkpoint by scripts/scheduled_commit.ps1.'
                ) | Out-Null
            } finally {
                if ($null -eq $previousCommitFlag) {
                    Remove-Item Env:CYBERSHADOW_CHECKPOINT_COMMIT -ErrorAction SilentlyContinue
                } else {
                    $env:CYBERSHADOW_CHECKPOINT_COMMIT = $previousCommitFlag
                }
                if ($null -eq $previousCommitDays) {
                    Remove-Item Env:CYBERSHADOW_CHECKPOINT_DAYS -ErrorAction SilentlyContinue
                } else {
                    $env:CYBERSHADOW_CHECKPOINT_DAYS = $previousCommitDays
                }
            }
            Write-Log "Committed $($staged.Count) file(s): $message"
        } else {
            Write-Log 'Checkpoint is due but there are no changes to commit.'
        }
    } else {
        $waiting = @(Invoke-Git -GitArgs @(
            'status', '--porcelain', '--untracked-files=all'
        ) | Where-Object { $_ -ne '' }).Count
        Write-Log "Checkpoint is not due until $(Format-CheckpointTime $window.DueAt); leaving $waiting change(s) uncommitted."
    }

    $ahead = 0
    $remoteRef = "$Remote/$Branch"
    $remoteExists = $true
    try {
        Invoke-GitText -GitArgs @('rev-parse', '--verify', $remoteRef) | Out-Null
    } catch {
        $remoteExists = $false
    }

    if ($remoteExists) {
        $ahead = [int](Invoke-GitText -GitArgs @('rev-list', '--count', "$remoteRef..$Branch"))
    } else {
        $ahead = 1
    }

    if ($ahead -gt 0) {
        Invoke-Git -GitArgs @('push', $Remote, $Branch) | Out-Null
        Write-Log "Pushed $ahead commit(s) to $remoteRef."
    } else {
        Write-Log "No unpushed commits on $Branch."
    }

    exit 0
} catch {
    if ($script:LogPath) {
        Write-Log "ERROR: $($_.Exception.Message)"
    } else {
        Write-Error $_.Exception.Message
    }
    exit 1
}
