#Requires -Version 5.1
<#
.SYNOPSIS
    Regression scenarios for the pre-commit checkpoint guard in scripts/hooks/pre-commit.ps1.

.DESCRIPTION
    Each scenario builds an isolated repository, sets the initial commit date and runs the hook the same
    way Git would. The hook must allow the first commit and a commit after the window, refuse a commit
    inside the window, honor the scheduled-runner override and honor a custom interval.

    No Pester dependency. Run from the repository root:

        powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_commit_window_guard.ps1
#>
$ErrorActionPreference = 'Stop'
$hook = Join-Path (Split-Path -Parent $PSScriptRoot) 'hooks\pre-commit.ps1'
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('cybershadow-commit-window-' + [guid]::NewGuid().ToString('N'))
$script:failures = New-Object System.Collections.Generic.List[string]

function New-TestRepo {
    param([int]$AgeDays = 0)

    $repo = Join-Path $tempRoot ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $repo -Force | Out-Null
    & git -C $repo init -q
    & git -C $repo symbolic-ref HEAD refs/heads/main
    & git -C $repo config user.email 'window-test@example.invalid'
    & git -C $repo config user.name 'Window Test'
    Set-Content -LiteralPath (Join-Path $repo 'tracked.txt') -Value 'initial'
    & git -C $repo add tracked.txt

    if ($AgeDays -ge 0) {
        $when = (Get-Date).AddDays(-$AgeDays).ToString('yyyy-MM-ddTHH:mm:ss')
        $previousAuthor = $env:GIT_AUTHOR_DATE
        $previousCommitter = $env:GIT_COMMITTER_DATE
        try {
            $env:GIT_AUTHOR_DATE = $when
            $env:GIT_COMMITTER_DATE = $when
            & git -C $repo commit -q -m 'initial'
        } finally {
            $env:GIT_AUTHOR_DATE = $previousAuthor
            $env:GIT_COMMITTER_DATE = $previousCommitter
        }
    }
    return $repo
}

function Invoke-Hook {
    param([string]$Repo, [hashtable]$Variables = @{})

    $saved = @{}
    foreach ($key in $Variables.Keys) {
        $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, [string]$Variables[$key], 'Process')
    }

    Push-Location $Repo
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & powershell -NoProfile -ExecutionPolicy Bypass -File $hook 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
        Pop-Location
        foreach ($key in $Variables.Keys) {
            [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process')
        }
    }

    return [pscustomobject]@{
        ExitCode = $exitCode
        Output   = ($output -join "`n")
    }
}

function Assert-Case {
    param([string]$Name, [bool]$Condition, [string]$Detail)

    if ($Condition) {
        Write-Output "PASS $Name"
    } else {
        Write-Output "FAIL $Name :: $Detail"
        $script:failures.Add($Name)
    }
}

try {
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

    $repo = New-TestRepo -AgeDays -1
    $result = Invoke-Hook -Repo $repo
    Assert-Case 'first commit is allowed' ($result.ExitCode -eq 0) $result.Output

    $repo = New-TestRepo -AgeDays 0
    $result = Invoke-Hook -Repo $repo
    Assert-Case 'recent commit is refused' ($result.ExitCode -eq 1 -and $result.Output -match 'Refusing commit') $result.Output

    $result = Invoke-Hook -Repo $repo -Variables @{ CYBERSHADOW_CHECKPOINT_COMMIT = '1' }
    Assert-Case 'scheduled-runner override is allowed' ($result.ExitCode -eq 0) $result.Output

    $repo = New-TestRepo -AgeDays 4
    $result = Invoke-Hook -Repo $repo
    Assert-Case 'due window is allowed' ($result.ExitCode -eq 0) $result.Output

    $repo = New-TestRepo -AgeDays 2
    $result = Invoke-Hook -Repo $repo -Variables @{ CYBERSHADOW_CHECKPOINT_DAYS = '1' }
    Assert-Case 'custom interval is honored' ($result.ExitCode -eq 0) $result.Output
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($script:failures.Count -gt 0) {
    Write-Output "FAILED: $($script:failures -join ', ')"
    exit 1
}

Write-Output 'All commit-window guard scenarios passed.'
exit 0
