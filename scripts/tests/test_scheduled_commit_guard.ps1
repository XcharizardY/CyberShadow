#Requires -Version 5.1
<#
.SYNOPSIS
    Regression scenarios for the clean-state guard in scripts/scheduled_commit.ps1.

.DESCRIPTION
    Each scenario builds an isolated repository under the system temp directory and runs the real checkpoint
    script. The clean scenario uses -DryRun; the refusal scenarios use a repository whose anchor is four days old
    and a pending change, so a missing guard would be due, stage and commit. The guard must refuse an in-progress
    merge, rebase, cherry-pick, revert or unmerged index before anything is staged.

    No Pester dependency. Run from the repository root:

        powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tests/test_scheduled_commit_guard.ps1
#>
$ErrorActionPreference = 'Stop'
$runner = Join-Path (Split-Path -Parent $PSScriptRoot) 'scheduled_commit.ps1'
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('cybershadow-checkpoint-guard-' + [guid]::NewGuid().ToString('N'))
$script:failures = New-Object System.Collections.Generic.List[string]

function New-TestRepo {
    $repo = Join-Path $tempRoot ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $repo -Force | Out-Null
    & git -C $repo init -q
    & git -C $repo symbolic-ref HEAD refs/heads/main
    & git -C $repo config user.email 'checkpoint-test@example.invalid'
    & git -C $repo config user.name 'Checkpoint Test'
    Set-Content -LiteralPath (Join-Path $repo 'tracked.txt') -Value 'initial'
    Set-Content -LiteralPath (Join-Path $repo '.gitignore') -Value 'private/'
    & git -C $repo add tracked.txt .gitignore

    # Backdate the anchor so a non-dry run would be due and would stage unless the guard stops it first.
    $old = (Get-Date).AddDays(-4).ToString('yyyy-MM-ddTHH:mm:ss')
    $previousAuthor = $env:GIT_AUTHOR_DATE
    $previousCommitter = $env:GIT_COMMITTER_DATE
    try {
        $env:GIT_AUTHOR_DATE = $old
        $env:GIT_COMMITTER_DATE = $old
        & git -C $repo commit -q -m 'initial'
    } finally {
        $env:GIT_AUTHOR_DATE = $previousAuthor
        $env:GIT_COMMITTER_DATE = $previousCommitter
    }

    # A local bare remote keeps a regressed guard from reaching the network while still allowing a real push.
    $bare = Join-Path $tempRoot ('remote-' + [guid]::NewGuid().ToString('N') + '.git')
    & git init -q --bare $bare
    & git -C $repo remote add origin $bare
    return $repo
}

function Invoke-Runner {
    param([string]$Repo, [switch]$DryRun)

    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runner, '-Repository', $Repo)
    if ($DryRun) {
        $arguments += '-DryRun'
    }
    $output = & powershell @arguments 2>&1
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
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

function New-MarkerFile {
    param([string]$Repo, [string]$Name)

    Set-Content -LiteralPath (Join-Path (Join-Path $Repo '.git') $Name) -Value ('0' * 40)
}

function New-MarkerDirectory {
    param([string]$Repo, [string]$Name)

    New-Item -ItemType Directory -Path (Join-Path (Join-Path $Repo '.git') $Name) -Force | Out-Null
}

function Test-Refused {
    param([string]$Name, [string]$MarkerPath, [string]$ExpectedText)

    $repo = New-TestRepo
    if ($MarkerPath -eq '__directory__') {
        New-MarkerDirectory -Repo $repo -Name $Name
    } else {
        New-MarkerFile -Repo $repo -Name $MarkerPath
    }

    Add-Content -LiteralPath (Join-Path $repo 'tracked.txt') -Value 'pending change'
    $before = [int](& git -C $repo rev-list --count HEAD)
    $result = Invoke-Runner -Repo $repo
    $staged = @(& git -C $repo diff --cached --name-only | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $after = [int](& git -C $repo rev-list --count HEAD)
    $refusedCleanly = $result.ExitCode -eq 1 -and $result.Output -match $ExpectedText -and $staged.Count -eq 0 -and $after -eq $before
    Assert-Case "$Name is refused before staging" $refusedCleanly ($result.Output + "`nstaged=" + ($staged -join ',') + " commits=$before->$after")
}

try {
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

    $repo = New-TestRepo
    $result = Invoke-Runner -Repo $repo -DryRun
    Assert-Case 'clean repository dry run succeeds' ($result.ExitCode -eq 0) $result.Output

    # A modified LF file with autocrlf enabled makes `git diff` print a conversion warning on stdout. The guard must
    # read the index directly, so that warning is not mistaken for a conflicted path.
    $repo = New-TestRepo
    & git -C $repo config core.autocrlf true
    [System.IO.File]::WriteAllText((Join-Path $repo 'lf.txt'), "first`nsecond`n")
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & git -C $repo add lf.txt 2>&1 | Out-Null
        & git -C $repo commit -q -m 'lf file' 2>&1 | Out-Null
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    [System.IO.File]::WriteAllText((Join-Path $repo 'lf.txt'), "first`nsecond`nthird`n")
    $result = Invoke-Runner -Repo $repo -DryRun
    Assert-Case 'LF conversion warning is not a conflict' ($result.ExitCode -eq 0 -and $result.Output -notmatch 'unmerged index') $result.Output

    # Ignoring a private directory must not make the staging step fail. `git add -A` skips it; the runner
    # checks force-added paths with `git check-ignore` and unstages them before committing.
    $repo = New-TestRepo
    New-Item -ItemType Directory -Path (Join-Path $repo 'private') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $repo 'private/private.txt') -Value 'not for the checkpoint'
    Add-Content -LiteralPath (Join-Path $repo 'tracked.txt') -Value 'pending change'
    $before = [int](& git -C $repo rev-list --count HEAD)
    $result = Invoke-Runner -Repo $repo
    $after = [int](& git -C $repo rev-list --count HEAD)
    $files = @(& git -C $repo show --name-only --format= HEAD | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $private = @($files | Where-Object { $_ -eq 'private' -or $_ -like 'private/*' })
    $passed = $result.ExitCode -eq 0 -and $after -eq ($before + 1) -and $files -contains 'tracked.txt' -and $private.Count -eq 0
    Assert-Case 'ignored private does not fail the checkpoint' $passed ($result.Output + "`nfiles=" + ($files -join ',') + " commits=$before->$after")

    # A deliberate force-add under private must be unstaged before the commit, even though the runner
    # stages everything else.
    $repo = New-TestRepo
    New-Item -ItemType Directory -Path (Join-Path $repo 'private') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $repo 'private/staged.txt') -Value 'not for the checkpoint'
    & git -C $repo add -f private/staged.txt
    Add-Content -LiteralPath (Join-Path $repo 'tracked.txt') -Value 'pending change'
    $before = [int](& git -C $repo rev-list --count HEAD)
    $result = Invoke-Runner -Repo $repo
    $after = [int](& git -C $repo rev-list --count HEAD)
    $files = @(& git -C $repo show --name-only --format= HEAD | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $private = @($files | Where-Object { $_ -eq 'private' -or $_ -like 'private/*' })
    $worktreeKept = Test-Path -LiteralPath (Join-Path $repo 'private/staged.txt')
    $passed = $result.ExitCode -eq 0 -and $after -eq ($before + 1) -and $files -contains 'tracked.txt' -and $private.Count -eq 0 -and $worktreeKept
    Assert-Case 'force-added private is unstaged before the checkpoint' $passed ($result.Output + "`nfiles=" + ($files -join ',') + " commits=$before->$after")

    Test-Refused -Name 'MERGE_HEAD' -MarkerPath 'MERGE_HEAD' -ExpectedText 'during a merge'
    Test-Refused -Name 'rebase-merge' -MarkerPath '__directory__' -ExpectedText 'during a rebase'
    Test-Refused -Name 'rebase-apply' -MarkerPath '__directory__' -ExpectedText 'during a rebase'
    Test-Refused -Name 'CHERRY_PICK_HEAD' -MarkerPath 'CHERRY_PICK_HEAD' -ExpectedText 'during a cherry-pick'
    Test-Refused -Name 'REVERT_HEAD' -MarkerPath 'REVERT_HEAD' -ExpectedText 'during a revert'
    Test-Refused -Name 'sequencer' -MarkerPath '__directory__' -ExpectedText 'multi-commit cherry-pick or revert'

    # A real merge conflict, with the operation marker removed, must still be refused because the index is unmerged.
    $repo = New-TestRepo
    & git -C $repo checkout -q -b side
    Set-Content -LiteralPath (Join-Path $repo 'tracked.txt') -Value 'side'
    & git -C $repo commit -q -am 'side'
    & git -C $repo checkout -q main
    Set-Content -LiteralPath (Join-Path $repo 'tracked.txt') -Value 'main'
    & git -C $repo commit -q -am 'main'
    & git -C $repo merge side 2>&1 | Out-Null
    Remove-Item -LiteralPath (Join-Path (Join-Path $repo '.git') 'MERGE_HEAD') -Force
    $before = [int](& git -C $repo rev-list --count HEAD)
    $result = Invoke-Runner -Repo $repo
    $stillUnmerged = @(& git -C $repo diff --name-only --diff-filter=U | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $after = [int](& git -C $repo rev-list --count HEAD)
    $refusedCleanly = $result.ExitCode -eq 1 -and $result.Output -match 'unmerged index' -and $stillUnmerged -contains 'tracked.txt' -and $after -eq $before
    Assert-Case 'unmerged index is refused before committing' $refusedCleanly ($result.Output + "`nunmerged=" + ($stillUnmerged -join ',') + " commits=$before->$after")
} finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failures.Count -gt 0) {
    Write-Output ('FAILED: ' + ($script:failures -join ', '))
    exit 1
}
Write-Output 'All scheduled-commit guard scenarios passed.'
exit 0
