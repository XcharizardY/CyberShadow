#Requires -Version 5.1
<#
.SYNOPSIS
    Refuses a commit that would create a second checkpoint inside the configured window.

.DESCRIPTION
    The scheduled runner is the only intended committer. It sets CYBERSHADOW_CHECKPOINT_COMMIT=1 for its own
    commit after checking the window itself. Any other commit is refused until the newest commit is at least
    CYBERSHADOW_CHECKPOINT_DAYS days old (default 3), with the same 10-minute Task Scheduler grace the runner uses.

    A deliberate override is `git commit --no-verify` or setting CYBERSHADOW_CHECKPOINT_COMMIT=1.
#>
$ErrorActionPreference = 'Stop'

if ($env:CYBERSHADOW_CHECKPOINT_COMMIT -eq '1') {
    exit 0
}

# The first commit on an unborn branch establishes the anchor.
$null = & git rev-parse --verify --quiet HEAD
if ($LASTEXITCODE -ne 0) {
    exit 0
}

$raw = & git log -1 --format=%ct
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($raw)) {
    exit 0
}

$anchor = 0L
if (-not [long]::TryParse(([string]$raw).Trim(), [ref]$anchor)) {
    exit 0
}

$days = 3
if ($env:CYBERSHADOW_CHECKPOINT_DAYS) {
    $parsed = 0
    if ([int]::TryParse($env:CYBERSHADOW_CHECKPOINT_DAYS, [ref]$parsed) -and $parsed -gt 0) {
        $days = $parsed
    }
}

$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$due = $anchor + ($days * 86400L)
if ($now -lt ($due - 600L)) {
    $anchorText = [DateTimeOffset]::FromUnixTimeSeconds($anchor).LocalDateTime.ToString('yyyy-MM-dd HH:mm')
    $dueText = [DateTimeOffset]::FromUnixTimeSeconds($due).LocalDateTime.ToString('yyyy-MM-dd HH:mm')
    [Console]::Error.WriteLine("Refusing commit: newest commit is $anchorText; the next checkpoint is due $dueText.")
    [Console]::Error.WriteLine("The checkpoint policy allows one commit per $days-day window.")
    [Console]::Error.WriteLine('Set CYBERSHADOW_CHECKPOINT_COMMIT=1 only for the scheduled runner or an explicit override.')
    exit 1
}

exit 0
