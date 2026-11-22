# Scheduled checkpoint commits

`scripts/scheduled_commit.ps1` creates a checkpoint commit and pushes it to GitHub every three days. It is intended
for this Windows machine and is installed with Windows Task Scheduler. The runner itself enforces the three-day window,
and a pre-commit hook enforces the same window for manual commits, so the history stays at one commit per window.

## What it does

1. Refuses to run unless `main` is checked out in this repository.
2. Refuses to run during an in-progress merge, rebase, cherry-pick, revert or unmerged index. The guard runs before the
   interval check and before anything is staged, and it also applies to `-DryRun`.
3. Reads the newest commit time. If fewer than three days have elapsed, it leaves the working tree untouched and only
   retries an earlier unpushed commit.
4. When due, stages every non-ignored change. A force-added ignored path is unstaged before the commit, so the
   checkpoint never includes local-only files.
5. Creates one commit only when something changed, using `chore: scheduled checkpoint YYYY-MM-DD HH:mm`.
6. Pushes `main` to `origin/main` when local commits are ahead, including commits left behind by an earlier failed push.
7. Writes each run to `.git/scheduled-commit.log`.

The installer also points `core.hooksPath` at `scripts/hooks`. The `pre-commit` hook refuses a manual commit until
the three-day window is due, with the same 10-minute grace as the runner. The runner sets
`CYBERSHADOW_CHECKPOINT_COMMIT=1` for its own commit; that variable is also the explicit manual override. Setting
`CYBERSHADOW_CHECKPOINT_DAYS` makes the hook match a non-default interval.

The interval is anchored to the newest commit, not to a state file. That makes the gate survive reboots and missed
runs. A catch-up after sleep, a missed schedule or a manual run therefore creates at most one checkpoint per window.
It never creates empty commits. It does not run tests, rebase, merge or resolve conflicts. If the push fails, the commit
stays local and the next run retries it.

## Install

From the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_scheduled_commit.ps1
```

This registers the task `CyberShadow scheduled commit` to run every 3 days at **6:15 PM local time**. The trigger sits
after the three-day window opens, so a run on the due date is not skipped. `-StartDate yyyy-MM-dd` pins the first run
without changing the time of day, so a reinstall keeps the existing phase. The task runs as the current user and requires that user to be signed in, so Git
Credential Manager can supply the GitHub credential. The action passes the same interval to the runner, so the trigger
and the commit gate stay aligned. The installer also sets `core.hooksPath` to `scripts/hooks`; `-Uninstall` removes
that setting when it still points at the repository's hooks directory.

Options:

```powershell
# Different time, interval or first run
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_scheduled_commit.ps1 -Time 18:15 -DaysInterval 3 -StartDate 2026-11-24

# Replace the task and start a run immediately
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_scheduled_commit.ps1 -RunNow

# Remove it
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_scheduled_commit.ps1 -Uninstall
```

If the computer is off at the scheduled time, `StartWhenAvailable` runs the task at the next opportunity. The runner then checks the
newest commit and commits only if the three-day window has elapsed, so a late wake-up or a repeated run cannot produce
two checkpoints in one window.

## Check it

```powershell
Get-ScheduledTask -TaskName 'CyberShadow scheduled commit' | Format-List TaskName, State
Get-ScheduledTaskInfo -TaskName 'CyberShadow scheduled commit' | Select-Object LastRunTime, LastTaskResult, NextRunTime
Get-Content .\.git\scheduled-commit.log -Tail 20
git config --get core.hooksPath
```

Dry-run the runner without staging, committing or pushing. It reports the newest commit, the next due time and whether
the checkpoint is due:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\scheduled_commit.ps1 -DryRun
```

The gate is intentional. A deliberate manual checkpoint can bypass it:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\scheduled_commit.ps1 -Force
```

The clean-state guard has its own regression harness. It builds throwaway repositories in the system temp directory and
checks a clean dry run, an LF-conversion warning that must not look like a conflict, ignored and force-added private
paths, and merge, rebase, cherry-pick, revert, sequencer and unmerged-index refusals:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\tests\test_scheduled_commit_guard.ps1
```

The pre-commit guard has its own harness. It checks the first commit, a commit inside the window, the scheduled-runner
override, a due window and a custom interval:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\tests\test_commit_window_guard.ps1
```

## Caveats

- The task commits **all non-ignored work**, not only reviewed or passing work. It does not run the test suite first.
- `-Force` bypasses the three-day gate and is for a deliberate manual checkpoint only; the scheduled task never uses it.
  The runner sets `CYBERSHADOW_CHECKPOINT_COMMIT=1` for its own commit, so the pre-commit hook permits it.
- A manual `git commit` inside the window is refused. `git commit --no-verify` bypasses the hook, but it also bypasses
  the one-commit-per-window policy, so use `-Force` when a deliberate checkpoint is needed.
- Local-only tooling is excluded. `.env`, `data/`, `.venv/`, `tmp/`, `dist/`, `node_modules/` and other ignored paths stay out
  because Git ignores them.
- The repository must stay on `main`; the runner refuses to commit from another branch or a detached HEAD.
- The runner refuses to run while a merge, rebase, cherry-pick, revert or unmerged index is present. Finish or abort the
  operation first; the scheduled run will not resolve it for you.
- A push needs a cached HTTPS credential for `origin`. Without one, the run fails cleanly, logs the error and keeps the
  commit local.
- Pushing publishes the commit to GitHub. Do not leave secrets in non-ignored files.
