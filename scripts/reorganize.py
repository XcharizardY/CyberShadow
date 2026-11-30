#!/usr/bin/env python3
"""Reorganize the CyberShadow repository layout (see docs/decisions/005-repository-layout.md).

  python scripts/reorganize.py            dry run: prints the plan, changes nothing
  python scripts/reorganize.py --apply    moves files with `git mv` (history kept) and rewrites references
  python scripts/reorganize.py --check    scans for stale references and broken markdown links, changes nothing

Idempotent: sources that are already moved or missing are skipped, so it is safe to re-run (for example after
extracting a bundle that still uses the old paths). Moves guarded by a safety check are skipped with a reason
instead of breaking anything. Undo before committing with `git reset --hard HEAD` (the script requires a clean
tracked tree, so nothing of yours is lost).
"""
from __future__ import annotations

import argparse
import os
import posixpath
import re
import shutil
import subprocess
import sys
from pathlib import Path

DOC_MOVES = [
    ("docs/architecture.md", "docs/architecture/overview.md"),
    ("docs/system-design-0.7.md", "docs/architecture/system-design-0.7.md"),
    ("docs/rag.md", "docs/architecture/rag.md"),
    ("docs/mcp.md", "docs/architecture/mcp.md"),
    ("docs/security.md", "docs/security/security.md"),
    ("docs/threat-model.md", "docs/security/threat-model.md"),
    ("docs/privacy.md", "docs/security/privacy.md"),
    ("docs/deployment.md", "docs/operations/deployment.md"),
    ("docs/benchmarking.md", "docs/evaluation/benchmarking.md"),
    ("docs/benchmarking-company-v2.md", "docs/evaluation/benchmarking-company-v2.md"),
    ("docs/ai-evaluation.md", "docs/evaluation/ai-evaluation.md"),
    ("docs/experiment.md", "docs/evaluation/experiment.md"),
]
# Pre-strategy benchmark inputs/outputs. Moved only if no Python file still refers to them by name.
LEGACY_MOVES = [
    ("evaluation/datasets/synthetic_documents.json", "evaluation/legacy/synthetic_documents.json"),
    ("evaluation/queries/known_answers.json", "evaluation/legacy/known_answers.json"),
    ("evaluation/reports/latest.json", "evaluation/reports/legacy/latest.json"),
    ("evaluation/reports/deterministic_latest.json", "evaluation/reports/legacy/deterministic_latest.json"),
    ("evaluation/reports/ollama_latest.json", "evaluation/reports/legacy/ollama_latest.json"),
]
FRONTEND_MOVES = [("frontend/src.tsx", "frontend/src/main.tsx"), ("frontend/style.css", "frontend/src/style.css")]
FRONTEND_RELOCATED = {"frontend/style.css"}  # the only relative import src.tsx may have
TEXT_EDITS = [  # (file, old, new): applied only when the frontend move happens
    ("frontend/index.html", "/src.tsx", "/src/main.tsx"),
    ("frontend/tsconfig.json", '"src.tsx"', '"src"'),
]
GITIGNORE_LINES = ["tmp/", "*.tsbuildinfo"]
PYTEST_LINES = ["pythonpath = backend .", "testpaths = backend/tests"]
INDEX_ENTRIES = [  # (area, [(label, path relative to docs/)]); only entries whose file exists are listed
    ("Architecture", [("overview", "architecture/overview.md"), ("system design 0.7", "architecture/system-design-0.7.md"), ("RAG", "architecture/rag.md"), ("MCP", "architecture/mcp.md")]),
    ("Decisions", [("numbered ADRs", "decisions/")]),
    ("Security and privacy", [("security", "security/security.md"), ("threat model", "security/threat-model.md"), ("privacy", "security/privacy.md")]),
    ("Operations", [("deployment", "operations/deployment.md")]),
    ("Evaluation", [("benchmarking", "evaluation/benchmarking.md"), ("company_v2 benchmark", "evaluation/benchmarking-company-v2.md"), ("AI evaluation", "evaluation/ai-evaluation.md"), ("experiment protocol", "evaluation/experiment.md")]),
    ("Log", [("Engineering log", "log/engineering-log.md")]),
]
SKIP_DIRS = {".git", "node_modules", "data", "__pycache__", ".venv", "venv", "dist", ".pytest_cache", "reports", "tmp"}
TEXT_SUFFIXES = {".md", ".py", ".yml", ".yaml", ".ini", ".txt", ".tsx", ".ts", ".html", ".toml", ".cfg", ".ps1", ".xml"}
TEXT_NAMES = {"Dockerfile", ".gitignore", ".env.example"}
SELF = "scripts/reorganize.py"
LINK = re.compile(r"(\[[^\]]*\]\()([^)\s]+)(\))")


def find_root() -> tuple[Path, bool]:
    here = Path(__file__).resolve().parent
    try:
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=here, capture_output=True, text=True, check=True).stdout.strip()
        return Path(top), True
    except (OSError, subprocess.CalledProcessError):
        return here.parent, False


def git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=check)


def is_tracked(root: Path, rel: str) -> bool:
    return git(root, "ls-files", "--error-unmatch", "--", rel, check=False).returncode == 0


def iter_text_files(root: Path):
    # Prefer Git's view so ignored local-only trees are not scanned. The walk below is the fallback for a
    # directory extracted from a bundle without a repository.
    if (root / ".git").exists():
        result = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", check=False)
        for rel in result.stdout.split("\0"):
            if not rel or rel == SELF or not (root / rel).is_file():
                continue
            name = Path(rel).name
            if Path(rel).suffix in TEXT_SUFFIXES or name in TEXT_NAMES:
                yield rel
        return

    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            rel = (Path(folder) / name).relative_to(root).as_posix()
            if rel != SELF and (Path(name).suffix in TEXT_SUFFIXES or name in TEXT_NAMES):
                yield rel


def read(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8")


def referenced_by_python(root: Path, basename: str) -> list[str]:
    pattern = re.compile(r"(?<![\w.-])" + re.escape(basename))
    return [rel for rel in iter_text_files(root) if rel.endswith(".py") and pattern.search(read(root, rel))]


def frontend_safe(root: Path) -> tuple[bool, str]:
    source = root / "frontend/src.tsx"
    if not source.exists():
        return False, "frontend/src.tsx not found (already moved?)"
    for target in re.findall(r"""(?:from|import)\s*['"](\.{1,2}/[^'"]+)['"]""", source.read_text(encoding="utf-8")):
        if posixpath.normpath(posixpath.join("frontend", target)) not in FRONTEND_RELOCATED:
            return False, f"src.tsx imports {target!r}, which this script does not relocate"
    return True, ""


def build_plan(root: Path) -> tuple[list[tuple[str, str]], list[str], bool]:
    plan: list[tuple[str, str]] = []
    notes: list[str] = []
    for src, dst in DOC_MOVES:
        if (root / src).exists():
            plan.append((src, dst))
    for src, dst in LEGACY_MOVES:
        if not (root / src).exists():
            continue
        users = referenced_by_python(root, Path(src).name)
        if users:
            notes.append(f"SKIP {src}: still referenced by {', '.join(users)}")
        else:
            plan.append((src, dst))
    ok, why = frontend_safe(root)
    moving_frontend = ok
    if ok:
        plan += [(s, d) for s, d in FRONTEND_MOVES if (root / s).exists()]
    elif (root / "frontend/src.tsx").exists():
        notes.append(f"SKIP frontend move: {why}")
    for src, dst in plan:
        if (root / dst).exists():
            raise SystemExit(f"Refusing to continue: destination already exists: {dst}")
    return plan, notes, moving_frontend


def move(root: Path, use_git: bool, src: str, dst: str) -> None:
    (root / dst).parent.mkdir(parents=True, exist_ok=True)
    if use_git and is_tracked(root, src):
        git(root, "mv", "--", src, dst)
    else:
        shutil.move(str(root / src), str(root / dst))


def rewrite_links(text: str, old_file: str, new_file: str, moved: dict[str, str]) -> str:
    def fix(match: re.Match) -> str:
        head, target, tail = match.groups()
        path, hash_, fragment = target.partition("#")
        if not path or "://" in path or path.startswith(("mailto:", "/")):
            return match.group(0)
        old_target = posixpath.normpath(posixpath.join(posixpath.dirname(old_file), path))
        new_target = moved.get(old_target, old_target)
        if old_target == new_target and old_file == new_file:
            return match.group(0)
        new_path = posixpath.relpath(new_target, posixpath.dirname(new_file) or ".")
        if path.endswith("/") and not new_path.endswith("/"):
            new_path += "/"
        return f"{head}{new_path}{hash_}{fragment}{tail}"
    return LINK.sub(fix, text)


def rewrite_mentions(text: str, moved: dict[str, str]) -> str:
    mapping = {}
    for old, new in moved.items():
        mapping[old] = new
        mapping[old.replace("/", "\\")] = new.replace("/", "\\")
    pattern = re.compile(r"(?<![\w/\\.-])(" + "|".join(re.escape(o) for o in sorted(mapping, key=len, reverse=True)) + r")(?![\w/\\-])")
    return pattern.sub(lambda m: mapping[m.group(1)], text)


def ensure_lines(path: Path, lines: list[str], header: str | None = None) -> bool:
    text = path.read_text(encoding="utf-8") if path.exists() else (header or "")
    missing = [line for line in lines if not re.search(rf"^{re.escape(line)}\s*$", text, re.M)]
    if not missing:
        return False
    if header and not text.strip():
        text = header
    if header and text.strip() == header.strip():
        path.write_text(text.rstrip("\n") + "\n" + "\n".join(missing) + "\n", encoding="utf-8")
    elif path.name == "pytest.ini":
        path.write_text(re.sub(r"(\[pytest\]\s*\n)", lambda m: m.group(1) + "\n".join(missing) + "\n", text, count=1), encoding="utf-8")
    else:
        path.write_text(text.rstrip("\n") + "\n" + "\n".join(missing) + "\n", encoding="utf-8")
    return True


def build_index(root: Path) -> str:
    rows = ["# Documentation", "", "| Area | Start here |", "|---|---|"]
    for area, items in INDEX_ENTRIES:
        links = [f"[{label}]({path})" for label, path in items if (root / "docs" / path).exists()]
        if links:
            rows.append(f"| {area} | {', '.join(links)} |")
    return "\n".join(rows) + "\n"


def check(root: Path) -> int:
    olds = [s for s, _ in DOC_MOVES + LEGACY_MOVES + FRONTEND_MOVES if not (root / s).exists()]
    pattern = re.compile(r"(?<![\w/\\.-])(" + "|".join(re.escape(o) for o in olds) + r")(?![\w/\\-])") if olds else None
    problems = 0
    for rel in iter_text_files(root):
        text = read(root, rel)
        for number, line in enumerate(text.splitlines(), 1):
            if pattern and pattern.search(line):
                print(f"STALE PATH   {rel}:{number}: {line.strip()[:110]}"); problems += 1
        if rel.endswith(".md"):
            for match in LINK.finditer(text):
                path = match.group(2).partition("#")[0]
                if not path or "://" in path or path.startswith(("mailto:", "/")):
                    continue
                if not (root / posixpath.normpath(posixpath.join(posixpath.dirname(rel), path))).exists():
                    print(f"BROKEN LINK  {rel}: ({match.group(2)})"); problems += 1
    print("check: no stale paths or broken links" if not problems else f"check: {problems} problem(s)")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--allow-dirty", action="store_true", help="skip the clean-tree requirement")
    args = parser.parse_args()
    root, use_git = find_root()
    print(f"repository: {root} ({'git' if use_git else 'NOT a git repository: moves cannot be undone with git'})")
    if args.check:
        return check(root)
    plan, notes, frontend = build_plan(root)
    for src, dst in plan:
        print(f"MOVE  {src}  ->  {dst}")
    for note in notes:
        print(note)
    if not plan:
        print("nothing to move")
    if not args.apply:
        print("\nDry run only. Re-run with --apply to perform these changes.")
        return 0
    if use_git and not args.allow_dirty and git(root, "status", "--porcelain", "--untracked-files=no").stdout.strip():
        print("Refusing to run: tracked files have uncommitted changes. Commit or stash them first so this is one reviewable commit.")
        return 2
    moved = dict(plan)
    origin = {new: old for old, new in plan}
    for src, dst in plan:
        move(root, use_git, src, dst)
    if frontend:
        for file, old, new in TEXT_EDITS:
            target = root / file
            if target.exists() and old in target.read_text(encoding="utf-8"):
                target.write_text(target.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
                print(f"EDIT  {file}: {old} -> {new}")
    rewritten = []
    for rel in iter_text_files(root):
        text = read(root, rel)
        updated = rewrite_links(text, origin.get(rel, rel), rel, moved) if rel.endswith(".md") else text
        if moved:
            updated = rewrite_mentions(updated, moved)
        if updated != text:
            (root / rel).write_text(updated, encoding="utf-8")
            rewritten.append(rel)
    for rel in rewritten:
        print(f"REFS  updated references in {rel}")
    if ensure_lines(root / ".gitignore", GITIGNORE_LINES, header=""):
        print("EDIT  .gitignore: added tmp/ and *.tsbuildinfo")
    pytest_ini = root / "pytest.ini"
    if pytest_ini.exists() and ensure_lines(pytest_ini, PYTEST_LINES):
        print("EDIT  pytest.ini: added pythonpath and testpaths (PYTHONPATH is no longer needed)")
    tsbuild = "frontend/tsconfig.tsbuildinfo"
    if use_git and (root / tsbuild).exists() and is_tracked(root, tsbuild):
        git(root, "rm", "--cached", "-q", "--", tsbuild)
        print(f"GIT   stopped tracking {tsbuild} (build artifact; file kept on disk)")
    index = root / "docs/README.md"
    if (root / "docs").exists() and not index.exists():
        index.write_text(build_index(root), encoding="utf-8")
        print("NEW   docs/README.md")
    print("\nDone. Verify, then commit:")
    print("  python scripts/reorganize.py --check")
    print("  python -m pytest backend/tests -q")
    if frontend:
        print("  cd frontend; npm run build; cd ..")
    print('  git add -A; git commit -m "Reorganize repository layout (ADR-005)"')
    return 0


if __name__ == "__main__":
    sys.exit(main())
