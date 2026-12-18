"""Architecture fitness test: the backend's layering as an executable rule (docs/decisions/005-repository-layout.md).

A module may import from its own layer or a lower one, never a higher one. Layers 3 and 4 may import within
themselves (providers; services). Everything else must be strictly downward, so interfaces (admin, mcp_server,
main) cannot reach into each other, and shared logic cannot depend on an interface. Adding a module requires
assigning it a layer here, which is the point: the placement is a decision, not an accident.
"""
import ast
from pathlib import Path

APP_DIR = Path(__file__).parents[1] / "app"

LAYERS = {
    "app.config": 0,
    "app.db": 1, "app.storage_crypto": 1,
    "app.models": 2,
    "app.rag": 3, "app.prompt_safety": 3, "app.evidence": 3, "app.embeddings": 3, "app.llm": 3, "app.pdf_worker": 3,                      # prompt assembly, extraction and model providers
    "app.services": 4, "app.services.audit": 4, "app.services.authorization": 4, "app.services.accounts": 4, "app.services.document_changes": 4, "app.services.security_authorization": 4, "app.services.security_risk": 4, "app.services.security_triage": 4, "app.services.security_documents": 4, "app.services.security_import": 4, "app.services.security_queries": 4, "app.services.security_export": 4, "app.services.security_tools": 4, "app.services.security_answers": 4, "app.services.security_feedback": 4, "app.services.firewall_log": 4, "app.services.firewall_import": 4, "app.services.firewall_queries": 4, "app.services.firewall_alerts": 4, "app.services.retrieval": 4, "app.services.status": 4, "app.services.login_throttle": 4, "app.services.ai_keys": 4, "app.services.tools": 4, "app.services.agent": 4, "app.services.local_folders": 4, "app.services.text_edits": 4, "app.services.user_files": 4, "app.services.client_ip": 4, "app.services.chat_read_state": 4, "app.services.company_setup": 4,
    "app.security": 5, "app.ingestion": 5, "app.migrations": 5,           # use services and providers
    "app.indexing": 6,                                                    # background jobs over ingestion
    "app.auth_api": 7, "app.admin": 7, "app.chat": 7, "app.mcp_server": 7, "app.security_api": 7, "app.firewall_api": 7,  # interfaces; must not import each other
    "app.admission": 7,                                                   # ASGI admission middleware; interface concern
    "app.main": 8,                                                        # HTTP entry point, composes the rest
    "app.desktop_server": 8,                                               # desktop entry point; launches the HTTP app on loopback
    "app.purge": 8,                                                       # operator entry point; not imported by the app
    "app.init_db": 8,                                                     # operator entry point; creates and migrates a database
}
SAME_LAYER_ALLOWED = {3, 4}
WEB_FRAMEWORKS = {"fastapi", "starlette"}
WEB_FRAMEWORK_MIN_LAYER = 5      # shared logic below this layer stays interface-neutral (usable from MCP and tests)
OUTSIDE_PACKAGES_FORBIDDEN = {"evaluation", "tests"}
MCP_ONLY_MODULE = "app.mcp_server"


def discover(app_dir: Path) -> dict[str, tuple[Path, bool]]:
    modules = {}
    for path in sorted(app_dir.rglob("*.py")):
        relative = path.relative_to(app_dir).with_suffix("").parts
        is_package = relative[-1] == "__init__"
        parts = relative[:-1] if is_package else relative
        name = ".".join(("app", *parts)) if parts else "app"
        modules[name] = (path, is_package)
    return modules


def imports_of(name: str, path: Path, is_package: bool, known: set[str]) -> tuple[set[str], set[str]]:
    """Return (internal modules, external top-level packages) imported anywhere in the file, including inside functions."""
    package = name if is_package else name.rpartition(".")[0]
    internal, external = set(), set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                (internal if alias.name.split(".")[0] == "app" else external).add(alias.name if alias.name.split(".")[0] == "app" else alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".")
                base = ".".join(parts[: len(parts) - (node.level - 1)])
                target = f"{base}.{node.module}" if node.module else base
            else:
                target = node.module or ""
            if target.split(".")[0] != "app":
                external.add(target.split(".")[0])
                continue
            for alias in node.names:
                candidate = f"{target}.{alias.name}"
                internal.add(candidate if candidate in known else target)
    return internal, external


def find_cycle(graph: dict[str, set[str]]) -> list[str] | None:
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for neighbour in sorted(graph.get(node, ())):
            if state.get(neighbour) == 1:
                return stack[stack.index(neighbour):] + [neighbour]
            if neighbour not in state and neighbour in graph:
                found = visit(neighbour)
                if found:
                    return found
        stack.pop()
        state[node] = 2
        return None

    for start in sorted(graph):
        if start not in state:
            found = visit(start)
            if found:
                return found
    return None


def check_architecture(app_dir: Path, layers: dict[str, int]) -> list[str]:
    modules = discover(app_dir)
    known = set(modules)
    problems: list[str] = []
    graph: dict[str, set[str]] = {}
    for name, (path, is_package) in modules.items():
        if name == "app":
            continue
        if name not in layers:
            problems.append(f"{name} has no layer; assign one in LAYERS")
            continue
        internal, external = imports_of(name, path, is_package, known)
        internal.discard(name)
        graph[name] = {target for target in internal if target in layers}
        for target in sorted(internal):
            if target == "app":
                continue
            if target not in layers:
                problems.append(f"{name} imports {target}, which has no layer")
            elif layers[target] > layers[name]:
                problems.append(f"{name} (layer {layers[name]}) imports {target} (layer {layers[target]}): imports must point downward")
            elif layers[target] == layers[name] and layers[name] not in SAME_LAYER_ALLOWED:
                problems.append(f"{name} imports {target} in the same layer {layers[name]}: only layers {sorted(SAME_LAYER_ALLOWED)} may")
            if target == "app.main":
                problems.append(f"{name} imports app.main; only the entry point and tests may")
        if layers[name] < WEB_FRAMEWORK_MIN_LAYER and external & WEB_FRAMEWORKS:
            problems.append(f"{name} (layer {layers[name]}) imports {sorted(external & WEB_FRAMEWORKS)}: keep shared logic interface-neutral")
        if "mcp" in external and name != MCP_ONLY_MODULE:
            problems.append(f"{name} imports the mcp SDK; only {MCP_ONLY_MODULE} may")
        for package in sorted(external & OUTSIDE_PACKAGES_FORBIDDEN):
            problems.append(f"{name} imports {package}; application code must not depend on it")
    cycle = find_cycle(graph)
    if cycle:
        problems.append("import cycle: " + " -> ".join(cycle))
    return problems


def test_backend_respects_its_layers():
    problems = check_architecture(APP_DIR, LAYERS)
    assert not problems, "Architecture violations:\n  " + "\n  ".join(problems)


# --- the checker itself ------------------------------------------------------------------------------------

def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    for relative, source in files.items():
        target = tmp_path / "app" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    return tmp_path / "app"


TOY_LAYERS = {"app.config": 0, "app.db": 1, "app.models": 2, "app.services": 4, "app.services.a": 4, "app.services.b": 4, "app.admin": 7, "app.mcp_server": 7, "app.main": 8}


def test_checker_accepts_a_clean_tree(tmp_path):
    app = _tree(tmp_path, {
        "__init__.py": "", "config.py": "", "db.py": "from .config import x", "models.py": "from .db import Base",
        "services/__init__.py": "", "services/a.py": "from ..models import M", "services/b.py": "from .a import f\nfrom .. import models",
        "admin.py": "from fastapi import APIRouter\nfrom .services.a import f", "mcp_server.py": "from mcp.server.fastmcp import FastMCP\nfrom .services import b",
        "main.py": "from fastapi import FastAPI\nfrom .admin import router",
    })
    assert check_architecture(app, TOY_LAYERS) == []


def test_checker_reports_each_kind_of_violation(tmp_path):
    app = _tree(tmp_path, {
        "__init__.py": "", "config.py": "from .models import M",                       # upward import
        "db.py": "from .config import x", "models.py": "from .db import Base\nimport fastapi",  # web framework below layer 5
        "services/__init__.py": "", "services/a.py": "from .b import g\nimport mcp", "services/b.py": "from .a import f",  # cycle + mcp outside mcp_server
        "admin.py": "from .mcp_server import tool", "mcp_server.py": "from .main import app\nimport evaluation",  # same-layer, imports main, forbidden package
        "main.py": "", "stray.py": "",                                                   # stray: no layer
    })
    report = "\n".join(check_architecture(app, TOY_LAYERS))
    for expected in ("imports must point downward", "interface-neutral", "import cycle", "only app.mcp_server may", "same layer 7", "imports app.main", "imports evaluation; application code must not depend on it", "app.stray has no layer"):
        assert expected in report, f"missing: {expected}\n{report}"


def test_function_level_imports_are_checked(tmp_path):
    app = _tree(tmp_path, {"__init__.py": "", "config.py": "def f():\n    from .main import app", "main.py": ""})
    assert any("downward" in problem for problem in check_architecture(app, {"app.config": 0, "app.main": 8}))
