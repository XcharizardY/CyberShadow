"""The latency diagnostic must tell apart model swapping, CPU-only execution, partial offload and a healthy setup.

It is tested against a fake Ollama server whose behaviour is controlled, so each verdict is exercised for real.
"""
import importlib.util
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "ollama_diag.py"
spec = importlib.util.spec_from_file_location("ollama_diag", SCRIPT)
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)

EMBED, LLM = "nomic-embed-text", "llama3.2:3b"


class FakeOllama:
    """Models load on demand (costing load_delay); max_loaded > 1 keeps both resident, 1 evicts the other."""

    def __init__(self, max_loaded=2, vram_share=1.0, load_delay=0.25, embed_delay=0.01, evict_on_long=False):
        self.max_loaded, self.vram_share, self.load_delay, self.embed_delay = max_loaded, vram_share, load_delay, embed_delay
        self.evict_on_long, self.cpu_embed = evict_on_long, False  # evict_on_long: a long generation pushes the embedding model out
        self.loaded: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, payload):
                data = json.dumps(payload).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

            def do_GET(self):
                models = [{"name": name, "size": 2_000_000_000, "size_vram": int(2_000_000_000 * outer.vram_share)} for name in outer.loaded]
                self._json({"models": models})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.ensure_loaded(body["model"])
                if self.path == "/api/embed":
                    if body.get("options", {}).get("num_gpu") == 0:
                        outer.cpu_embed = True  # CPU-resident embedding model does not compete for GPU memory
                    time.sleep(outer.embed_delay)
                    return self._json({"embeddings": [[0.1, 0.2]]})
                self.send_response(200); self.send_header("Content-Type", "application/x-ndjson"); self.end_headers()
                for chunk, done in (("O", False), ("K", True)):
                    self.wfile.write((json.dumps({"response": chunk, "done": done}) + "\n").encode()); self.wfile.flush(); time.sleep(0.01)
                if outer.evict_on_long and body.get("options", {}).get("num_predict", 0) > 16 and not outer.cpu_embed:
                    outer.loaded = [name for name in outer.loaded if not name.startswith("nomic-embed-text")]

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def ensure_loaded(self, model):
        name = model if ":" in model else f"{model}:latest"
        if name in self.loaded:
            return
        time.sleep(self.load_delay)  # loading a model costs time
        while len(self.loaded) >= self.max_loaded:
            self.loaded.pop(0)  # evict the oldest
        self.loaded.append(name)

    def close(self):
        self.server.shutdown(); self.server.server_close()


def fast_connections(url, model):
    # The real probe opens connections to 'localhost', whose speed depends on the host (on Windows it can take ~2 s to fall
    # back from IPv6), so the model-swapping scenarios inject a fixed result and stay independent of the machine running them.
    return {diag.LOCALHOST: 0.01, diag.LOOPBACK_IP: 0.01, diag.NO_PROXY: 0.01}


def run(embed_cpu=False, **fake_options):
    fake = FakeOllama(**fake_options)
    lines = []
    try:
        findings = diag.diagnose(fake.url, EMBED, LLM, keep_alive=None, slow_seconds=0.1, out=lines.append, embed_cpu=embed_cpu, connection_probe=fast_connections)
    finally:
        fake.close()
    return findings, "\n".join(lines)


def test_one_model_at_a_time_is_diagnosed_as_swapping():
    findings, report = run(max_loaded=1)
    text = " ".join(findings)
    assert "MODEL SWAPPING" in text and "OLLAMA_MAX_LOADED_MODELS=2" in text
    assert "is not loaded after the LLM ran" in text  # the evidence the user can check
    assert "CPU ONLY" not in text


def test_both_models_resident_is_healthy():
    findings, _ = run(max_loaded=2)
    assert findings == ["Nothing unusual: embedding is fast when warm and stays fast after generation, and the models are loaded."]


def test_cpu_only_is_diagnosed_without_blaming_swapping():
    findings, report = run(max_loaded=2, vram_share=0.0)
    assert any(f.startswith("CPU ONLY") for f in findings) and not any("SWAPPING" in f for f in findings)
    assert "0% on GPU" in report


def test_partial_gpu_offload_is_reported_with_the_share():
    findings, _ = run(max_loaded=2, vram_share=0.6)
    assert any(f.startswith("PARTIAL GPU OFFLOAD") and "60%" in f for f in findings)


def test_slow_embedding_when_warm_is_not_blamed_on_reloads():
    findings, _ = run(max_loaded=2, embed_delay=0.2)
    assert any(f.startswith("SLOW EVEN WHEN WARM") for f in findings) and not any("SWAPPING" in f for f in findings)


def test_unreachable_ollama_returns_a_clear_error(capsys, monkeypatch):
    monkeypatch.setattr("sys.argv", ["ollama_diag.py", "--url", "http://127.0.0.1:9"])
    assert diag.main() == 2
    assert "Is Ollama running" in capsys.readouterr().err


def test_a_slow_cold_start_is_not_reported_as_a_slow_first_token():
    # Regression: the first generation includes loading the model. Only the warm run decides whether first tokens are slow.
    findings, report = run(max_loaded=2, load_delay=1.0)
    assert not any("SLOW FIRST TOKEN" in f for f in findings)
    assert "cold, includes model load" in report and "warm" in report


def test_eviction_that_only_happens_under_a_realistic_load_is_found():
    findings, report = run(max_loaded=2, evict_on_long=True)  # short generations leave the embedding model alone
    text = " ".join(findings)
    assert "EVICTION UNDER REALISTIC LOAD" in text and "--embed-cpu" in text and "SWAPPING" not in text
    assert "[False, False, False]" in report  # the evidence: the embedding model is gone after every long generation


def test_the_embed_cpu_flag_reaches_the_server_and_stops_that_eviction():
    findings, report = run(max_loaded=2, evict_on_long=True, embed_cpu=True)
    assert findings == ["Nothing unusual: embedding is fast when warm and stays fast after generation, and the models are loaded."]
    assert "[True, True, True]" in report


# --- the per-connection cost the other steps cannot see ----------------------------------------------------------

def timings(localhost, ip, no_proxy):
    return {diag.LOCALHOST: localhost, diag.LOOPBACK_IP: ip, diag.NO_PROXY: no_proxy}


def test_fast_connections_produce_no_finding():
    assert diag.connection_findings(timings(0.07, 0.07, 0.07), slow_seconds=1.0) == []


def test_a_slow_localhost_that_the_ip_avoids_is_diagnosed_with_the_fix():
    findings = diag.connection_findings(timings(2.4, 0.07, 2.3), slow_seconds=1.0)
    assert len(findings) == 1 and findings[0].startswith("SLOW LOCALHOST") and "CYBERSHADOW_OLLAMA_URL=http://127.0.0.1:11434" in findings[0]


def test_a_proxy_lookup_cost_is_diagnosed_separately():
    findings = diag.connection_findings(timings(2.4, 2.3, 0.07), slow_seconds=1.0)
    assert len(findings) == 1 and findings[0].startswith("PROXY SETTINGS") and "NO_PROXY" in findings[0]


def test_slow_on_every_path_points_at_security_software_not_at_the_app():
    findings = diag.connection_findings(timings(2.4, 2.4, 2.4), slow_seconds=1.0)
    assert len(findings) == 1 and findings[0].startswith("SLOW CONNECTIONS ON EVERY PATH")


def test_one_odd_probe_is_not_treated_as_a_diagnosis():
    findings = diag.connection_findings(timings(0.07, 2.4, 0.07), slow_seconds=1.0)
    assert len(findings) == 1 and "probably noise" in findings[0]


def test_diagnose_reports_the_connection_verdict_from_an_injected_probe():
    fake = FakeOllama(max_loaded=2)
    lines = []
    try:
        findings = diag.diagnose(fake.url, EMBED, LLM, keep_alive=None, slow_seconds=0.1, out=lines.append, connection_probe=lambda url, model: timings(2.4, 0.07, 2.3))
    finally:
        fake.close()
    assert any(f.startswith("SLOW LOCALHOST") for f in findings)
    assert "5. A fresh connection per call" in "\n".join(lines) and "localhost, ignoring proxy settings" in "\n".join(lines)


def test_the_real_probe_runs_against_a_server_and_measures_all_three_variants():
    # Exercises the actual httpx code path (three variants, fresh connection each call). It asserts that every variant was
    # measured, not how fast: 'localhost' is legitimately slow on some hosts, which is what the diagnostic exists to find.
    fake = FakeOllama(max_loaded=2)
    try:
        results = diag.probe_connections(fake.url, EMBED, calls=2)
    finally:
        fake.close()
    assert set(results) == {diag.LOCALHOST, diag.LOOPBACK_IP, diag.NO_PROXY} and all(v > 0 for v in results.values())
