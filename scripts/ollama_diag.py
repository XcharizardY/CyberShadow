#!/usr/bin/env python3
"""Diagnose Ollama latency for CyberShadow: are the models loaded, are they on the GPU, and does alternating between the
embedding model and the LLM force a reload each time (the benchmark shows ~2.4 s per query embedding)?

  python scripts/ollama_diag.py
  python scripts/ollama_diag.py --keep-alive 30m          # test whether a longer keep_alive changes the result

Read-only apart from sending a few tiny requests. Requires Ollama to be running.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from urllib.parse import urlsplit, urlunsplit

import httpx


def timed(fn) -> float:
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


class Ollama:
    def __init__(self, url: str, keep_alive: str | None, timeout: float = 180, embed_cpu: bool = False):
        self.client, self.keep_alive, self.embed_cpu = httpx.Client(base_url=url.rstrip("/"), timeout=timeout), keep_alive, embed_cpu

    def loaded(self) -> list[dict]:
        response = self.client.get("/api/ps")
        response.raise_for_status()
        return response.json().get("models", [])

    def embed(self, model: str, text: str = "How many paid vacation days do employees receive?") -> None:
        body = {"model": model, "input": [text]}
        if self.embed_cpu:
            body["options"] = {"num_gpu": 0}  # keep the small embedding model off the GPU so the LLM does not compete with it
        if self.keep_alive:
            body["keep_alive"] = self.keep_alive
        self.client.post("/api/embed", json=body).raise_for_status()

    def generate(self, model: str, prompt: str = "Reply with the single word OK.", num_predict: int = 8) -> tuple[float, float]:
        """Return (seconds to first token, total seconds) for a streamed generation."""
        body = {"model": model, "prompt": prompt, "stream": True, "options": {"num_predict": num_predict, "temperature": 0}}
        if self.keep_alive:
            body["keep_alive"] = self.keep_alive
        start, first = time.perf_counter(), None
        with self.client.stream("POST", "/api/generate", json=body) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if line and first is None and json.loads(line).get("response"):
                    first = time.perf_counter() - start
        total = time.perf_counter() - start
        return (first if first is not None else total), total


def describe(models: list[dict]) -> list[str]:
    rows = []
    for model in models:
        size, vram = model.get("size", 0), model.get("size_vram", 0)
        share = f"{100 * vram / size:.0f}% on GPU" if size else "unknown"
        rows.append(f"  {model.get('name', '?'):28} {size / 1e6:8.0f} MB  {share}")
    return rows or ["  (no models loaded)"]


LOCALHOST, LOOPBACK_IP, NO_PROXY = "localhost", "127.0.0.1", "localhost, ignoring proxy settings"


def probe_connections(url: str, embed_model: str, calls: int = 4) -> dict[str, float]:
    """Median seconds per call when every call opens a NEW connection, which is how the app talks to Ollama.

    The other steps reuse one connection, so a fixed per-connection cost (IPv6 fallback for 'localhost', a system proxy
    lookup) would be invisible to them but would be paid on every query by the app.
    """
    parts = urlsplit(url)
    port = f":{parts.port}" if parts.port else ""
    base = lambda host: urlunsplit((parts.scheme, f"{host}{port}", "", "", ""))
    variants = {LOCALHOST: (base("localhost"), True), LOOPBACK_IP: (base("127.0.0.1"), True), NO_PROXY: (base("localhost"), False)}
    results = {}
    for label, (target, trust_env) in variants.items():
        def call() -> None:
            httpx.post(f"{target}/api/embed", json={"model": embed_model, "input": ["connection test"]}, timeout=60, trust_env=trust_env).raise_for_status()
        call()  # untimed: makes sure the model is loaded
        results[label] = statistics.median(timed(call) for _ in range(calls))
    return results


def connection_findings(results: dict[str, float], slow_seconds: float) -> list[str]:
    localhost, ip, no_proxy = results[LOCALHOST], results[LOOPBACK_IP], results[NO_PROXY]
    if max(results.values()) <= slow_seconds:
        return []
    if localhost <= slow_seconds:
        return [f"Only one probe was slow ({max(results, key=results.get)}: {max(results.values()):.2f}s) and it is not how the app connects, so this is probably noise. Rerun to confirm."]
    findings = []
    if ip <= localhost / 3:
        findings.append(f"SLOW LOCALHOST: a fresh connection to 'localhost' takes {localhost:.2f}s but to 127.0.0.1 takes {ip:.2f}s (Windows tries IPv6 first and falls back). Set CYBERSHADOW_OLLAMA_URL=http://127.0.0.1:11434 and expect every retrieval and generation call to get faster by about that difference.")
    if no_proxy <= localhost / 3:
        findings.append(f"PROXY SETTINGS: ignoring system proxy settings cuts a fresh connection from {localhost:.2f}s to {no_proxy:.2f}s. Set NO_PROXY=localhost,127.0.0.1 for the app, or disable proxy auto-detection.")
    if not findings:
        findings.append(f"SLOW CONNECTIONS ON EVERY PATH: a fresh connection to Ollama takes {localhost:.2f}s whether by name, by IP, or ignoring proxies, while a reused connection is fast. Look at security software or network filters that inspect new local connections.")
    return findings


def diagnose(url: str, embed_model: str, llm_model: str, keep_alive: str | None, slow_seconds: float, out=print, embed_cpu: bool = False, connection_probe=probe_connections) -> list[str]:
    ollama = Ollama(url, keep_alive, embed_cpu=embed_cpu)
    findings: list[str] = []
    out(f"Ollama at {url}\n\nLoaded before the test:")
    for row in describe(ollama.loaded()):
        out(row)

    out("\n1. Embedding model, cold then warm")
    first = timed(lambda: ollama.embed(embed_model))
    warm = [timed(lambda: ollama.embed(embed_model)) for _ in range(5)]
    warm_median = statistics.median(warm)
    out(f"  first call {first:6.2f}s   warm median {warm_median:6.2f}s   (5 calls: {', '.join(f'{w:.2f}' for w in warm)})")

    out("\n2. LLM generation (streamed, 8 tokens): the first run includes loading the model")
    runs = [ollama.generate(llm_model) for _ in range(2)]
    for index, (ttft, total) in enumerate(runs, 1):
        out(f"  run {index} ({'cold, includes model load' if index == 1 else 'warm'}): first token {ttft:6.2f}s   total {total:6.2f}s")
    after_generation = ollama.loaded()
    out("\nLoaded after generation:")
    for row in describe(after_generation):
        out(row)

    out("\n3. Embedding straight after each LLM call (the alternating pattern the benchmark and the app use)")
    after = []
    for _ in range(3):
        ollama.generate(llm_model)
        after.append(timed(lambda: ollama.embed(embed_model)))
    after_median = statistics.median(after)
    out(f"  median {after_median:6.2f}s   (3 calls: {', '.join(f'{a:.2f}' for a in after)})   versus warm median {warm_median:.2f}s")

    out("\n4. Realistic alternation: a longer prompt and answer, then embed (closer to what the benchmark does)")
    filler = "Policy excerpt: employees must follow the documented approval process for every change. " * 12
    realistic, resident = [], []
    for _ in range(3):
        ollama.generate(llm_model, prompt=filler + "Summarise the policy in two sentences.", num_predict=48)
        resident.append(any(m.get("name", "").split(":")[0] == embed_model.split(":")[0] for m in ollama.loaded()))
        realistic.append(timed(lambda: ollama.embed(embed_model)))
    realistic_median = statistics.median(realistic)
    out(f"  median {realistic_median:6.2f}s   (3 calls: {', '.join(f'{r:.2f}' for r in realistic)})   embedding model still loaded after each generation: {resident}")

    out("\n5. A fresh connection per call (how the app calls Ollama), by name, by IP, and ignoring proxy settings")
    connections = connection_probe(url, embed_model)
    for label, seconds in connections.items():
        out(f"  {label:36} median {seconds:6.2f}s")

    out("\nFindings")
    for model in after_generation:
        size, vram = model.get("size", 0), model.get("size_vram", 0)
        if size and vram == 0:
            findings.append(f"CPU ONLY: {model['name']} is not on the GPU (size_vram is 0). Slow generation is expected; check the GPU driver/Ollama install, or use a smaller model.")
        elif size and vram < size:
            findings.append(f"PARTIAL GPU OFFLOAD: {model['name']} is only {100 * vram / size:.0f}% in GPU memory, so part of it runs on the CPU.")
    if after_median > max(3 * warm_median, slow_seconds):
        findings.append(f"MODEL SWAPPING: embedding takes {after_median:.2f}s right after the LLM ran but {warm_median:.2f}s when warm. The embedding model is being evicted when the LLM loads. Try OLLAMA_MAX_LOADED_MODELS=2 (restart Ollama) and a longer keep_alive, then rerun this script.")
    elif warm_median > slow_seconds:
        findings.append(f"SLOW EVEN WHEN WARM: embedding takes {warm_median:.2f}s with the model loaded and no swapping. That points to CPU execution or a very busy machine, not to reloads.")
    names = {m.get("name", "").split(":")[0] for m in after_generation}
    if embed_model.split(":")[0] not in names:
        findings.append(f"The embedding model '{embed_model}' is not loaded after the LLM ran (it was evicted when the LLM loaded). That costs one reload; whether it keeps happening is what steps 3 and 4 measure.")
    warm_ttft = runs[-1][0]  # the cold run includes loading the model, which happens once
    if warm_ttft > slow_seconds * 3:
        findings.append(f"SLOW FIRST TOKEN: {warm_ttft:.2f}s to the first generated token with the model already loaded. Streaming will not hide this wait.")
    if realistic_median > max(3 * warm_median, slow_seconds) and not any("MODEL SWAPPING" in f for f in findings):
        findings.append(f"EVICTION UNDER REALISTIC LOAD: embedding takes {realistic_median:.2f}s after a longer generation (warm: {warm_median:.2f}s) although short generations did not evict it. This matches the benchmark's per-query cost. Try --embed-cpu (keeps the embedding model off the GPU), a smaller LLM, or OLLAMA_MAX_LOADED_MODELS=2, then rerun.")
    findings.extend(connection_findings(connections, slow_seconds))
    if not findings:
        findings.append("Nothing unusual: embedding is fast when warm and stays fast after generation, and the models are loaded.")
    for finding in findings:
        out(f"  - {finding}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", default="http://localhost:11434")
    parser.add_argument("--embed-model", default="nomic-embed-text")
    parser.add_argument("--llm", default="llama3.2:3b")
    parser.add_argument("--keep-alive", default=None, help="for example 30m; sent with every request")
    parser.add_argument("--embed-cpu", action="store_true", help="run the embedding model on the CPU (num_gpu=0) to test whether that stops the evictions")
    parser.add_argument("--slow-seconds", type=float, default=1.0, help="what counts as slow")
    args = parser.parse_args()
    try:
        diagnose(args.url, args.embed_model, args.llm, args.keep_alive, args.slow_seconds, embed_cpu=args.embed_cpu)
    except httpx.HTTPError as exc:
        print(f"Could not talk to Ollama at {args.url}: {exc}\nIs Ollama running, and are both models pulled?", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
