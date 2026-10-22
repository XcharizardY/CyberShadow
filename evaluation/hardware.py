"""Machine and model fingerprint for benchmark reports.

A benchmark number only means something next to the hardware that produced it: a 7B model on a 2 GB laptop GPU and the
same model on a workstation are different measurements. Every probe here is best-effort and returns None (or an empty
list) instead of failing the run, because a report without a fingerprint is still better than no report.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys


def _windows_memory() -> tuple[int, int] | None:
    import ctypes

    class MemoryStatus(ctypes.Structure):
        _fields_ = [
            ("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
            ("total_physical", ctypes.c_ulonglong), ("available_physical", ctypes.c_ulonglong),
            ("total_page_file", ctypes.c_ulonglong), ("available_page_file", ctypes.c_ulonglong),
            ("total_virtual", ctypes.c_ulonglong), ("available_virtual", ctypes.c_ulonglong),
            ("available_extended_virtual", ctypes.c_ulonglong),
        ]

    status = MemoryStatus()
    status.length = ctypes.sizeof(status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return int(status.total_physical), int(status.available_physical)


def _posix_memory() -> tuple[int, int] | None:
    try:
        fields: dict[str, int] = {}
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                name, _, rest = line.partition(":")
                fields[name] = int(rest.split()[0]) * 1024
        return fields["MemTotal"], fields["MemAvailable"]
    except (OSError, KeyError, ValueError):
        return None


def memory() -> dict | None:
    """Total and currently available RAM. Available, not free, is what a model has to fit into."""
    values = _windows_memory() if sys.platform == "win32" else _posix_memory()
    if not values:
        return None
    total, available = values
    return {"total_gb": round(total / 1024**3, 1), "available_gb": round(available / 1024**3, 1)}


def gpus() -> list[dict]:
    """NVIDIA GPUs via nvidia-smi. Other vendors are not probed: a wrong fingerprint is worse than a missing one."""
    if not shutil.which("nvidia-smi"):
        return []
    try:
        result = subprocess.run(
            ["nvidia-smi", "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    found = []
    for line in result.stdout.splitlines():
        parts = [part.strip() for part in line.split(",")]
        if len(parts) == 3:
            found.append({"name": parts[0], "memory_mb": parts[1], "driver": parts[2]})
    return found


def model_details(ollama_url: str | None, model: str | None) -> dict | None:
    """What Ollama says it is running: parameter count, quantization, file size, context length, server version."""
    if not ollama_url or not model:
        return None
    try:
        import httpx

        root = ollama_url.rstrip("/")
        shown = httpx.post(f"{root}/api/show", json={"model": model}, timeout=10)
        shown.raise_for_status()
        payload = shown.json()
        details = payload.get("details") or {}
        info = payload.get("model_info") or {}
        size = None
        try:
            tags = httpx.get(f"{root}/api/tags", timeout=10)
            tags.raise_for_status()
            for entry in tags.json().get("models", []):
                if model in (entry.get("name"), entry.get("model")):
                    size = entry.get("size")
                    break
        except (httpx.HTTPError, ValueError):
            size = None
        version = None
        try:
            asked = httpx.get(f"{root}/api/version", timeout=5)
            asked.raise_for_status()
            version = asked.json().get("version")
        except (httpx.HTTPError, ValueError):
            version = None
        return {
            "name": model,
            "parameter_size": details.get("parameter_size"),
            "quantization": details.get("quantization_level"),
            "family": details.get("family"),
            "size_gb": round(size / 1024**3, 2) if isinstance(size, int) else None,
            "context_length": info.get("llama.context_length") or info.get("general.context_length"),
            "ollama_version": version,
        }
    except Exception:  # a fingerprint probe must never decide whether a benchmark run succeeds
        return None


def collect(endpoint: str | None = None, model: str | None = None, timeout_seconds: float | None = None) -> dict:
    return {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "machine": platform.machine(),
        "processor": platform.processor() or None,
        "cpu_count": os.cpu_count(),
        "memory": memory(),
        "gpus": gpus(),
        "endpoint": endpoint,
        "model_timeout_seconds": timeout_seconds,
        "model": model_details(endpoint, model),
    }
