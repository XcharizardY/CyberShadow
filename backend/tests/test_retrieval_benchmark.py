"""The retrieval benchmark must be repeatable, side-effect free, and compare like with like."""
import pytest

from app.config import get_settings
from evaluation.retrieval_benchmark import P95_MIN_SAMPLES, _summary, benchmark, make_provider


@pytest.fixture()
def small_benchmark():
    return dict(chunks=24, dimensions=16, limit=3, batch_sizes=(1, 8), repeats=1, storage=("plaintext", "encrypted"))


def test_every_batch_size_and_storage_mode_returns_the_same_winners(small_benchmark):
    before = (get_settings().storage_encryption_enabled, get_settings().storage_encryption_secret)

    report = benchmark(**small_benchmark)

    measurements = report["measurements"]
    assert len(measurements) == 6  # two storage modes x (1, 8 and the whole-corpus row)
    assert {item["retention"] for item in measurements} == {"streamed", "whole corpus"}
    assert all(item["result_chunk_ids"] == measurements[0]["result_chunk_ids"] for item in measurements)
    assert all(item["cold_peak_mib"]["median"] > 0 for item in measurements)
    assert all(item["warm_peak_mib"]["median"] > 0 for item in measurements)
    assert (get_settings().storage_encryption_enabled, get_settings().storage_encryption_secret) == before


def test_the_whole_corpus_is_added_as_the_buffered_comparison(small_benchmark):
    report = benchmark(**small_benchmark)

    assert report["configuration"]["batch_sizes"] == [1, 8, 24]
    assert [item["batch_size"] for item in report["measurements"]] == [1, 8, 24, 1, 8, 24]
    assert [item["retention"] for item in report["measurements"]] == ["streamed", "streamed", "whole corpus"] * 2


def test_the_ollama_provider_uses_the_configured_endpoint_and_model(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "ollama_url", "http://127.0.0.1:11434/")
    monkeypatch.setattr(settings, "embedding_model", "test-embed")

    provider = make_provider("ollama", 768)

    assert provider.endpoint == "http://127.0.0.1:11434"
    assert provider.model == "test-embed"


def test_p95_requires_enough_samples():
    values = [float(value) for value in range(P95_MIN_SAMPLES)]

    summary = _summary(values)

    assert summary["samples"] == P95_MIN_SAMPLES
    assert summary["p95"] == pytest.approx(18.05)
    assert "p95" not in _summary(values[:-1])


def test_a_long_enough_run_reports_p95_for_both_phases():
    report = benchmark(
        chunks=4, dimensions=4, limit=1, batch_sizes=(1,), repeats=P95_MIN_SAMPLES, storage=("plaintext",),
    )

    assert all("p95" in item["cold_ms"] and "p95" in item["warm_ms"] for item in report["measurements"])


def test_latency_only_omits_memory_measurements(small_benchmark):
    report = benchmark(**{**small_benchmark, "measure_memory": False})

    assert report["configuration"]["memory"] is False
    assert all(
        "cold_peak_mib" not in item and "warm_peak_mib" not in item
        for item in report["measurements"]
    )
    assert all(item["cold_ms"]["samples"] == 1 for item in report["measurements"])


@pytest.mark.parametrize("overrides,message", [
    ({"chunks": 0}, "chunks"),
    ({"dimensions": 0}, "dimensions"),
    ({"limit": -1}, "limit"),
    ({"repeats": 0}, "repeats"),
    ({"batch_sizes": ()}, "batch sizes"),
    ({"batch_sizes": (1, 0)}, "batch sizes"),
    ({"storage": ("unknown",)}, "unknown storage"),
    ({"provider_name": "unknown"}, "unknown provider"),
])
def test_invalid_benchmark_settings_fail_before_running(small_benchmark, overrides, message):
    with pytest.raises(ValueError, match=message):
        benchmark(**{**small_benchmark, **overrides})
