"""Benchmark for the ADR-020 retrieval cost controls.

The point is memory and end-to-end retrieval cost, not model quality: the default synthetic provider replaces Ollama,
so the measurement covers the exact-scan, decryption, tokenization and top-k path without a multi-minute embedding
call. Pass `--provider ollama` for the configured local embedding model when a real-vector run is wanted. The
whole-corpus batch is the comparison point for the old behaviour: the same code with `ROW_BATCH_SIZE == chunks`
retains every authorized row until ranking.

Peak memory is measured with `tracemalloc`, so the absolute latency includes tracing overhead. Compare rows within one
report, not against production timings. Pass `--latency-only` to skip tracing when the goal is a p95 latency sample;
p95 is reported once a row has at least 20 samples. Run with:

    $env:PYTHONPATH = "$PWD\backend"
    python -m evaluation.retrieval_benchmark --chunks 2000 --storage both
    python -m evaluation.retrieval_benchmark --chunks 2000 --latency-only --repeats 40 --batch-sizes 64 512 --storage both
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
import tracemalloc
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.db import Base
from app.embeddings import EmbeddingProvider, OllamaEmbeddingProvider, clear_query_embedding_cache, embed_documents, local_endpoint_or_raise
from app.models import CHUNK_EMBEDDING_DOMAIN, CHUNK_TEXT_DOMAIN, Chunk, Document, Source, User
from app.rag import serialize
from app.services import retrieval as retrieval_service
from app.storage_crypto import encrypt_text

ROOT = Path(__file__).resolve().parent
TEMP_ROOT = ROOT.parent / "tmp"
DEFAULT_CHUNKS = 2_000
DEFAULT_DIMENSIONS = 768
DEFAULT_BATCH_SIZES = (1, 64, 512)
DEFAULT_LIMIT = 5
DEFAULT_REPEATS = 3
P95_MIN_SAMPLES = 20
MAX_REPEATS = 100


def _unit_vector(values: np.ndarray) -> list[float]:
    values = np.asarray(values, dtype=np.float64)
    norm = float(np.linalg.norm(values)) or 1.0
    return (values / norm).tolist()


class SyntheticEmbeddingProvider(EmbeddingProvider):
    """A deterministic local provider with the configured dimension, so no Ollama call is needed."""

    name = "synthetic"

    def __init__(self, dimensions: int):
        self.dimensions = dimensions
        self.model = f"synthetic-{dimensions}"
        self.query_vector = _unit_vector(np.random.default_rng(20261104).standard_normal(dimensions))

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self.query_vector.copy() for _ in texts]


def make_provider(provider_name: str, dimensions: int) -> EmbeddingProvider:
    if provider_name == "synthetic":
        return SyntheticEmbeddingProvider(dimensions)
    if provider_name == "ollama":
        settings = get_settings()
        local_endpoint_or_raise(settings)
        return OllamaEmbeddingProvider(
            settings.ollama_url, settings.embedding_model, settings.model_timeout_seconds, settings.embedding_task_prefixes,
        )
    raise ValueError(f"unknown provider: {provider_name}")


@contextmanager
def storage_mode(encrypted: bool):
    """Toggle the content-encryption settings for one corpus and always restore the process configuration."""
    settings = get_settings()
    enabled, secret = settings.storage_encryption_enabled, settings.storage_encryption_secret
    settings.storage_encryption_enabled = encrypted
    settings.storage_encryption_secret = "retrieval-benchmark-" + "k" * 40 if encrypted else ""
    try:
        yield
    finally:
        settings.storage_encryption_enabled, settings.storage_encryption_secret = enabled, secret


@contextmanager
def database():
    """A disposable on-disk SQLite database. On-disk keeps the corpus out of the measured Python heap."""
    TEMP_ROOT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="retrieval-benchmark-", dir=TEMP_ROOT) as directory:
        engine = create_engine(f"sqlite:///{Path(directory) / 'benchmark.db'}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(engine)
        session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
        try:
            yield session
        finally:
            session.close()
            engine.dispose()


def build_corpus(chunks: int, dimensions: int, provider_name: str, provider: EmbeddingProvider) -> tuple[list[str], list[list[float]], int]:
    """Build the texts once and embed them once, so both storage modes compare the same vectors."""
    body = "alpha beta gamma delta epsilon zeta eta theta " * 160  # about the size of a 900-character chunk
    texts = [f"section {ordinal} policy {body}" for ordinal in range(chunks)]
    if provider_name == "synthetic":
        rng = np.random.default_rng(7)
        vectors = [_unit_vector(rng.standard_normal(dimensions)) for _ in range(chunks)]
    else:
        vectors = []
        for start in range(0, chunks, 128):  # the provider applies its own smaller HTTP batch size
            vectors.extend(embed_documents(provider, texts[start:start + 128]))
    if len(vectors) != chunks or not vectors:
        raise RuntimeError(f"Embedding provider returned {len(vectors)} vectors for {chunks} chunks")
    actual_dimensions = len(vectors[0])
    if any(len(vector) != actual_dimensions for vector in vectors):
        raise RuntimeError("Embedding provider returned inconsistent vector dimensions")
    return texts, vectors, actual_dimensions


def seed_database(db: Session, texts: list[str], vectors: list[list[float]], provider: EmbeddingProvider) -> User:
    """Insert one source/document pair and the pre-embedded chunk rows, in bounded insert batches."""
    source = Source(name="retrieval-benchmark", kind="benchmark")
    document = Document(
        source=source, filename="benchmark.md", content_type="text/markdown", content_hash="0" * 64,
        text_encrypted="", allowed_roles="admin", status="indexed", lifecycle="current",
    )
    user = User(username="retrieval-benchmark-admin", password_hash="not-used", role="admin")
    db.add_all([source, document, user])
    db.flush()
    # Row-bound encryption needs the assigned id; the empty placeholder above is never committed.
    document.text = "Synthetic retrieval benchmark."

    rows: list[dict] = []
    for ordinal, (text, vector) in enumerate(zip(texts, vectors)):
        binding = f"{document.id}:{ordinal}"
        rows.append({
            "document_id": document.id, "ordinal": ordinal,
            # Encrypt before the bulk insert, which bypasses the ORM properties. When encryption is off these values
            # pass through unchanged, so both modes insert through the same path.
            "text": encrypt_text(text, CHUNK_TEXT_DOMAIN, binding),
            "embedding": encrypt_text(serialize(vector), CHUNK_EMBEDDING_DOMAIN, binding),
            "embedding_model": provider.identity,
        })
        if len(rows) >= 500:
            db.execute(Chunk.__table__.insert(), rows)
            rows.clear()
    if rows:
        db.execute(Chunk.__table__.insert(), rows)
    db.commit()
    return user


def _retrieve_once(
    db: Session, user: User, query: str, limit: int, *, cold: bool, measure_memory: bool,
) -> tuple[list[int], float, int | None]:
    if cold:
        retrieval_service.clear_vector_cache()
        clear_query_embedding_cache()  # every batch-size row pays the same cold query-embedding cost
    was_tracing = tracemalloc.is_tracing()
    if measure_memory:
        if not was_tracing:
            tracemalloc.start()
        else:
            tracemalloc.reset_peak()
    started = time.perf_counter()
    found = retrieval_service.retrieve(db, user, query, limit)
    elapsed_ms = (time.perf_counter() - started) * 1000
    peak_bytes = tracemalloc.get_traced_memory()[1] if measure_memory else None
    if measure_memory and not was_tracing:
        tracemalloc.stop()
    return [item.chunk_id for item in found], elapsed_ms, peak_bytes


def _summary(values: list[float]) -> dict:
    """Min/median/max plus p95 once there are enough samples for it to mean something."""
    summary = {
        "samples": len(values),
        "median": round(statistics.median(values), 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }
    if len(values) >= P95_MIN_SAMPLES:
        summary["p95"] = round(float(np.percentile(values, 95)), 3)
    return summary


def _mib_summary(values: list[int]) -> dict:
    return _summary([value / 1024**2 for value in values])


def benchmark(
    *,
    chunks: int = DEFAULT_CHUNKS,
    dimensions: int = DEFAULT_DIMENSIONS,
    limit: int = DEFAULT_LIMIT,
    batch_sizes: tuple[int, ...] = DEFAULT_BATCH_SIZES,
    repeats: int = DEFAULT_REPEATS,
    storage: tuple[str, ...] = ("plaintext", "encrypted"),
    provider_name: str = "synthetic",
    measure_memory: bool = True,
    query: str = "section 0 policy",
) -> dict:
    if chunks < 1 or dimensions < 1 or limit < 0 or repeats < 1:
        raise ValueError("chunks, dimensions and repeats must be positive and limit must be non-negative")
    if not batch_sizes or any(size < 1 for size in batch_sizes):
        raise ValueError("batch sizes must be positive")
    sizes = sorted(set(batch_sizes) | {chunks})  # the whole-corpus row is the old buffering behaviour
    provider = make_provider(provider_name, dimensions)
    texts, vectors, dimensions = build_corpus(chunks, dimensions, provider_name, provider)
    original_provider = retrieval_service.get_embedding_provider
    original_batch_size = retrieval_service.ROW_BATCH_SIZE
    retrieval_service.get_embedding_provider = lambda _settings: provider
    measurements: list[dict] = []
    try:
        for mode in storage:
            if mode not in {"plaintext", "encrypted"}:
                raise ValueError(f"unknown storage mode: {mode}")
            with storage_mode(mode == "encrypted"), database() as db:
                user = seed_database(db, texts, vectors, provider)
                try:
                    for batch_size in sizes:
                        retrieval_service.ROW_BATCH_SIZE = batch_size
                        cold_ms: list[float] = []
                        cold_peak: list[int] = []
                        warm_ms: list[float] = []
                        warm_peak: list[int] = []
                        expected_ids: list[int] | None = None
                        for _ in range(repeats):
                            ids, elapsed, peak = _retrieve_once(
                                db, user, query, limit, cold=True, measure_memory=measure_memory,
                            )
                            cold_ms.append(elapsed)
                            if peak is not None:
                                cold_peak.append(peak)
                            if expected_ids is None:
                                expected_ids = ids
                            elif ids != expected_ids:
                                raise RuntimeError(f"result changed with storage={mode} batch_size={batch_size}")
                            ids, elapsed, peak = _retrieve_once(
                                db, user, query, limit, cold=False, measure_memory=measure_memory,
                            )
                            warm_ms.append(elapsed)
                            if peak is not None:
                                warm_peak.append(peak)
                            if ids != expected_ids:
                                raise RuntimeError(f"warm result changed with storage={mode} batch_size={batch_size}")
                        measurement = {
                            "storage": mode,
                            "batch_size": batch_size,
                            "retention": "whole corpus" if batch_size >= chunks else "streamed",
                            "result_chunk_ids": expected_ids,
                            "cold_ms": _summary(cold_ms),
                            "warm_ms": _summary(warm_ms),
                        }
                        if measure_memory:
                            measurement["cold_peak_mib"] = _mib_summary(cold_peak)
                            measurement["warm_peak_mib"] = _mib_summary(warm_peak)
                        measurements.append(measurement)
                finally:
                    retrieval_service.ROW_BATCH_SIZE = original_batch_size
                    retrieval_service.clear_vector_cache()
    finally:
        retrieval_service.get_embedding_provider = original_provider
        retrieval_service.clear_vector_cache()
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "query": query,
        "configuration": {
            "chunks": chunks, "dimensions": dimensions, "limit": limit, "batch_sizes": sizes, "repeats": repeats,
            "storage": list(storage), "provider": provider_name, "embedding_model": provider.identity,
            "memory": measure_memory,
        },
        "measurements": measurements,
        "interpretation": (
            f"{provider_name} embedding provider benchmark of the exact-scan path. "
            + (
                "tracemalloc peak includes retrieval objects and is slightly slower than untraced retrieval; compare "
                "rows within this report, not against production timings."
                if measure_memory else
                "Latency-only mode: tracemalloc was not enabled, so no peak memory is reported and timings are "
                "closer to untraced retrieval."
            )
            + f" p95 is reported once a row has at least {P95_MIN_SAMPLES} samples."
            + " Cold rows clear the vector cache and the query-embedding cache, so they include one query embedding; "
            "warm rows reuse both caches. The whole-corpus row exercises the same code with no streaming."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chunks", type=int, default=DEFAULT_CHUNKS)
    parser.add_argument("--dimensions", type=int, default=DEFAULT_DIMENSIONS)
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    parser.add_argument("--batch-sizes", type=int, nargs="+", default=list(DEFAULT_BATCH_SIZES))
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--storage", choices=("both", "plaintext", "encrypted"), default="both")
    parser.add_argument("--provider", choices=("synthetic", "ollama"), default="synthetic", help="synthetic avoids a model call; ollama uses the configured local embedding model")
    parser.add_argument("--latency-only", action="store_true", help="skip tracemalloc and omit peak memory; p95 appears when a row has at least 20 samples")
    parser.add_argument("--query", default="section 0 policy")
    parser.add_argument("--output", type=Path, help="write the full JSON report here")
    args = parser.parse_args()
    if not 1 <= args.repeats <= MAX_REPEATS:
        parser.error(f"--repeats must be between 1 and {MAX_REPEATS}")
    storage = ("plaintext", "encrypted") if args.storage == "both" else (args.storage,)
    report = benchmark(
        chunks=args.chunks, dimensions=args.dimensions, limit=args.limit,
        batch_sizes=tuple(args.batch_sizes), repeats=args.repeats, storage=storage,
        provider_name=args.provider, measure_memory=not args.latency_only, query=args.query,
    )
    text = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
        print(json.dumps({"output": str(args.output), "measurements": report["measurements"]}, indent=2))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
