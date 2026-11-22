"""Re-embed every document with the configured embedding provider.

    python scripts/database/reindex.py            # only documents whose vectors do not match the provider
    python scripts/database/reindex.py --force    # every document

Run it after changing CYBERSHADOW_EMBEDDING_MODEL or CYBERSHADOW_EMBEDDING_TASK_PREFIXES. Ollama must be running for the real provider.
Retrieval refuses to mix vectors from different embedding setups, so until this finishes, searches return a 409 asking for it.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.config import get_settings  # noqa: E402
from app.db import get_db  # noqa: E402
from app.embeddings import EmbeddingProviderError, get_embedding_provider  # noqa: E402
from app.ingestion import reindex_documents  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--force", action="store_true", help="re-embed every document, not only stale ones")
    arguments = parser.parse_args()
    try:
        provider = get_embedding_provider(get_settings())
    except EmbeddingProviderError as exc:
        print(f"Embedding provider unavailable: {exc}", file=sys.stderr)
        return 2
    session = get_db()
    db = next(session)
    try:
        summary = reindex_documents(db, provider, force=arguments.force)
    finally:
        session.close()
    print(json.dumps(summary, indent=2))
    return 1 if summary["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
