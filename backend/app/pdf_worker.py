"""Bounded PDF text extraction, run as a separate process.

The API never parses an uploaded PDF itself: `ingestion._extract_pdf_isolated` starts this module as
`python -m app.pdf_worker MAX_PAGES MAX_CHARS MEMORY_MB`, writes the raw file to stdin and reads the
extracted text from stdout. A crash, hang or memory blow-up is therefore confined to a short-lived child.

Exit codes: 0 success, 1 parse failure, 2 page limit, 3 text limit.
"""

from __future__ import annotations

import io
import sys

EXIT_OK = 0
EXIT_PARSE_ERROR = 1
EXIT_PAGE_LIMIT = 2
EXIT_TEXT_LIMIT = 3


class PageLimitExceeded(Exception):
    pass


class TextLimitExceeded(Exception):
    pass


def _apply_memory_limit(memory_mb: int) -> None:
    """Best-effort address-space cap. Windows has no `resource` module, so there the parent timeout is the bound.

    Both soft and hard limits are lowered so code running in the child cannot raise them back. If the current hard
    limit is already lower, it wins.
    """
    if sys.platform == "win32":
        return
    try:
        import resource
    except ImportError:
        return
    requested = memory_mb * 1024 * 1024
    try:
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
    except (OSError, ValueError):
        return
    limit = requested if hard == resource.RLIM_INFINITY else min(requested, hard)
    try:
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (OSError, ValueError):
        pass


def extract_pdf(raw: bytes, max_pages: int, max_chars: int) -> str:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(raw))
    if len(reader.pages) > max_pages:
        raise PageLimitExceeded
    parts: list[str] = []
    total = 0
    for page in reader.pages:
        text = page.extract_text() or ""
        total += len(text)
        if total > max_chars:
            raise TextLimitExceeded
        parts.append(text)
    return "\n".join(parts)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3:
        sys.stderr.write("pdf worker: expected MAX_PAGES MAX_CHARS MEMORY_MB\n")
        return EXIT_PARSE_ERROR
    try:
        max_pages, max_chars, memory_mb = (int(value) for value in argv)
    except ValueError:
        sys.stderr.write("pdf worker: invalid limits\n")
        return EXIT_PARSE_ERROR
    if max_pages < 1 or max_chars < 1 or memory_mb < 1:
        sys.stderr.write("pdf worker: invalid limits\n")
        return EXIT_PARSE_ERROR
    _apply_memory_limit(memory_mb)
    try:
        text = extract_pdf(sys.stdin.buffer.read(), max_pages, max_chars)
    except PageLimitExceeded:
        sys.stderr.write("pdf worker: page limit exceeded\n")
        return EXIT_PAGE_LIMIT
    except TextLimitExceeded:
        sys.stderr.write("pdf worker: text limit exceeded\n")
        return EXIT_TEXT_LIMIT
    except Exception:
        # Deliberately no exception text: parser messages can contain document content.
        sys.stderr.write("pdf worker: parse failed\n")
        return EXIT_PARSE_ERROR
    sys.stdout.buffer.write(text.encode("utf-8", errors="replace"))
    sys.stdout.buffer.flush()
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
