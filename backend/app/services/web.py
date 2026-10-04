"""Public web search and bounded page reads for the Company assistant. This is deliberately not a browser.

A general browser is an unbounded capability: it can use the user's cookies, reach localhost and private networks,
download files, submit forms and follow page instructions. This module offers public web search plus bounded HTTP GETs
with no cookies, credentials, proxy or user profile. It returns text only and never executes page JavaScript.

The network boundary is enforced here, not by the model:

* the URL must be http(s), use a default port, have no userinfo and name a public DNS host; an optional administrator
  host list can narrow page reading, while the configured search endpoint is checked against its own exact host;
* every DNS answer must be globally routable, and the validated address is pinned for the connection (so a DNS
  answer cannot change between the check and the connect);
* redirects are followed manually and each hop is revalidated;
* responses are capped by time and bytes, compression is refused, and only text/html, text/plain and XHTML are
  accepted;
* extracted text is run through the same instruction quarantine as document text and is labelled untrusted in the
  tool result. A page can still contain a paraphrased prompt injection; this is a speed bump, not a guarantee.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, parse_qs, urlencode, urljoin, urlsplit, urlunsplit

from ..config import LOOPBACK_HOSTS, Settings, WorkspaceType
from ..prompt_safety import quarantine_instructions
from ..rag import neutralize_markup

MAX_URL_CHARS = 2000
MAX_TEXT_CHARS = 12_000
MAX_HEADER_BYTES = 64 * 1024
MAX_HEADER_COUNT = 100
ALLOWED_CONTENT_TYPES = {"text/html", "application/xhtml+xml", "text/plain"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SAFE_CHARSETS = {"utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin-1", "windows-1252", "cp1252"}
_BLOCK_TAGS = {
    "address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt", "fieldset", "figcaption", "figure",
    "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre",
    "section", "table", "td", "th", "tr", "ul",
}
_SKIP_TAGS = {"canvas", "embed", "iframe", "noscript", "object", "script", "style", "svg", "template"}
_DNS_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="cybershadow-dns")


class WebError(ValueError):
    """A web read was refused or failed. The message is safe to show to the model and the user."""


@dataclass(frozen=True)
class _Target:
    url: str
    scheme: str
    host: str
    port: int
    request_target: str
    addresses: tuple[tuple[int, tuple], ...]


@dataclass(frozen=True)
class _Fetched:
    status: int
    headers: dict[str, str]
    body: bytes


class _DeadlineWatchdog:
    """Close the socket at the wall-clock deadline.

    `http.client` timeouts are per socket operation, so a server that trickles one header byte just before each
    timeout can otherwise keep a response alive indefinitely. The watchdog interrupts that read from another thread.
    """

    def __init__(self, connection: http.client.HTTPConnection, deadline: float) -> None:
        self._connection = connection
        self._timer = threading.Timer(max(0.001, deadline - time.monotonic()), self._abort)
        self._timer.daemon = True
        self._timer.start()

    def _abort(self) -> None:
        sock = getattr(self._connection, "sock", None)
        if sock is None:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def cancel(self) -> None:
        self._timer.cancel()


@dataclass(frozen=True)
class WebPage:
    url: str
    title: str
    text: str
    status: int
    nbytes: int
    content_type: str
    removed: int

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "title": self.title,
            "text": self.text,
            "status": self.status,
            "bytes": self.nbytes,
            "content_type": self.content_type,
            "removed": self.removed,
        }


def audit_host(url: str) -> str:
    """A log-safe target: the host only, never the path, query, page title or content."""
    try:
        return (urlsplit(url).hostname or "")[:255]
    except ValueError:
        return ""


def _normalise_host(host: str) -> str:
    if not host:
        raise WebError("That URL has no host name")
    try:
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        raise WebError("That URL has an invalid host name") from None
    if not host or len(host) > 253 or ".." in host:
        raise WebError("That URL has an invalid host name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise WebError("Use a DNS host name, not an IP address")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", host):
        raise WebError("That URL has an invalid host name")
    if host in LOOPBACK_HOSTS or host.endswith((".localhost", ".local", ".internal", ".home.arpa", ".lan")):
        raise WebError("That host is a local or private namespace")
    return host


def _host_allowed(host: str, entries: tuple[str, ...]) -> bool:
    for entry in entries:
        if entry.startswith("*."):
            if host.endswith("." + entry[2:]):
                return True
        elif host == entry:
            return True
    return False


def _public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if (address.is_private or address.is_loopback or address.is_link_local or address.is_multicast
            or address.is_reserved or address.is_unspecified or getattr(address, "is_site_local", False)):
        return False
    return address.is_global


def _resolve(host: str, port: int, timeout: float = 10.0) -> tuple[tuple[int, tuple], ...]:
    """Resolve with a caller deadline and a fixed worker pool so a stuck system resolver cannot grow threads unboundedly."""
    future = _DNS_POOL.submit(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
    try:
        infos = future.result(timeout=max(0.001, timeout))
    except FutureTimeout:
        future.cancel()  # a running system resolver may finish later; the shared pool keeps that resource bounded
        raise WebError("The host lookup took too long") from None
    except (OSError, UnicodeError):
        raise WebError("That host could not be resolved") from None
    addresses: list[tuple[int, tuple]] = []
    for family, socktype, proto, _canonical, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6) or socktype != socket.SOCK_STREAM:
            continue
        try:
            address = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
        except ValueError:
            raise WebError("That host resolved to an invalid address") from None
        if not _public_address(address):
            raise WebError("That host resolves to a private or non-public address")
        addresses.append((family, sockaddr))
    if not addresses:
        raise WebError("That host has no usable address")
    return tuple(addresses)


def _prepare(url: str, settings: Settings, resolver, *, allowed_hosts: tuple[str, ...] | None = None) -> _Target:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS:
        raise WebError(f"Use one absolute URL of at most {MAX_URL_CHARS} characters")
    if not url.isascii() or any(ord(char) < 32 or ord(char) == 127 or char == " " for char in url) or "\\" in url:
        raise WebError("Use a percent-encoded URL without spaces or control characters")
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise WebError("That is not a valid URL") from None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise WebError("Only http:// and https:// pages can be read")
    if settings.web_https_only and scheme != "https":
        raise WebError("Plain HTTP is disabled; only https:// pages can be read")
    if not parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise WebError("Use a public URL without credentials")
    host = _normalise_host(parsed.hostname or "")
    default_port = 443 if scheme == "https" else 80
    try:
        port = parsed.port if parsed.port is not None else default_port
    except ValueError:
        raise WebError("That URL has an invalid port") from None
    if port != default_port:
        raise WebError("Only the standard HTTP or HTTPS port can be read")
    host_policy = settings.web_hosts if allowed_hosts is None else allowed_hosts
    if host_policy and not _host_allowed(host, host_policy):
        raise WebError("That host is not on the web allow-list")
    request_target = parsed.path or "/"
    if not request_target.startswith("/"):
        raise WebError("That URL has an invalid path")
    if parsed.query:
        request_target += "?" + parsed.query
    addresses = resolver(host, port)
    if not addresses:
        raise WebError("That host has no usable address")
    for _family, sockaddr in addresses:
        try:
            address = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
        except (ValueError, IndexError):
            raise WebError("That host resolved to an invalid address") from None
        if not _public_address(address):
            raise WebError("That host resolves to a private or non-public address")
    return _Target(
        url=urlunsplit((scheme, host, parsed.path or "/", parsed.query, "")),
        scheme=scheme,
        host=host,
        port=port,
        request_target=request_target,
        addresses=addresses,
    )


def _connect(addresses: tuple[tuple[int, tuple], ...], timeout: float) -> socket.socket:
    last_error: OSError | None = None
    connect_deadline = time.monotonic() + timeout
    for index, (family, sockaddr) in enumerate(addresses):
        remaining = connect_deadline - time.monotonic()
        if remaining <= 0:
            break
        # Split the remaining budget across untried answers. Giving the first address the whole timeout lets a
        # black-holed IPv6 answer consume the budget before a working IPv4 answer is even attempted.
        attempt_timeout = remaining / max(1, len(addresses) - index)
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(attempt_timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
    raise WebError("Could not connect to that page") from last_error


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, addresses: tuple[tuple[int, tuple], ...], timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._addresses = addresses

    def connect(self) -> None:
        self.sock = _connect(self._addresses, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, addresses: tuple[tuple[int, tuple], ...], timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._addresses = addresses

    def connect(self) -> None:
        sock = _connect(self._addresses, self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except (OSError, ssl.SSLError):
            sock.close()
            raise


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise WebError("The page took too long to answer")
    return remaining


def _check_headers(headers: list[tuple[str, str]]) -> None:
    if len(headers) > MAX_HEADER_COUNT or sum(len(name) + len(value) + 4 for name, value in headers) > MAX_HEADER_BYTES:
        raise WebError("The page sent too many or oversized headers")


def _close_quietly(resource) -> None:
    if resource is None:
        return
    try:
        resource.close()
    except Exception:
        pass


def _read_response(response: http.client.HTTPResponse, headers: dict[str, str], settings: Settings, deadline: float) -> _Fetched:
    status = response.status
    if status in REDIRECT_STATUSES:
        return _Fetched(status, headers, b"")
    if status == 204:
        return _Fetched(status, headers, b"")
    if status < 200 or status >= 300 or status == 206:
        raise WebError(f"The page returned HTTP {status}")
    content_type = headers.get("content-type", "")
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime not in ALLOWED_CONTENT_TYPES:
        raise WebError("That page is not HTML or plain text")
    encoding = headers.get("content-encoding", "").strip().lower()
    if encoding and encoding != "identity":
        raise WebError("That page used an unsupported content encoding")
    length = headers.get("content-length")
    if length:
        try:
            declared = int(length)
        except ValueError:
            raise WebError("That page declared an invalid length") from None
        if declared > settings.web_max_bytes:
            raise WebError("That page is larger than the configured limit")
    body = bytearray()
    try:
        while len(body) <= settings.web_max_bytes:
            _remaining(deadline)
            chunk = response.read(min(65_536, settings.web_max_bytes + 1 - len(body)))
            if not chunk:
                break
            body.extend(chunk)
            if len(body) > settings.web_max_bytes:
                raise WebError("That page is larger than the configured limit")
    except WebError:
        raise
    except (OSError, http.client.HTTPException):
        raise WebError("The page could not be read completely") from None
    return _Fetched(status, headers, bytes(body))


def _fetch_once(target: _Target, settings: Settings, deadline: float) -> _Fetched:
    connection = None
    response = None
    watchdog = None
    try:
        timeout = _remaining(deadline)
        if target.scheme == "https":
            connection = _PinnedHTTPSConnection(target.host, target.port, target.addresses, timeout)
        else:
            connection = _PinnedHTTPConnection(target.host, target.port, target.addresses, timeout)
        # Connect before starting the watchdog so the timer can interrupt header and body reads, not just sockets
        # that happen to exist. DNS resolution and the connect/TLS handshake remain bounded by their own timeout.
        connection.connect()
        if connection.sock is not None:
            connection.sock.settimeout(_remaining(deadline))
        watchdog = _DeadlineWatchdog(connection, deadline)
        connection.putrequest("GET", target.request_target, skip_accept_encoding=True)
        connection.putheader("User-Agent", settings.web_user_agent)
        connection.putheader("Accept", "text/html,application/xhtml+xml,text/plain;q=0.9")
        connection.putheader("Accept-Encoding", "identity")
        connection.putheader("Connection", "close")
        connection.endheaders()
        if connection.sock is not None:
            connection.sock.settimeout(_remaining(deadline))
        response = connection.getresponse()
        raw_headers = response.getheaders()
        _check_headers(raw_headers)
        headers = {name.lower(): value for name, value in raw_headers}
        if response.status not in REDIRECT_STATUSES:
            if connection.sock is not None:
                connection.sock.settimeout(_remaining(deadline))
            return _read_response(response, headers, settings, deadline)
        return _Fetched(response.status, headers, b"")
    except WebError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError, UnicodeError):
        raise WebError("The page could not be fetched") from None
    finally:
        if watchdog is not None:
            watchdog.cancel()
        _close_quietly(response)
        _close_quietly(connection)


def _charset(content_type: str) -> str:
    for parameter in content_type.split(";")[1:]:
        key, _, value = parameter.partition("=")
        if key.strip().lower() == "charset":
            charset = value.strip().strip('"').lower()
            return charset if charset in _SAFE_CHARSETS else "utf-8"
    return "utf-8"


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title_parts: list[str] = []
        self.skip_depth = 0
        self.in_title = False

    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth:
            return
        if tag == "title":
            self.in_title = True
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_startendtag(self, tag: str, attrs) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            self.skip_depth = max(0, self.skip_depth - 1)
            return
        if self.skip_depth:
            return
        if tag == "title":
            self.in_title = False
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self.skip_depth:
            return
        if self.in_title:
            self.title_parts.append(data)
            return
        self.parts.append(data)


def _clean_text(text: str) -> str:
    text = text.replace("\x00", "")
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    text = re.sub(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f]", "", text)
    text = re.sub(r"[ \t\f\v]+", " ", text)
    text = re.sub(r"\n[ \t]+", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _extract_text(body: bytes, content_type: str) -> tuple[str, str, int]:
    charset = _charset(content_type)
    try:
        raw = body.decode(charset, errors="replace")
    except LookupError:
        raw = body.decode("utf-8", errors="replace")
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime in ("text/html", "application/xhtml+xml"):
        parser = _TextExtractor()
        try:
            parser.feed(raw)
            parser.close()
            title = _clean_text(" ".join(parser.title_parts))[:200]
            text = _clean_text("".join(parser.parts))
        except Exception:
            title = ""
            raw = re.sub(r"(?is)<(?:script|style|noscript|template|svg|canvas|iframe|object|embed)\b.*?</(?:script|style|noscript|template|svg|canvas|iframe|object|embed)>", " ", raw)
            text = _clean_text(re.sub(r"<[^>]*>", " ", raw))
    else:
        title = ""
        text = _clean_text(raw)
    text = text[:MAX_TEXT_CHARS]
    if not text:
        text = "The page contained no readable text."
    clean, removed = quarantine_instructions(text)
    clean_title, title_removed = quarantine_instructions(title[:200])
    return neutralize_markup(clean_title), neutralize_markup(clean), removed + title_removed


def _page_from(target: _Target, fetched: _Fetched) -> WebPage:
    content_type = fetched.headers.get("content-type", "")
    title, text, removed = _extract_text(fetched.body, content_type)
    return WebPage(
        url=target.url,
        title=title or target.host,
        text=text,
        status=fetched.status,
        nbytes=len(fetched.body),
        content_type=content_type.split(";", 1)[0].strip().lower(),
        removed=removed,
    )


def fetch_page(url: str, settings: Settings, *, resolver=None, opener=None) -> WebPage:
    """Fetch one public page. A configured allow-list can narrow hosts in a Company workspace."""
    if not settings.web_tool_enabled:
        raise WebError("Web reading is not enabled on this deployment")
    if settings.effective_workspace_type != WorkspaceType.COMPANY:
        raise WebError("Web reading is available only in a Company workspace")
    resolve = resolver or (lambda host, port: _resolve(host, port, timeout=_remaining(deadline)))
    get = opener or _fetch_once
    deadline = time.monotonic() + settings.web_timeout_seconds
    current = url
    for hop in range(settings.web_max_redirects + 1):
        _remaining(deadline)
        target = _prepare(current, settings, resolve)
        fetched = get(target, settings, deadline)
        if fetched.status in REDIRECT_STATUSES:
            location = fetched.headers.get("location")
            if not location:
                raise WebError(f"The page redirected without a destination (HTTP {fetched.status})")
            if hop >= settings.web_max_redirects:
                raise WebError("The page redirected too many times")
            try:
                current = urljoin(target.url, location)
            except ValueError:
                raise WebError("The page redirected to an invalid URL") from None
            continue
        return _page_from(target, fetched)
    raise WebError("The page redirected too many times")


@dataclass(frozen=True)
class WebSearchResult:
    title: str
    url: str
    snippet: str

    def as_dict(self) -> dict[str, str]:
        return {"title": self.title, "url": self.url, "snippet": self.snippet}


class _SearchExtractor(HTMLParser):
    """Extract DuckDuckGo's public HTML result links and snippets as untrusted text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: list[dict[str, object]] = []
        self.capture: str | None = None
        self.snippet_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        attributes = dict(attrs)
        classes = set((attributes.get("class") or "").split())
        if tag == "a" and "result__a" in classes:
            self.results.append({"url": attributes.get("href", ""), "title": []})
            self.capture = "title"
        elif "result__snippet" in classes and self.results:
            self.capture = "snippet"
            self.snippet_depth = 1
        elif self.capture == "snippet":
            self.snippet_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if self.capture == "title" and tag == "a":
            self.capture = None
        elif self.capture == "snippet":
            self.snippet_depth -= 1
            if self.snippet_depth <= 0:
                self.capture = None

    def handle_data(self, data: str) -> None:
        if not self.results or self.capture is None:
            return
        field = "title" if self.capture == "title" else "snippet"
        self.results[-1].setdefault(field, []).append(data)


def _search_result_url(value: str, settings: Settings) -> str:
    try:
        parsed = urlsplit(value)
        provider_host = (urlsplit(settings.web_search_url).hostname or "").lower().rstrip(".")
        if parsed.hostname and (parsed.hostname.lower() == provider_host or parsed.hostname.lower().endswith(".duckduckgo.com")) and parsed.path.startswith("/l/"):
            value = parse_qs(parsed.query).get("uddg", [""])[0]
            parsed = urlsplit(value)
        if parsed.scheme not in (("https",) if settings.web_https_only else ("http", "https")) or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            return ""
        _normalise_host(parsed.hostname)
        port = parsed.port
        if port is not None and port != (443 if parsed.scheme == "https" else 80):
            return ""
    except (ValueError, WebError):
        return ""
    return value if len(value) <= MAX_URL_CHARS else ""


def search_web(query: str, settings: Settings, *, resolver=None, opener=None, limit: int = 5) -> list[WebSearchResult]:
    """Search public web pages through the configured HTTPS search service."""
    if not settings.web_tool_enabled:
        raise WebError("Web search is not enabled on this deployment")
    if settings.effective_workspace_type != WorkspaceType.COMPANY:
        raise WebError("Web search is available only in a Company workspace")
    if not isinstance(query, str) or not query.strip() or len(query) > 500 or any(ord(char) < 32 for char in query):
        raise WebError("Use a search query of 1 to 500 printable characters")
    try:
        parsed = urlsplit(settings.web_search_url)
        host = _normalise_host(parsed.hostname or "")
        params = parse_qsl(parsed.query, keep_blank_values=True)
        search_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", urlencode([*params, ("q", query.strip())]), ""))
    except (ValueError, WebError):
        raise WebError("The configured search service is invalid") from None
    resolve = resolver or (lambda name, port: _resolve(name, port, timeout=_remaining(deadline)))
    get = opener or _fetch_once
    deadline = time.monotonic() + settings.web_timeout_seconds
    current = search_url
    fetched = None
    for hop in range(settings.web_max_redirects + 1):
        _remaining(deadline)
        target = _prepare(current, settings, resolve, allowed_hosts=(host,))
        fetched = get(target, settings, deadline)
        if fetched.status not in REDIRECT_STATUSES:
            break
        location = fetched.headers.get("location")
        if not location:
            raise WebError("The search service redirected without a destination")
        if hop >= settings.web_max_redirects:
            raise WebError("The search service redirected too many times")
        current = urljoin(target.url, location)
    if fetched is None or fetched.status in REDIRECT_STATUSES:
        raise WebError("The search service redirected too many times")
    if fetched.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "text/html":
        raise WebError("The search service returned an unsupported response")
    parser = _SearchExtractor()
    try:
        parser.feed(fetched.body.decode("utf-8", errors="replace"))
        parser.close()
    except Exception:
        raise WebError("The search service returned an unreadable response") from None
    results: list[WebSearchResult] = []
    for item in parser.results:
        result_url = _search_result_url(str(item.get("url", "")), settings)
        title = _clean_text("".join(item.get("title", [])))
        snippet = _clean_text("".join(item.get("snippet", [])))
        if not result_url or not title:
            continue
        clean_title, _ = quarantine_instructions(title)
        clean_snippet, _ = quarantine_instructions(snippet)
        results.append(WebSearchResult(neutralize_markup(clean_title)[:200], result_url, neutralize_markup(clean_snippet)[:500]))
        if len(results) >= max(1, min(limit, 5)):
            break
    return results
