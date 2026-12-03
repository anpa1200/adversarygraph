"""URLhaus plaintext exports resolved through a local secret-file reference.

Official contract: https://urlhaus.abuse.ch/api/ . The authenticated export URL
is copied from the account portal into a secret file; it never belongs in the
public IOCSource URL or indicator provenance.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from urllib.parse import urlsplit

from app.core.safe_http import safe_get

PUBLIC_URLHAUS_EXPORT = "https://urlhaus.abuse.ch/downloads/text/"
PUBLIC_URLHAUS_PROVENANCE = "https://urlhaus.abuse.ch/api/"
MAX_EXPORT_BYTES = 50 * 1024 * 1024


class URLhausExportError(RuntimeError):
    """Safe to expose: messages must never contain URLs or upstream bodies."""


def is_legacy_urlhaus_source(url: str, kind: str) -> bool:
    return kind == "custom-txt" and url.rstrip("/") == PUBLIC_URLHAUS_EXPORT.rstrip("/")


def _export_url_from_secret(reference: str) -> str:
    if not reference:
        raise URLhausExportError(
            "URLhaus legacy plaintext endpoint is retired (HTTP 410). Configure "
            "URLHAUS_EXPORT_URL_FILE with the current account-provided plaintext export URL. No request was sent."
        )
    if not Path(reference).is_absolute():
        raise URLhausExportError("URLHAUS_EXPORT_URL_FILE must reference an absolute local secret-file path.")
    try:
        descriptor = os.open(reference, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise URLhausExportError("URLhaus export secret must be a regular file.")
            raw = source.read(4097)
        if len(raw) > 4096:
            raise URLhausExportError("URLhaus export secret exceeds its size limit.")
        url = raw.decode("ascii").strip()
    except URLhausExportError:
        raise
    except (OSError, UnicodeError):
        raise URLhausExportError("URLhaus export secret is unavailable or invalid; check the local secret mount.") from None
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise URLhausExportError("URLhaus export secret contains an invalid HTTPS URL.") from None
    # The public docs show /v2/files/exports/<Auth-Key>/<dataset>. Personal
    # plaintext export filenames are obtained from the authenticated portal,
    # never guessed by constructing an endpoint or appending credentials.
    parts = parsed.path.split("/")
    if (
        parsed.scheme != "https" or parsed.hostname != "urlhaus-api.abuse.ch"
        or port not in (None, 443) or parsed.username or parsed.password
        or parsed.query or parsed.fragment or len(parts) != 6
        or parts[1:4] != ["v2", "files", "exports"]
    ):
        raise URLhausExportError("URLhaus export secret must contain a current official HTTPS plaintext export URL.")
    # Only the plaintext export contract is supported by this parser.
    if not parts[-1].endswith(".txt") or not parts[4] or any(c.isspace() for c in url):
        raise URLhausExportError("URLhaus export secret must select the account-provided plaintext (.txt) export.")
    return url


def fetch_urlhaus_plaintext(reference: str) -> str:
    url = _export_url_from_secret(reference)
    try:
        response = safe_get(url, timeout=90, max_bytes=MAX_EXPORT_BYTES)
    except Exception:
        raise URLhausExportError("URLhaus export download failed; check connectivity, response size and the secret configuration.") from None
    status = response.status_code
    if status in (401, 403):
        raise URLhausExportError(f"URLhaus export authentication failed (HTTP {status}); check account access and refresh the secret export URL.")
    if status == 410:
        raise URLhausExportError("URLhaus export endpoint is retired (HTTP 410); refresh the account-provided plaintext export URL.")
    if status != 200:
        raise URLhausExportError(f"URLhaus export returned HTTP {status}; no indicators were imported.")
    content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if content_type not in {"text/plain", "application/octet-stream"}:
        raise URLhausExportError("URLhaus export did not return plaintext; verify the account export format.")
    text = response.text
    found = False
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or any(c.isspace() for c in value):
            raise URLhausExportError("URLhaus plaintext export must contain one HTTP(S) URL per non-comment line; no indicators were imported.")
        found = True
    if not found:
        raise URLhausExportError("URLhaus plaintext export contains no URL records; no indicators were imported.")
    return text
