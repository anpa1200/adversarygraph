"""Bounded text extraction; API callers use the isolated async entry point."""
from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field
import io
import json
import re
import sys
import zipfile

MAX_CHARS = 120_000
MAX_PAGES = 100
MAX_INPUT_BYTES = 50 * 1024 * 1024
MAX_PARSE_SECONDS = 20
_MAX_DOCX_DECOMPRESSED = 50 * 1024 * 1024
_MAX_ACTIVE_PARSERS = 2
_active_parsers = 0


class DocumentParserBusy(RuntimeError):
    pass


@dataclass
class ParsedDocument:
    text: str
    truncated: bool = False
    limits: list[str] = field(default_factory=list)
    pages_processed: int | None = None
    pages_total: int | None = None

    def metadata(self) -> dict:
        return {key: value for key, value in asdict(self).items() if key != "text"}


async def extract_document(content: bytes, filename: str) -> ParsedDocument:
    """Run one bounded worker, terminating it on timeout or request cancellation.

    Admission is bounded without a queue of retained upload buffers. Each API
    process admits at most two workers; each worker has CPU/address-space caps.
    """
    global _active_parsers
    if len(content) > MAX_INPUT_BYTES:
        raise ValueError("Document exceeds the 50 MB parsing limit")
    if _active_parsers >= _MAX_ACTIVE_PARSERS:
        raise DocumentParserBusy("Document parsers are busy; retry the upload shortly")
    _active_parsers += 1
    process = None
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "app.services.file_parser_worker", filename[-255:],
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            output, _ = await asyncio.wait_for(process.communicate(content), MAX_PARSE_SECONDS)
        except TimeoutError as exc:
            raise RuntimeError("Document parsing exceeded its time limit") from exc
        if process.returncode != 0:
            raise RuntimeError("Document parsing failed or exceeded its resource limits")
        return ParsedDocument(**json.loads(output))
    finally:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
        _active_parsers -= 1


def extract_text(content: bytes, filename: str) -> str:
    """Synchronous compatibility entry point, used inside the parser worker."""
    return extract_document_sync(content, filename).text


def extract_document_sync(content: bytes, filename: str) -> ParsedDocument:
    if len(content) > MAX_INPUT_BYTES:
        raise ValueError("Document exceeds the 50 MB parsing limit")
    name = filename.lower()
    if name.endswith(".pdf"):
        return _pdf(content)
    if name.endswith(".docx"):
        return _docx(content)
    return _plain(content)


def _clean(text: str) -> str:
    text = re.sub(r"\n{3,}", "\n\n", text)
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def _collect(parts, *, pages_total: int | None = None) -> ParsedDocument:
    result = ParsedDocument(text="", pages_total=pages_total)
    collected: list[str] = []
    size = 0
    for index, part in enumerate(parts):
        if pages_total is not None and index >= MAX_PAGES:
            result.limits.append("page_limit")
            break
        if pages_total is not None:
            result.pages_processed = index + 1
        remaining = MAX_CHARS - size
        # Bound retained output before cleaning; one pathological page is still
        # governed by the worker's memory/CPU/wall-clock limits.
        piece = part[:remaining]
        collected.append(piece)
        size += len(piece) + 1
        if len(part) > remaining or size >= MAX_CHARS:
            result.limits.append("character_limit")
            break
    result.text = _clean("\n".join(collected))[:MAX_CHARS]
    result.truncated = bool(result.limits)
    return result


def _pdf(content: bytes) -> ParsedDocument:
    import fitz
    with fitz.open(stream=content, filetype="pdf") as doc:
        # Limit the range before requesting pages, so page 101 is never parsed.
        result = _collect((doc[i].get_text("text") for i in range(min(len(doc), MAX_PAGES))), pages_total=len(doc))
        result.pages_processed = result.pages_processed or 0
        if len(doc) > MAX_PAGES and result.pages_processed == MAX_PAGES:
            result.limits.append("page_limit")
            result.truncated = True
        return result


def _docx(content: bytes) -> ParsedDocument:
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            if len(zf.infolist()) > 10_000 or sum(info.file_size for info in zf.infolist()) > _MAX_DOCX_DECOMPRESSED:
                raise RuntimeError("DOCX exceeds its decompressed size or entry limit")
    except zipfile.BadZipFile as exc:
        raise RuntimeError("DOCX is not a valid ZIP archive") from exc
    from docx import Document
    doc = Document(io.BytesIO(content))

    def parts():
        for paragraph in doc.paragraphs:
            if paragraph.text.strip():
                yield paragraph.text
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    if cell.text.strip():
                        yield cell.text
    return _collect(parts())


def _plain(content: bytes) -> ParsedDocument:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = content.decode("latin-1")
    return _collect([text])
