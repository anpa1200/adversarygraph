"""HTTP errors for the resource-bounded document parser."""
from fastapi import HTTPException

from app.services.file_parser import DocumentParserBusy, ParsedDocument, extract_document


async def parse_document(content: bytes, filename: str) -> ParsedDocument:
    try:
        return await extract_document(content, filename)
    except DocumentParserBusy as exc:
        raise HTTPException(503, str(exc), headers={"Retry-After": "5"}) from exc
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
