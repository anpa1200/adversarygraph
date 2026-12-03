"""Disposable parser worker. Resource limits are set before loading parsers."""
from __future__ import annotations

import json
import resource
import sys
from dataclasses import asdict


def main() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    from app.services.file_parser import MAX_INPUT_BYTES, extract_document_sync
    content = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    result = extract_document_sync(content, sys.argv[1])
    sys.stdout.write(json.dumps(asdict(result)))


if __name__ == "__main__":
    main()
