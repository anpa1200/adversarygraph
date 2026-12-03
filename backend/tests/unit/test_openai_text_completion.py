from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.ai.openai import OpenAIAdapter


@pytest.mark.asyncio
async def test_text_completion_does_not_force_json_but_extraction_still_does():
    adapter = object.__new__(OpenAIAdapter)
    adapter._model = 'test-model'
    create = AsyncMock(return_value=SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content='OK'))]))
    adapter._api_client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    assert await adapter.complete_text('Be brief', 'Say OK') == 'OK'
    assert 'response_format' not in create.call_args.kwargs
    await adapter._raw_complete('Return JSON', 'extract')
    assert create.call_args.kwargs['response_format'] == {'type': 'json_object'}
