from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.services import rag_queue


@pytest.mark.asyncio
@pytest.mark.parametrize('age_hours', [0, 3])
async def test_new_ingest_dispatches_despite_orphaned_running_row(monkeypatch, age_hours):
    running = SimpleNamespace(status='running', heartbeat_at=datetime.now(timezone.utc) - timedelta(hours=age_hours), source_types=['ioc'])
    db = SimpleNamespace(
        scalar=AsyncMock(side_effect=[None, running]),
        commit=AsyncMock(), rollback=AsyncMock(), add=MagicMock(),
    )
    run_id = uuid4()
    db.add.side_effect = lambda row: setattr(row, 'id', run_id)
    enqueue = MagicMock()
    monkeypatch.setattr(rag_queue.settings, 'rag_enabled', True)
    monkeypatch.setattr(rag_queue, 'acquire_rag_enqueue_lock', AsyncMock())
    monkeypatch.setattr(rag_queue, 'reconcile_rag', SimpleNamespace(delay=enqueue))
    result = await rag_queue.queue_rag_after_ingest(db, ['asset'])
    assert result['queued'] is True
    assert result['run_id'] == str(run_id)
    assert db.add.call_args.args[0].source_types == ['asset']
    enqueue.assert_called_once_with(str(run_id))
    db.commit.assert_awaited_once()
    db.rollback.assert_not_awaited()
