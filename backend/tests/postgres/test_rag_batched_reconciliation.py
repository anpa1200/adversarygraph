"""Real database regression for bounded indexing and authoritative removal."""
import os

import pytest
from sqlalchemy import delete, select

from app.core.database import async_session_factory, engine
from app.models.cve import CVERecord
from app.models.ioc import IOCIndicator, IOCSource
from app.models.rag import RAGChunk, RAGDocument, RAGIndexRun
from app.services import rag

pytestmark = pytest.mark.skipif(
    os.getenv('RUN_POSTGRES_TESTS') != '1',
    reason='requires an explicitly authorized disposable PostgreSQL database',
)


@pytest.mark.asyncio
async def test_feed_pages_preserve_chunks_and_remove_deleted_or_unauthorized_rows(monkeypatch):
    await engine.dispose()
    monkeypatch.setattr(rag, '_FEED_RECONCILE_BATCH_SIZE', 2)
    sizes = []
    original = rag._collect_iocs

    async def collect(db, ids=None):
        sizes.append(len(ids))
        # Prior pages must not accumulate in the SQLAlchemy identity map.
        assert sum(isinstance(x, RAGDocument) for x in db.identity_map.values()) <= 2
        return await original(db, ids)

    monkeypatch.setattr(rag, '_collect_iocs', collect)
    async with async_session_factory() as db:
        db.add(IOCSource(source_id='batch-test', label='Synthetic', kind='manual'))
        await db.flush()
        indicators = [IOCIndicator(value=f'192.0.2.{n}', indicator_type='ipv4',
                     source_id='batch-test', description='Synthetic') for n in range(1, 6)]
        db.add_all(indicators)
        db.add_all([CVERecord(cve_id=f'CVE-2099-{n:04}', description='Synthetic') for n in range(1, 4)])
        await db.commit()
        ids = [i.id for i in indicators]
        run = RAGIndexRun(created_by='regression')
        db.add(run)
        first = await rag.reconcile_corpus(db, run, ['ioc', 'cve'], False)
        await db.commit()
        assert first.documents_seen == 8
        assert first.documents_created == 8
        assert sizes == [2, 2, 1]
        chunks = dict((await db.execute(select(RAGChunk.id, RAGChunk.content_hash))).all())
        second = await rag.reconcile_corpus(db, run, ['ioc', 'cve'], False)
        await db.commit()
        assert second.documents_created == second.documents_updated == second.chunks_created == 0
        assert dict((await db.execute(select(RAGChunk.id, RAGChunk.content_hash))).all()) == chunks
        await db.execute(delete(IOCIndicator).where(IOCIndicator.id == ids[0]))
        await db.commit()
        # A retained source that loses promotion authority must also disappear.
        async def filtered(db, source_ids=None):
            return [r for r in await original(db, source_ids) if r.source_id != str(ids[1])]
        monkeypatch.setattr(rag, '_collect_iocs', filtered)
        third = await rag.reconcile_corpus(db, run, ['ioc', 'cve'], False)
        await db.commit()
        assert third.documents_seen == 6
        assert third.documents_removed == 2
        active = list((await db.scalars(select(RAGDocument).where(RAGDocument.is_active))).all())
        assert len(active) == 6
    await engine.dispose()
