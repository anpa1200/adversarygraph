"""HTTP routes backed by PostgreSQL, without mocked persistence."""
import asyncio
import os
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text

from app.core.database import create_tables, engine

pytestmark = pytest.mark.skipif(os.getenv('RUN_POSTGRES_TESTS') != '1', reason='disposable PostgreSQL required')


@pytest.fixture(autouse=True)
def real_route_database(app):
    from app.core.database import get_session
    override = app.dependency_overrides.pop(get_session, None)
    yield
    if override is not None:
        app.dependency_overrides[get_session] = override


@pytest.mark.asyncio
async def test_updates_serialize_generated_timestamps_without_implicit_io():
    from main import app
    await engine.dispose()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        project = await client.post('/api/research/projects', json={
            'project_key': 'timestamp-' + uuid4().hex, 'name': 'Timestamp regression',
            'spec': {'objective': 'Verify asynchronous update serialization',
                     'intelligence_requirements': ['Do server timestamps remain readable?']},
        })
        assert project.status_code == 201, project.text
        item = project.json()
        updated = await client.patch('/api/research/projects/' + item['id'], json={
            'expected_version': item['version'], 'description': 'Updated description',
        })
        assert updated.status_code == 200, updated.text
        assert updated.json()['description'] == 'Updated description'
        assert updated.json()['updated_at']
        space = await client.post('/api/threat-radar/spaces', json={'name': 'Timestamp regression'})
        base = '/api/threat-radar/spaces/' + space.json()['id'] + '/assets'
        asset = await client.post(base, json={'name': 'Synthetic asset'})
        updated = await client.put(base + '/' + asset.json()['id'], json={'name': 'Updated synthetic asset'})
        assert updated.status_code == 200, updated.text
        assert updated.json()['name'] == 'Updated synthetic asset'
        assert updated.json()['updated_at']
    await engine.dispose()


@pytest.mark.asyncio
async def test_warm_startup_does_not_block_behind_ioc_reader():
    await engine.dispose()
    await create_tables()
    async with engine.connect() as reader:
        async with reader.begin():
            await reader.execute(text('SELECT id FROM ioc_indicators LIMIT 1'))
            await asyncio.wait_for(create_tables(), timeout=10)
    await engine.dispose()


@pytest.mark.asyncio
async def test_threat_source_creation_and_list_serialize_tlp():
    from main import app
    await engine.dispose()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        created = await client.post('/api/threat-radar/sources', json={
            'name': 'Source regression ' + uuid4().hex, 'source_type': 'manual',
            'tlp': 'TLP:CLEAR', 'enabled': False,
        })
        assert created.status_code == 201, created.text
        assert created.json()['tlp'] == 'TLP:CLEAR'
        listed = await client.get('/api/threat-radar/sources')
        assert listed.status_code == 200, listed.text
        assert any(row['id'] == created.json()['id'] for row in listed.json())
    await engine.dispose()


@pytest.mark.asyncio
async def test_taxonomy_batches_preserve_projections_and_transaction_rollback(monkeypatch):
    from sqlalchemy import select
    from app.core.database import async_session_factory
    from app.models.ioc import IOCIndicator, IOCSource
    from app.services import taxonomy_migration

    await engine.dispose()
    source = 'taxonomy-' + uuid4().hex
    protected = 'report-promotion-' + str(uuid4())
    async with async_session_factory() as db:
        db.add_all([IOCSource(source_id=s, label=s, kind='test') for s in [source, protected]])
        await db.flush()
        rows = [IOCIndicator(value=f'{i}.example', indicator_type='domain', source_id=source,
                             tags=['Raw Label'], technique_ids=['ttp:T1059.001']) for i in range(7)]
        rows.append(IOCIndicator(value='protected.example', indicator_type='domain', source_id=protected,
                                 tags=['Raw Label'], technique_ids=['ttp:T1059.001']))
        db.add_all(rows)
        await db.commit()
        ids = [r.id for r in rows]
    monkeypatch.setattr(taxonomy_migration, '_TAXONOMY_BATCH_SIZE', 2)
    async with async_session_factory() as db:
        original = db.execute
        async def tracked(statement, *args, **kwargs):
            if 'FROM ioc_indicators' in str(statement):
                assert sum(isinstance(x, IOCIndicator) for x in db.identity_map.values()) <= 2
            return await original(statement, *args, **kwargs)
        monkeypatch.setattr(db, 'execute', tracked)
        stats = {'tables': {}, 'rows_changed': 0}
        await taxonomy_migration._normalize_iocs(db, stats)
        changed = (await db.scalars(select(IOCIndicator).where(IOCIndicator.id.in_(ids)))).all()
        assert all(r.tags == ['tag:raw-label'] for r in changed if r.source_id == source)
        assert next(r for r in changed if r.source_id == protected).tags == ['Raw Label']
        await db.rollback()
    async with async_session_factory() as db:
        restored = (await db.scalars(select(IOCIndicator).where(IOCIndicator.id.in_(ids)))).all()
        assert all(r.tags == ['Raw Label'] for r in restored)
    await engine.dispose()


@pytest.mark.asyncio
async def test_exposure_ingestion_persists_product_context_as_json():
    from main import app
    await engine.dispose()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        response = await client.post('/api/threat-radar/exposure/ingest', json={
            'title': 'Synthetic exposure ' + uuid4().hex,
            'summary': 'Synthetic product exposure fixture only',
            'product': 'Synthetic product', 'confidence': 0,
        })
        assert response.status_code == 201, response.text
        case = await client.get('/api/threat-radar/cases/' + response.json()['case_id'])
        assert case.status_code == 200, case.text
        assert 'synthetic-product' in case.text
    await engine.dispose()


@pytest.mark.asyncio
async def test_ai_review_advisory_preserves_the_human_audit_actor():
    from uuid import UUID
    from main import app
    from app.core.database import async_session_factory
    from app.services import report_review
    from app.models.report_review import ReportReviewEvent
    from sqlalchemy import select
    await engine.dispose()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        stored = await client.post('/api/analyze/sessions/research', data={
            'name': 'Synthetic advisory audit', 'text': 'A lab operator executed PowerShell commands.',
        })
        assert stored.status_code == 200, stored.text
        sid = stored.json()['session_id']
        review = (await client.get(f'/api/analyze/sessions/{sid}/review')).json()
    async with async_session_factory() as db:
        row, _ = await report_review.apply_ai_advisory(
            db, UUID(sid), report_review.ReviewActor(name='Human reviewer', actor_id='human-id'),
            expected_version=review['version'], expected_source_checksum=review['source_checksum'],
            expected_analysis_checksum=review['analysis_checksum'],
            suggestions={'parts': [{'actor_identification': {}}]},
        )
        event = await db.scalar(select(ReportReviewEvent).where(
            ReportReviewEvent.review_id == row.id, ReportReviewEvent.event_type == 'ai_advisory_attached'))
        assert event.actor == 'Human reviewer'
        assert event.actor_id == 'human-id'
        await db.rollback()
    await engine.dispose()


@pytest.mark.asyncio
async def test_cve_correlation_finds_raw_evidence_without_hydrating_unrelated_iocs():
    from app.core.database import async_session_factory
    from app.models.cve import CVERecord, CVEIOCLink
    from app.models.ioc import IOCSource, IOCIndicator
    from app.services.cve_intel import correlate_cves, ensure_cve_sources
    from sqlalchemy import select
    await engine.dispose()
    source = 'correlation-' + uuid4().hex
    cve_id = 'CVE-2099-' + str(int(uuid4().hex[:12], 16))
    async with async_session_factory() as db:
        await ensure_cve_sources(db)
        db.add(IOCSource(source_id=source, label=source, kind='test'))
        db.add(CVERecord(cve_id=cve_id, source_id='nvd-cve-2.0', description='Synthetic test'))
        await db.flush()
        matching = IOCIndicator(value='matching.example', indicator_type='domain', source_id=source,
                                raw={'evidence': cve_id.lower()})
        unrelated = IOCIndicator(value='unrelated.example', indicator_type='domain', source_id=source,
                                 raw={'large': 'x' * 100_000})
        db.add_all([matching, unrelated]); await db.commit()
        matching_id, unrelated_id = matching.id, unrelated.id
    async with async_session_factory() as db:
        result = await correlate_cves(db)
        assert result['ioc_links'] >= 1
        links = (await db.scalars(select(CVEIOCLink).where(CVEIOCLink.cve_id == cve_id))).all()
        assert [r.indicator_id for r in links] == [matching_id]
        assert not any(isinstance(r, IOCIndicator) and r.id == unrelated_id for r in db.identity_map.values())
    await engine.dispose()
