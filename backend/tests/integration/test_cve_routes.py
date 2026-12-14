import pytest
from httpx import AsyncClient


@pytest.fixture(autouse=True)
def _fail_if_cve_route_reaches_network(monkeypatch):
    from app.services import cve_intel

    def unexpected_network_call(*_args, **_kwargs):
        raise AssertionError("CVE route test attempted a real network request")

    monkeypatch.setattr(cve_intel, "safe_get", unexpected_network_call)
    monkeypatch.setattr(cve_intel, "safe_post", unexpected_network_call)


@pytest.mark.asyncio
async def test_cve_sources_shape(client: AsyncClient):
    resp = await client.get("/api/cve/sources")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_cve_library_shape(client: AsyncClient):
    resp = await client.get("/api/cve/library", params={"search": "CVE-2026", "severity": "HIGH", "limit": 25})
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body["total"], int)
    assert body["limit"] == 25
    assert body["offset"] == 0
    assert isinstance(body["items"], list)


@pytest.mark.asyncio
async def test_missing_cve_returns_404(client: AsyncClient):
    resp = await client.get("/api/cve/CVE-2099-99999")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_sync_status_includes_cve_source(client: AsyncClient, monkeypatch):
    class Status:
        domain = "enterprise-attack"
        current_version = "19.1"
        latest_version = "19.1"
        needs_update = False
        last_ingested = "2026-06-30"

    async def fake_status_lookup():
        return [Status()]

    monkeypatch.setattr("app.api.routes.sync._get_attck_statuses", fake_status_lookup)
    resp = await client.get("/api/sync/status")
    assert resp.status_code == 200
    source_ids = {source["id"] for source in resp.json()["sources"]}
    assert "cve-intelligence" in source_ids


@pytest.mark.asyncio
async def test_missing_cvss_enrichment_route(client: AsyncClient, monkeypatch):
    from app.api.routes import cve as cve_routes

    async def fake_enrich_missing_cvss(session, *, limit: int = 100):
        return {
            "source": "nvd-cve-2.0",
            "mode": "cve-id-enrichment",
            "requested": 2,
            "missing_selected": 2,
            "fetched": 2,
            "inserted": 0,
            "updated": 2,
            "errors": [],
        }

    monkeypatch.setattr(cve_routes, "enrich_missing_cvss", fake_enrich_missing_cvss)
    resp = await client.post("/api/cve/sync/nvd/missing-cvss", params={"limit": 2})
    assert resp.status_code == 200
    body = resp.json()
    assert body["mode"] == "cve-id-enrichment"
    assert body["updated"] == 2


@pytest.mark.asyncio
async def test_nvd_cve_id_enrichment_route(client: AsyncClient, monkeypatch):
    from app.api.routes import cve as cve_routes

    async def fake_sync_nvd_cve_ids(session, cve_ids, *, limit: int = 100):
        return {
            "source": "nvd-cve-2.0",
            "mode": "cve-id-enrichment",
            "requested": len(cve_ids),
            "fetched": len(cve_ids),
            "inserted": 0,
            "updated": len(cve_ids),
            "errors": [],
        }

    monkeypatch.setattr(cve_routes, "sync_nvd_cve_ids", fake_sync_nvd_cve_ids)
    resp = await client.post("/api/cve/sync/nvd/cve-ids", json={"cve_ids": ["CVE-2026-12345"]}, params={"limit": 10})
    assert resp.status_code == 200
    body = resp.json()
    assert body["requested"] == 1
    assert body["updated"] == 1


@pytest.mark.asyncio
async def test_central_cve_sync_uses_isolated_service_contract(
    client: AsyncClient,
    monkeypatch,
):
    from app.services import cve_intel

    async def fake_sync_all_cve_sources(session, *, days: int):
        return {
            "totals": {"inserted": 2, "updated": 3},
            "sources": [{"source": "fixture", "fetched": 5}],
            "correlations": {"techniques": 1, "iocs": 0, "actors": 0},
        }

    monkeypatch.setattr(
        cve_intel,
        "sync_all_cve_sources",
        fake_sync_all_cve_sources,
    )
    response = await client.post("/api/sync/cve", params={"days": 3})

    assert response.status_code == 200
    assert response.json() == {
        "days": 3,
        "totals": {"inserted": 2, "updated": 3},
        "sources": [{"source": "fixture", "fetched": 5}],
        "correlations": {"techniques": 1, "iocs": 0, "actors": 0},
    }


@pytest.mark.asyncio
async def test_related_cve_routes(client: AsyncClient, monkeypatch):
    from app.api.routes import cve as cve_routes

    sample = [{
        "cve": {
            "id": 1,
            "cve_id": "CVE-2026-12345",
            "source": "nvd-cve-2.0",
            "description": "Test vulnerability",
            "published": None,
            "last_modified": None,
            "vuln_status": "Analyzed",
            "cvss": {"version": "3.1", "score": "9.8", "severity": "CRITICAL", "vector": "CVSS:3.1/AV:N"},
            "cwe_ids": ["CWE-78"],
            "cpe_matches": [],
            "references": [],
            "tags": ["nvd"],
            "known_exploited": False,
            "kev_due_date": "",
            "kev_required_action": "",
        },
        "relationship": "exploitation-enables",
        "confidence": 85,
        "evidence": "explicit mapping",
        "source": "unit-test",
        "path": [{"type": "cve", "id": "CVE-2026-12345"}, {"type": "technique", "id": "T1190"}],
    }]

    async def fake_for_technique(session, attack_id, *, limit=100):
        return sample

    async def fake_for_actor(session, actor_attack_id, *, limit=100):
        return sample

    async def fake_for_ioc(session, indicator_id, *, limit=100):
        return sample

    monkeypatch.setattr(cve_routes, "cves_for_technique", fake_for_technique)
    monkeypatch.setattr(cve_routes, "cves_for_actor", fake_for_actor)
    monkeypatch.setattr(cve_routes, "cves_for_ioc", fake_for_ioc)

    for path in ["/api/cve/related/technique/T1190", "/api/cve/related/actor/G0007", "/api/cve/related/ioc/1"]:
        resp = await client.get(path)
        assert resp.status_code == 200
        assert resp.json()[0]["cve"]["cve_id"] == "CVE-2026-12345"


@pytest.mark.asyncio
async def test_cve_graph_route(client: AsyncClient, monkeypatch):
    from app.api.routes import cve as cve_routes

    async def fake_graph(session, cve_id):
        return {
            "cve_id": cve_id.upper(),
            "nodes": [{"id": cve_id.upper(), "type": "cve", "label": cve_id.upper()}],
            "edges": [],
        }

    monkeypatch.setattr(cve_routes, "cve_correlation_graph", fake_graph)
    resp = await client.get("/api/cve/CVE-2026-12345/graph")
    assert resp.status_code == 200
    assert resp.json()["cve_id"] == "CVE-2026-12345"


@pytest.mark.asyncio
async def test_github_rate_limit_is_a_retryable_dependency_error(client, monkeypatch):
    from requests import HTTPError, Response
    from app.api.routes import cve
    async def rate_limited(*args, **kwargs):
        response = Response(); response.status_code = 403
        raise HTTPError('sensitive provider detail', response=response)
    monkeypatch.setattr(cve, 'sync_github_advisories', rate_limited)
    response = await client.post('/api/cve/sync/github-advisories?limit=1')
    assert response.status_code == 503
    assert response.headers['retry-after'] == '60'
    assert 'sensitive provider detail' not in response.text


@pytest.mark.asyncio
async def test_slow_feed_network_io_does_not_block_health_requests(client, monkeypatch):
    import asyncio
    import time
    from types import SimpleNamespace
    from app.services import cve_intel
    def slow_get(*args, **kwargs):
        time.sleep(0.5)
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {'vulnerabilities': [], 'totalResults': 0, 'startIndex': 0})
    monkeypatch.setattr(cve_intel, 'safe_get', slow_get)
    started = time.monotonic()
    pending = asyncio.create_task(client.post('/api/cve/sync/nvd?days=1&limit=1'))
    await asyncio.sleep(0.02)
    health = await client.get('/api/health')
    elapsed = time.monotonic() - started
    response = await pending
    assert health.status_code == 200
    assert elapsed < 0.3, 'Feed network IO blocked unrelated HTTP requests'
    assert response.status_code == 200, response.text
