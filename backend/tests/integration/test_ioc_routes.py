import pytest
from httpx import AsyncClient
from unittest.mock import AsyncMock


@pytest.mark.asyncio
async def test_ioc_sources_shape(client: AsyncClient):
    resp = await client.get("/api/ioc/sources")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_actor_iocs_shape(client: AsyncClient):
    resp = await client.get("/api/ioc/actors/G0049")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


@pytest.mark.asyncio
async def test_actor_ioc_summary_shape(client: AsyncClient):
    resp = await client.get("/api/ioc/actors/G0049/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["actor_attack_id"] == "G0049"
    assert isinstance(body["count"], int)


@pytest.mark.asyncio
async def test_actor_ioc_counts_shape(client: AsyncClient):
    resp = await client.get("/api/ioc/actors/counts", params={"actor_ids": ["G0049", "G0069"]})
    assert resp.status_code == 200
    assert isinstance(resp.json()["counts"], dict)


@pytest.mark.asyncio
async def test_ioc_library_shape(client: AsyncClient):
    resp = await client.get(
        "/api/ioc/library",
        params={"search": "example", "type": "domain", "sort": "type_asc", "limit": 25},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body["total"], int)
    assert body["limit"] == 25
    assert body["offset"] == 0
    assert isinstance(body["items"], list)


@pytest.mark.asyncio
async def test_ioc_library_accepts_multiple_actor_filters(client: AsyncClient):
    resp = await client.get(
        "/api/ioc/library",
        params=[("actor", "G0006"), ("actor", "G0049"), ("limit", "25")],
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["limit"] == 25
    assert isinstance(body["items"], list)


@pytest.mark.asyncio
async def test_ioc_import_requires_indicators(client: AsyncClient):
    resp = await client.post("/api/ioc/import", json={"indicators": []})
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_report_ioc_upload_extracts_iocs(client: AsyncClient, monkeypatch):
    from app.api.routes import ioc as ioc_route

    calls: list[tuple[str, object]] = []

    async def fake_import_iocs(session, items):
        raise AssertionError("report candidates must not bypass the Review Gate")

    async def fake_audit(session, user, action, object_type, *args, **kwargs):
        calls.append(("audit", (action, object_type, kwargs.get("details"))))

        async def tracked_commit():
            calls.append(("commit", None))

        monkeypatch.setattr(session, "commit", tracked_commit)

    monkeypatch.setattr(ioc_route, "import_iocs", fake_import_iocs)
    monkeypatch.setattr(ioc_route, "audit", fake_audit)
    content = b"IOC list: 8.8.8.8, evil-example.com, https://c2.example.net/a, d41d8cd98f00b204e9800998ecf8427e"
    resp = await client.post(
        "/api/ioc/report",
        data={"actor_attack_id": "G0049", "actor_name": "OilRig"},
        files={"file": ("report.txt", content, "text/plain")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["extracted"] >= 3
    assert isinstance(body["preview"], list)
    assert body["candidate_only"] is True
    assert body["review_path"] == "/reports-research"
    assert body["imported"] == {
        "source": "report-review-candidate",
        "days": None,
        "inserted": 0,
        "updated": 0,
        "actor_links": 0,
        "ttp_enriched": 0,
    }
    assert calls == [
        (
            "audit",
            (
                "ioc.preview_report_candidates",
                "report_candidate",
                {
                    "filename": "report.txt",
                    "extracted": body["extracted"],
                    "candidate_only": True,
                    "review_path": "/reports-research",
                },
            ),
        ),
        ("commit", None),
    ]


@pytest.mark.asyncio
async def test_threatfox_sync_reports_missing_key(client: AsyncClient, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "threatfox_auth_key", "")
    resp = await client.post("/api/ioc/sync/threatfox?days=1")
    assert resp.status_code == 400
    # Error detail is sanitized — no internal exception text is returned to clients
    assert "Operation failed" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_threatfox_sync_reports_rejected_key(client: AsyncClient, monkeypatch):
    from app.core.config import settings
    from app.api.routes import ioc as ioc_route

    async def fake_sync_threatfox(*args, **kwargs):
        raise RuntimeError("ThreatFox rejected THREATFOX_AUTH_KEY")

    monkeypatch.setattr(settings, "threatfox_auth_key", "bad-key")
    monkeypatch.setattr(ioc_route, "sync_threatfox", fake_sync_threatfox)

    resp = await client.post("/api/ioc/sync/threatfox?days=1")

    assert resp.status_code == 400
    # Error detail is sanitized — no internal exception text is returned to clients
    assert "Operation failed" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_otx_sync_reports_missing_key(client: AsyncClient, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "otx_api_key", "")
    resp = await client.post("/api/ioc/sync/otx?max_groups=1")
    assert resp.status_code == 400
    # Error detail is sanitized — no internal exception text is returned to clients
    assert "Operation failed" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_actor_otx_enrich_reports_missing_key(client: AsyncClient, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "otx_api_key", "")
    resp = await client.post("/api/ioc/actors/G0049/enrich/otx")
    assert resp.status_code == 400
    # Error detail is sanitized — no internal exception text is returned to clients
    assert "Operation failed" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_virustotal_lookup_reports_missing_key(client: AsyncClient, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "virustotal_api_key", "")
    resp = await client.post("/api/ioc/virustotal/lookup", json={"indicator": "8.8.8.8"})
    assert resp.status_code == 400
    # Error detail is sanitized — no internal exception text is returned to clients
    assert "Operation failed" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_ioc_investigation_route_shape(client: AsyncClient, monkeypatch):
    from app.api.routes import ioc as ioc_route

    async def fake_investigate(session, artifact, options):
        return {
            "artifact": artifact,
            "artifact_type": "ip",
            "depth": options.depth,
            "suspicion_score": 55,
            "verdict": "suspicious",
            "summary": "Test investigation summary.",
            "kill_chain": [{"phase": "command-and-control", "techniques": 1}],
            "techniques": [
                {
                    "attack_id": "T1071",
                    "name": "Application Layer Protocol",
                    "tactics": ["command-and-control"],
                    "url": "",
                    "evidence_sources": [],
                }
            ],
            "actors": [],
            "sources": [
                {"source": "local-db", "status": "ok", "summary": "ok", "relationships": [], "technique_ids": [], "actors": [], "raw": {}}
            ],
            "tier2_sources": [],
            "relationships": {"nodes": [], "edges": []},
            "ai_input": {},
        }

    monkeypatch.setattr(ioc_route, "run_ioc_investigation", fake_investigate)
    resp = await client.post("/api/ioc/investigate", json={"artifact": "8.8.8.8", "depth": 2})
    assert resp.status_code == 200
    body = resp.json()
    assert body["artifact"] == "8.8.8.8"
    assert body["verdict"] == "suspicious"
    assert body["techniques"][0]["attack_id"] == "T1071"


@pytest.mark.asyncio
async def test_custom_ioc_source_kind_validation(client: AsyncClient):
    resp = await client.post(
        "/api/ioc/sources",
        json={"label": "Bad Feed", "url": "https://example.com/iocs", "kind": "custom-xml"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_custom_ioc_source_update_kind_validation(client: AsyncClient):
    resp = await client.patch(
        "/api/ioc/sources/custom-test",
        json={"label": "Bad Feed", "url": "https://example.com/iocs", "kind": "api"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_custom_ioc_source_delete_missing_source(client: AsyncClient):
    resp = await client.delete("/api/ioc/sources/custom-does-not-exist")
    assert resp.status_code == 400
    # Error detail is sanitized — no internal exception text is returned to clients
    assert "Operation failed" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_custom_ioc_source_sync_missing_source(client: AsyncClient):
    resp = await client.post("/api/ioc/sync/custom-does-not-exist")
    assert resp.status_code == 400
    # Error detail is sanitized — no internal exception text is returned to clients
    assert "Operation failed" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_ioc_stix_export_route_shape(client: AsyncClient):
    resp = await client.get("/api/ioc/library/export/stix", params={"limit": 10})
    assert resp.status_code == 200
    body = resp.json()
    assert body["type"] == "bundle"
    assert isinstance(body["objects"], list)


@pytest.mark.asyncio
async def test_ioc_stix_import_route_shape(client: AsyncClient, monkeypatch):
    from app.api.routes import ioc as ioc_route

    async def fake_import(session, bundle, source_label="STIX IOC Import", source_url=""):
        return {"source": "custom-stix-import", "inserted": 1, "updated": 0, "actor_links": 0, "items_seen": 1}

    monkeypatch.setattr(ioc_route, "import_ioc_stix_bundle", fake_import)
    resp = await client.post(
        "/api/ioc/import/stix",
        json={
            "type": "bundle",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--11111111-1111-4111-8111-111111111111",
                    "pattern": "[domain-name:value = 'example.com']",
                    "pattern_type": "stix",
                }
            ],
        },
    )
    assert resp.status_code == 200
    assert resp.json()["items_seen"] == 1


@pytest.mark.asyncio
async def test_report_bearing_stix_is_rejected_before_global_ioc_import(
    client: AsyncClient,
):
    report_id = "report--22222222-2222-4222-8222-222222222222"
    indicator_id = "indicator--11111111-1111-4111-8111-111111111111"
    resp = await client.post(
        "/api/ioc/import/stix",
        json={
            "type": "bundle",
            "objects": [
                {
                    "type": "report",
                    "id": report_id,
                    "name": "Unreviewed report",
                    "object_refs": [indicator_id],
                },
                {
                    "type": "indicator",
                    "id": indicator_id,
                    "pattern": "[domain-name:value = 'unreviewed.example']",
                    "pattern_type": "stix",
                },
            ],
        },
    )

    assert resp.status_code == 409
    assert "candidate evidence" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_opencti_routes_commit_their_post_operation_audit(monkeypatch):
    from app.api.routes import ioc as ioc_route

    cases = [
        (
            ioc_route.opencti_pull_route,
            "pull_from_opencti",
            {"limit": 25, "domain": "enterprise-attack"},
        ),
        (
            ioc_route.opencti_push_route,
            "push_to_opencti",
            {"limit": 25, "source_id": "", "include_reports": True},
        ),
        (
            ioc_route.opencti_sync_route,
            "sync_opencti",
            {
                "limit": 25,
                "domain": "enterprise-attack",
                "include_reports": True,
            },
        ),
    ]

    for route, service_name, kwargs in cases:
        service = AsyncMock(return_value={"source": "opencti"})
        audit_event = AsyncMock()
        session = type("Session", (), {"commit": AsyncMock()})()
        monkeypatch.setattr(ioc_route, service_name, service)
        monkeypatch.setattr(ioc_route, "audit", audit_event)

        assert await route(session=session, user=object(), **kwargs) == {"source": "opencti"}
        service.assert_awaited_once()
        audit_event.assert_awaited_once()
        session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_actor_csv_exports_ids_and_inert_untrusted_cells(client, monkeypatch):
    import csv
    import io
    from app.api.routes import ioc
    async def actor_rows(*args, **kwargs):
        return [{'id': 17, 'value': '192.0.2.17', 'type': 'ipv4',
                 'description': '=HYPERLINK("https://example.com")', 'tags': ['lab'],
                 'technique_ids': ['T1059.001'], 'additional_internal_key': 'ignored'}]
    monkeypatch.setattr(ioc, 'actor_iocs', actor_rows)
    response = await client.get('/api/ioc/actors/G0016/export.csv')
    assert response.status_code == 200
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert rows[0]['id'] == '17'
    assert rows[0]['value'] == '192.0.2.17'
    assert rows[0]['description'].startswith("'=")
    assert 'additional_internal_key' not in rows[0]
