from unittest.mock import AsyncMock

import pytest

from app.services import ioc_stix
from app.services.ioc_stix import (
    ReportBearingSTIXError,
    _indicator_pattern,
    _parse_pattern,
    _sco_value,
)


def test_ioc_stix_pattern_roundtrip_for_hash_domain_ip_url():
    cases = [
        ("sha256", "a" * 64),
        ("sha1", "b" * 40),
        ("md5", "c" * 32),
        ("domain", "example.com"),
        ("url", "https://example.com/a"),
        ("ipv4", "8.8.8.8"),
        ("ip:port", "8.8.8.8:443"),
    ]
    for kind, value in cases:
        pattern = _indicator_pattern(kind, value)
        parsed = _parse_pattern(pattern)
        assert parsed is not None
        if kind == "ip:port":
            assert parsed == {"type": "ipv4", "value": "8.8.8.8"}
        else:
            assert parsed["value"] == value


def test_ioc_stix_sco_values_from_observed_data_objects():
    assert _sco_value({"type": "domain-name", "value": "example.com"}) == {"type": "domain", "value": "example.com"}
    assert _sco_value({"type": "ipv4-addr", "value": "1.2.3.4"}) == {"type": "ipv4", "value": "1.2.3.4"}
    assert _sco_value({"type": "file", "hashes": {"SHA-256": "a" * 64}}) == {"type": "sha256", "value": "a" * 64}


@pytest.mark.asyncio
async def test_report_bearing_bundle_is_rejected_before_database_activity(monkeypatch):
    create_source = AsyncMock()
    import_items = AsyncMock()
    monkeypatch.setattr(ioc_stix, "create_ioc_source", create_source)
    monkeypatch.setattr(ioc_stix, "import_iocs", import_items)

    with pytest.raises(ReportBearingSTIXError, match="Reports / Research"):
        await ioc_stix.import_ioc_stix_bundle(
            object(),
            {
                "type": "bundle",
                "objects": [
                    {
                        "type": "report",
                        "id": "report--22222222-2222-4222-8222-222222222222",
                        "object_refs": ["indicator--11111111-1111-4111-8111-111111111111"],
                    },
                    {
                        "type": "indicator",
                        "id": "indicator--11111111-1111-4111-8111-111111111111",
                        "pattern": "[domain-name:value = 'unreviewed.example']",
                    },
                ],
            },
        )

    create_source.assert_not_awaited()
    import_items.assert_not_awaited()


@pytest.mark.asyncio
async def test_report_bearing_taxii_collection_is_rejected_before_database_activity(
    monkeypatch,
):
    class _Response:
        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {
                "objects": [
                    {
                        "type": "report",
                        "id": "report--22222222-2222-4222-8222-222222222222",
                        "object_refs": ["indicator--11111111-1111-4111-8111-111111111111"],
                    },
                    {
                        "type": "indicator",
                        "id": "indicator--11111111-1111-4111-8111-111111111111",
                        "pattern": "[domain-name:value = 'unreviewed.example']",
                    },
                ]
            }

    fetch = AsyncMock(return_value=_Response())
    create_source = AsyncMock()
    import_items = AsyncMock()
    monkeypatch.setattr(ioc_stix, "async_safe_get", fetch)
    monkeypatch.setattr(ioc_stix, "create_ioc_source", create_source)
    monkeypatch.setattr(ioc_stix, "import_iocs", import_items)

    with pytest.raises(ReportBearingSTIXError, match="Reports / Research"):
        await ioc_stix.import_taxii_collection(
            object(),
            objects_url="https://taxii.example.test/collections/reports/objects/",
        )

    fetch.assert_awaited_once()
    create_source.assert_not_awaited()
    import_items.assert_not_awaited()


@pytest.mark.asyncio
async def test_taxii_pagination_keeps_origin_filters_and_imports_only_after_complete(monkeypatch):
    import httpx
    from urllib.parse import parse_qs, urlsplit

    token = 'https://private.invalid/path?x=1&secret=opaque'
    fetch = AsyncMock(side_effect=[
        httpx.Response(200, json={'objects': [{'type': 'indicator', 'id': 'first'}], 'more': True, 'next': token}, request=httpx.Request('GET', 'https://taxii.example/objects')),
        httpx.Response(200, json={'objects': [{'type': 'indicator', 'id': 'second'}], 'more': False}, request=httpx.Request('GET', 'https://taxii.example/objects')),
    ])
    importer = AsyncMock(return_value={'inserted': 2})
    monkeypatch.setattr(ioc_stix, 'async_safe_get', fetch)
    monkeypatch.setattr(ioc_stix, 'import_ioc_stix_bundle', importer)
    result = await ioc_stix.import_taxii_collection(object(), objects_url='https://taxii.example/objects?match[type]=indicator', token='test-only')
    assert result == {'inserted': 2}
    second_url = urlsplit(fetch.await_args_list[1].args[0])
    assert second_url.hostname == 'taxii.example'
    assert parse_qs(second_url.query) == {'match[type]': ['indicator'], 'next': [token]}
    assert len(importer.await_args.args[1]['objects']) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('payload', [
    {'objects': [], 'more': True},
    {'objects': [], 'more': 'true'},
    {'objects': [None]},
    {'objects': 'invalid'},
    {'objects': [], 'more': True, 'next': 'repeat'},
])
async def test_taxii_invalid_or_looping_pages_never_import_partial_data(monkeypatch, payload):
    import httpx

    fetch = AsyncMock(return_value=httpx.Response(200, json=payload, request=httpx.Request('GET', 'https://taxii.example/objects')))
    importer = AsyncMock()
    monkeypatch.setattr(ioc_stix, 'async_safe_get', fetch)
    monkeypatch.setattr(ioc_stix, 'import_ioc_stix_bundle', importer)
    with pytest.raises(ValueError):
        await ioc_stix.import_taxii_collection(object(), objects_url='https://taxii.example/objects')
    importer.assert_not_awaited()
    assert fetch.await_count <= 2


@pytest.mark.asyncio
async def test_taxii_accepts_empty_envelope(monkeypatch):
    import httpx
    monkeypatch.setattr(ioc_stix, 'async_safe_get', AsyncMock(return_value=httpx.Response(200, json={}, request=httpx.Request('GET', 'https://taxii.example/objects'))))
    importer = AsyncMock(return_value={'inserted': 0})
    monkeypatch.setattr(ioc_stix, 'import_ioc_stix_bundle', importer)
    await ioc_stix.import_taxii_collection(object(), objects_url='https://taxii.example/objects')
    assert importer.await_args.args[1] == {'type': 'bundle', 'objects': []}


@pytest.mark.asyncio
async def test_taxii_later_report_page_prevents_any_materialization(monkeypatch):
    import httpx
    request = httpx.Request('GET', 'https://taxii.example/objects')
    monkeypatch.setattr(ioc_stix, 'async_safe_get', AsyncMock(side_effect=[
        httpx.Response(200, json={'objects': [{'type': 'indicator', 'id': 'first'}], 'more': True, 'next': 'second'}, request=request),
        httpx.Response(200, json={'objects': [{'type': 'report', 'id': 'second'}]}, request=request),
    ]))
    create_source = AsyncMock()
    monkeypatch.setattr(ioc_stix, 'create_ioc_source', create_source)
    with pytest.raises(ReportBearingSTIXError):
        await ioc_stix.import_taxii_collection(object(), objects_url='https://taxii.example/objects')
    create_source.assert_not_awaited()


@pytest.mark.asyncio
async def test_stix_snapshot_does_not_become_a_generic_scheduled_json_feed(monkeypatch):
    create_source = AsyncMock()
    monkeypatch.setattr(ioc_stix, 'create_ioc_source', create_source)
    await ioc_stix.import_ioc_stix_bundle(object(), {'type': 'bundle', 'objects': []})
    assert create_source.await_args.kwargs['enabled'] is False
