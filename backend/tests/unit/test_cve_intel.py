import pytest

from app.services.cve_intel import _parse_kev_vulnerability, _parse_nvd_vulnerability


def test_parse_nvd_vulnerability_extracts_cvss_cwe_cpe_and_refs():
    item = {
        "cve": {
            "id": "CVE-2026-12345",
            "published": "2026-06-01T00:00:00.000",
            "lastModified": "2026-06-02T00:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": "Remote command execution in test product."}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "baseSeverity": "CRITICAL",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 9.8,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        },
                    }
                ]
            },
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
            "references": [{"url": "https://example.test/advisory", "source": "Vendor", "tags": ["Patch"]}],
            "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}]}]}],
        }
    }

    parsed = _parse_nvd_vulnerability(item)

    assert parsed is not None
    assert parsed.cve_id == "CVE-2026-12345"
    assert parsed.cvss_score == "9.8"
    assert parsed.cvss_severity == "CRITICAL"
    assert parsed.cwe_ids == ["CWE-78"]
    assert parsed.cpe_matches == ["cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"]
    assert parsed.references[0]["url"] == "https://example.test/advisory"


def test_parse_kev_vulnerability_marks_known_exploited():
    parsed = _parse_kev_vulnerability(
        {
            "cveID": "CVE-2026-54321",
            "vendorProject": "Example",
            "product": "VPN",
            "vulnerabilityName": "Example VPN Command Injection",
            "shortDescription": "Exploited in the wild.",
            "requiredAction": "Apply mitigations.",
            "dueDate": "2026-07-01",
            "dateAdded": "2026-06-15",
            "notes": "https://example.test/kev",
        },
        {"dateReleased": "2026-06-16"},
    )

    assert parsed is not None
    assert parsed.cve_id == "CVE-2026-54321"
    assert parsed.known_exploited is True
    assert parsed.kev_due_date == "2026-07-01"
    assert "known-exploited" in parsed.tags


@pytest.mark.asyncio
async def test_nvd_window_does_not_silently_stop_after_2000(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    import pytest
    from app.services import cve_intel

    starts = []
    fail = True

    def get(_url, *, params, **_kwargs):
        first = int(params["startIndex"])
        starts.append(first)
        if first == 2000 and fail:
            raise OSError("second-page fixture failure")
        end = min(first + 2000, 2001)
        records = [{"cve": {"id": f"CVE-2099-{1000 + n}"}} for n in range(first, end)]
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {
            "startIndex": first, "totalResults": 2001, "vulnerabilities": records,
        })

    monkeypatch.setattr(cve_intel, "safe_get", get)
    monkeypatch.setattr(cve_intel.asyncio, "sleep", AsyncMock())
    with pytest.raises(OSError, match="second-page"):
        await cve_intel._fetch_nvd_window({"resultsPerPage": "2000"}, {}, page_size=2000)
    fail = False
    rows, pages = await cve_intel._fetch_nvd_window({"resultsPerPage": "2000"}, {}, page_size=2000)
    assert starts == [0, 2000, 0, 2000]
    assert len(rows) == 2001
    assert pages == 2


@pytest.mark.asyncio
async def test_nvd_and_kev_metadata_is_stable_in_both_import_orders(monkeypatch):
    from unittest.mock import AsyncMock
    from app.services import asset_intel, cve_intel, intelligence_graph, rag_queue

    class Session:
        record = None
        async def scalar(self, _query):
            return self.record
        def add(self, row):
            self.record = row
        async def flush(self):
            return None
        async def commit(self):
            return None

    monkeypatch.setattr(cve_intel, "ensure_cve_sources", AsyncMock())
    monkeypatch.setattr(intelligence_graph, "link_tagged_entities", AsyncMock())
    monkeypatch.setattr(asset_intel, "retrohunt_assets", AsyncMock(return_value={}))
    monkeypatch.setattr(rag_queue, "queue_rag_after_ingest", AsyncMock(return_value={}))
    cve_id = "CVE-2099-12345"
    nvd = cve_intel._parse_nvd_vulnerability({"cve": {
        "id": cve_id, "descriptions": [{"lang": "en", "value": "Synthetic canonical description"}],
        "published": "2099-01-01", "lastModified": "2099-01-02", "vulnStatus": "Analyzed",
        "metrics": {"cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": 8.0, "baseSeverity": "HIGH"}}]},
    }})
    kev = cve_intel._parse_kev_vulnerability({
        "cveID": cve_id, "shortDescription": "KEV summary", "dateAdded": "2099-01-03",
        "dueDate": "2099-02-01", "requiredAction": "Read the vendor advisory.",
    }, {"dateReleased": "2099-03-01"})
    assert nvd and kev and kev.published is None
    for order in ((nvd, kev), (kev, nvd)):
        session = Session()
        for item in order:
            await cve_intel.upsert_cves(session, [item])
        record = session.record
        assert record.description == "Synthetic canonical description"
        assert record.published == "2099-01-01"
        assert record.last_modified == "2099-01-02"
        assert record.known_exploited
        assert record.kev_due_date == "2099-02-01"
        assert record.raw["cisa_kev"]["dateAdded"] == "2099-01-03"
        assert record.cvss_score == "8.0"

        rejected = cve_intel._parse_nvd_vulnerability({"cve": {
            "id": cve_id, "vulnStatus": "Rejected", "descriptions": [{"lang": "en", "value": "Rejected entry"}],
        }})
        assert rejected
        await cve_intel.upsert_cves(session, [rejected])
        assert record.vuln_status == "Rejected"
        assert not record.cvss_score
