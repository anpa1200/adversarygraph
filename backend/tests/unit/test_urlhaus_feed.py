import traceback

import pytest
import requests

from app.services import urlhaus_feed as feed
DUMMY_KEY='TEST_ONLY_CREDENTIAL'
DUMMY_EXPORT=f'https://urlhaus-api.abuse.ch/v2/files/exports/{DUMMY_KEY}/sample.txt'


def secret(tmp_path, value=DUMMY_EXPORT):
    path=tmp_path/'dummy-export-url'
    path.write_text(value)
    return str(path)


def response(status=200, content_type='text/plain', body='# URLhaus export\nhttps://malware.example.invalid/a.exe\nhttp://198.51.100.1/b.exe\n'):
    item=requests.Response(); item.status_code=status
    item.headers['Content-Type']=content_type
    item._content=body.encode()
    return item


def test_missing_reference_never_calls_network(monkeypatch):
    monkeypatch.setattr(feed,'safe_get',lambda *a,**kw: pytest.fail('network call'))
    with pytest.raises(feed.URLhausExportError,match='URLHAUS_EXPORT_URL_FILE'):
        feed.fetch_urlhaus_plaintext('')


@pytest.mark.parametrize('status',[401,403,410,429,503])
def test_http_errors_never_expose_secret(tmp_path,monkeypatch,status):
    monkeypatch.setattr(feed,'safe_get',lambda *a,**kw: response(status,body=DUMMY_EXPORT))
    with pytest.raises(feed.URLhausExportError) as error:
        feed.fetch_urlhaus_plaintext(secret(tmp_path))
    assert str(status) in str(error.value)
    assert DUMMY_KEY not in ''.join(traceback.format_exception(error.value))
    assert DUMMY_EXPORT not in str(error.value)


def test_upstream_exception_is_suppressed(tmp_path,monkeypatch):
    def failure(*args,**kwargs): raise requests.ConnectionError(DUMMY_EXPORT)
    monkeypatch.setattr(feed,'safe_get',failure)
    with pytest.raises(feed.URLhausExportError) as error:
        feed.fetch_urlhaus_plaintext(secret(tmp_path))
    assert DUMMY_KEY not in ''.join(traceback.format_exception(error.value))


def test_plaintext_contract_and_bounded_fetch(tmp_path,monkeypatch):
    calls=[]
    def get(url,**kwargs): calls.append((url,kwargs)); return response()
    monkeypatch.setattr(feed,'safe_get',get)
    text=feed.fetch_urlhaus_plaintext(secret(tmp_path))
    assert text.count('.exe')==2
    assert calls==[(DUMMY_EXPORT,{'timeout':90,'max_bytes':feed.MAX_EXPORT_BYTES})]
    assert DUMMY_KEY not in text
    assert feed.is_legacy_urlhaus_source(feed.PUBLIC_URLHAUS_EXPORT,'custom-txt')
    assert not feed.is_legacy_urlhaus_source('https://other.example/downloads/text/','custom-txt')


@pytest.mark.parametrize('content_type,body',[
    ('text/html','<html>Login required</html>'),
    ('text/plain','not a URL'),
    ('text/plain','# no records\n'),
    ('text/plain','https://good.example/a\n<html>'),
])
def test_rejects_auth_pages_and_invalid_or_empty_exports(tmp_path,monkeypatch,content_type,body):
    monkeypatch.setattr(feed,'safe_get',lambda *a,**kw: response(content_type=content_type,body=body))
    with pytest.raises(feed.URLhausExportError): feed.fetch_urlhaus_plaintext(secret(tmp_path))


@pytest.mark.parametrize('value',[
    DUMMY_EXPORT.replace('urlhaus-api.abuse.ch','urlhaus-api.abuse.ch.evil.invalid'),
    DUMMY_EXPORT.replace('https:','http:'),DUMMY_EXPORT+'?key='+DUMMY_KEY,
    DUMMY_EXPORT.replace('.txt','.csv'),DUMMY_EXPORT.replace('urlhaus-api.abuse.ch',DUMMY_KEY+'@urlhaus-api.abuse.ch'),
    DUMMY_EXPORT.replace('urlhaus-api.abuse.ch','urlhaus-api.abuse.ch:BADPORT'),
])
def test_invalid_secret_is_rejected_without_network_or_leak(tmp_path,monkeypatch,value):
    monkeypatch.setattr(feed,'safe_get',lambda *a,**kw: pytest.fail('network call'))
    with pytest.raises(feed.URLhausExportError) as error: feed.fetch_urlhaus_plaintext(secret(tmp_path,value))
    assert DUMMY_KEY not in ''.join(traceback.format_exception(error.value))


@pytest.mark.asyncio
async def test_missing_secret_marks_source_with_safe_actionable_error(monkeypatch,caplog):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from app.services import ioc_intel as service
    source=SimpleNamespace(source_id='custom-misp-export',kind='custom-txt',url=feed.PUBLIC_URLHAUS_EXPORT)
    session=AsyncMock(); session.get.return_value=source
    monkeypatch.setattr(service,'ensure_ioc_sources',AsyncMock())
    marker=AsyncMock(); monkeypatch.setattr(service,'_mark_existing_source',marker)
    monkeypatch.setattr(service.settings,'urlhaus_export_url_file','')
    async def direct(func,*args): return func(*args)
    monkeypatch.setattr(service.asyncio,'to_thread',direct)
    monkeypatch.setattr(feed,'safe_get',lambda *a,**kw: pytest.fail('network call'))
    with pytest.raises(feed.URLhausExportError): await service.sync_custom_source(session,source.source_id)
    assert marker.await_args.args[2]=='error'
    assert 'URLHAUS_EXPORT_URL_FILE' in marker.await_args.args[3]
    assert 'URLHAUS_EXPORT_URL_FILE' in caplog.text
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_parsed_indicator_provenance_never_contains_export_credentials(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from app.services import ioc_intel as service
    source=SimpleNamespace(source_id='custom-misp-export',kind='custom-txt',url=feed.PUBLIC_URLHAUS_EXPORT)
    session=AsyncMock(); session.get.return_value=source
    monkeypatch.setattr(service,'ensure_ioc_sources',AsyncMock())
    monkeypatch.setattr(service,'_latest_groups',AsyncMock(return_value=[]))
    monkeypatch.setattr(service,'_mark_existing_source',AsyncMock())
    upsert=AsyncMock(return_value=(123,True)); monkeypatch.setattr(service,'_upsert_indicator',upsert)
    monkeypatch.setattr(service,'enrich_ioc_ttp_mappings',AsyncMock(return_value={'updated':0}))
    monkeypatch.setattr(service,'fetch_urlhaus_plaintext',lambda _: '# comments\nhttp://malware.example.invalid/a.exe\n')
    async def direct(func,*args): return func(*args)
    monkeypatch.setattr(service.asyncio,'to_thread',direct)
    result=await service.sync_custom_source(session,source.source_id,ai_enrich=False)
    item=upsert.await_args.args[1]
    assert item.source_url==feed.PUBLIC_URLHAUS_PROVENANCE
    assert DUMMY_KEY not in repr(item)
    assert item.indicator_type=='url'
    assert result['inserted']==1
