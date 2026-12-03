import asyncio
import errno
import io

from fastapi import UploadFile
import pcap_analyzer.app as analyzer


def test_concurrent_upload_rejected_before_body_is_read(monkeypatch):
    async def scenario():
        monkeypatch.setattr(analyzer, '_UPLOAD_SLOT', asyncio.Semaphore(1))
        monkeypatch.setattr(analyzer, 'AUTH_TOKEN', '')
        entered, finish = asyncio.Event(), asyncio.Event()
        async def endpoint(scope, receive, send):
            entered.set()
            await finish.wait()
        middleware = analyzer.CaptureRequestMiddleware(endpoint)
        scope = {'type': 'http', 'method': 'POST', 'path': '/analyze', 'headers': []}
        async def unread():
            raise AssertionError('busy upload must not be spooled')
        messages = []
        async def send(message): messages.append(message)
        first = asyncio.create_task(middleware(scope, unread, send))
        await entered.wait()
        await middleware(scope, unread, send)
        assert messages[0]['status'] == 429
        assert b'retry' in messages[1]['body']
        finish.set()
        await first
        assert not analyzer._UPLOAD_SLOT.locked()
    asyncio.run(scenario())


def test_storage_error_is_actionable_and_releases_slot(monkeypatch):
    async def scenario():
        monkeypatch.setattr(analyzer, '_UPLOAD_SLOT', asyncio.Semaphore(1))
        monkeypatch.setattr(analyzer, 'AUTH_TOKEN', '')
        async def endpoint(*args): raise OSError(errno.ENOSPC, 'private path must not leak')
        messages = []
        async def send(message): messages.append(message)
        await analyzer.CaptureRequestMiddleware(endpoint)(
            {'type':'http', 'method':'POST', 'path':'/analyze', 'headers':[]}, None, send)
        assert messages[0]['status'] == 507
        assert b'temporary storage is full' in messages[1]['body']
        assert b'private path' not in messages[1]['body']
        assert not analyzer._UPLOAD_SLOT.locked()
    asyncio.run(scenario())


def test_upload_spool_closed_before_decoding(monkeypatch):
    async def scenario():
        monkeypatch.setattr(analyzer, 'AUTH_TOKEN', '')
        monkeypatch.setattr(analyzer, '_ANALYSIS_SLOT', asyncio.Semaphore(1))
        stream = io.BytesIO(bytes.fromhex('d4c3b2a1') + b'\0'*20)
        stream._rolled = False  # in-memory multipart spool
        upload = UploadFile(stream, filename='sample.pcap', size=24)
        async def decode(func, *args, **kwargs):
            assert stream.closed
            assert args[0].stat().st_size == 24
            return {'ok': True}
        monkeypatch.setattr(analyzer, 'run_in_threadpool', decode)
        assert await analyzer.analyze(upload, None) == {'ok': True}
    asyncio.run(scenario())
