import shutil
import struct
import sys
import subprocess
from pathlib import Path

import pytest
import pcap_analyzer.app as analyzer


def capture(path: Path, count: int) -> None:
    packet = bytes.fromhex('ffffffffffff0011223344550800' '4500001c00000000401100000a0000010a000002' '1234567800080000')
    with path.open('wb') as out:
        out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index in range(count):
            out.write(struct.pack('<IIII', index + 1, 0, len(packet), len(packet)))
            out.write(packet)


@pytest.mark.skipif(not shutil.which('tshark'), reason='TShark required')
def test_packet_stream_survives_total_output_limit(tmp_path, monkeypatch):
    path = tmp_path / 'input.pcap'
    capture(path, 1000)
    monkeypatch.setattr(analyzer, 'MAX_TOOL_OUTPUT_BYTES', 1024)
    with analyzer.closing(analyzer._iter_fields(tmp_path, path, 'packets', '', analyzer.PACKET_FIELDS)) as rows:
        summary, endpoints, flows, _ = analyzer._summarize_packets('a'*64, rows)
    assert summary['packet_count'] == 1000
    assert summary['captured_bytes'] == 42000
    assert len(endpoints) == 2
    assert sum(f['packets'] for f in flows) == 1000
    assert not list(tmp_path.glob('*.tsv'))


@pytest.mark.skipif(not shutil.which('tshark'), reason='TShark required')
def test_event_byte_limit_returns_explicit_partial_coverage(tmp_path, monkeypatch):
    path = tmp_path / 'input.pcap'
    capture(path, 1000)
    monkeypatch.setattr(analyzer, 'MAX_TOOL_OUTPUT_BYTES', 1024)
    rows, truncated = analyzer._run_fields(tmp_path, path, 'udp', 'udp', analyzer.PACKET_FIELDS)
    assert truncated
    assert 0 < len(rows) < 1000


def test_packet_aggregation_accepts_single_pass_and_bounds_endpoints(monkeypatch):
    monkeypatch.setattr(analyzer, 'MAX_ENDPOINTS', 2)
    monkeypatch.setattr(analyzer, 'MAX_FLOWS', 2)
    rows = ({'frame.number':str(i), 'frame.len':'42', 'ip.src':f'10.0.0.{i}',
             'ip.dst':'192.0.2.1', 'udp.stream':str(i)} for i in range(1, 101))
    summary, endpoints, flows, _ = analyzer._summarize_packets('a'*64, rows)
    assert summary['packet_count'] == 100
    assert len(endpoints) == 2
    assert len(flows) == 2


def test_decoder_watchdog_covers_blocked_stdout(tmp_path, monkeypatch):
    real_popen = subprocess.Popen
    children = []
    def popen(*args, **kwargs):
        child = real_popen([sys.executable, '-c', 'import time; time.sleep(30)'], **kwargs)
        children.append(child)
        return child
    monkeypatch.setattr(analyzer, '_supported_fields', lambda: {'frame.number'})
    monkeypatch.setattr(analyzer, 'TOOL_TIMEOUT_SECONDS', 0.1)
    monkeypatch.setattr(analyzer.subprocess, 'Popen', popen)
    with pytest.raises(subprocess.TimeoutExpired):
        list(analyzer._iter_fields(tmp_path, tmp_path/'capture', 'packets', '', ['frame.number']))
    assert all(child.poll() is not None for child in children)


def test_large_capture_returns_initial_metadata_without_deep_passes(tmp_path, monkeypatch):
    monkeypatch.setattr(analyzer, 'LARGE_CAPTURE_METADATA_BYTES', 1)
    monkeypatch.setattr(analyzer, 'analyzer_manifest', lambda: {'manifest_sha256':'a'*64})
    monkeypatch.setattr(analyzer, '_iter_fields', lambda *args: (row for row in [
        {'frame.number':'1','frame.len':'42','frame.cap_len':'42','ip.src':'10.0.0.1','ip.dst':'192.0.2.1','udp.stream':'1'},
        {'frame.number':'2','frame.len':'60','frame.cap_len':'60','ip.src':'192.0.2.1','ip.dst':'10.0.0.1','udp.stream':'1'},
    ]))
    def forbidden(*args, **kwargs): raise AssertionError('deep extraction must not run')
    monkeypatch.setattr(analyzer, '_run_fields', forbidden)
    monkeypatch.setattr(analyzer, '_export_http_objects', forbidden)
    result=analyzer.analyze_capture(tmp_path/'capture',source_sha256='b'*64,source_size_bytes=500_000_340,
        filename='large.pcap',capture_format='pcap-le-microsecond',scratch=tmp_path)
    assert result['capture']['packet_count']==2
    assert result['capture']['captured_bytes']==102
    assert len(result['endpoints'])==2
    assert len(result['flows'])==1
    assert result['coverage']['analysis_mode']=='initial-metadata'
    assert result['coverage']['packet_scan_complete'] is True
    assert result['coverage']['application_layer_evaluated'] is False
    assert result['coverage']['complete_within_profile'] is False
    assert all(v['not_collected'] for v in result['coverage']['event_limits'].values())
    assert not result['artifacts'] and not result['findings'] and not result['attack_candidates']
    assert 'not evaluated' in result['summary']
    checksum=result.pop('semantic_sha256'); assert checksum==analyzer._sha256_json(result)
