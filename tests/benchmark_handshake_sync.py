"""Synthetic sync benchmark: temporary capture/index files only, without network calls.

Run from the plugin checkout:
    .venv/bin/python tests/benchmark_handshake_sync.py --captures 5000 --samples 100
"""
from pathlib import Path
from contextlib import closing
from statistics import median
from unittest.mock import patch
import argparse, json, os, platform, tempfile, time, tracemalloc
from flask import Flask, request
from test_capture_metadata import module, block, option
from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt
import struct
raw = bytes(RadioTap()/Dot11(type=0,subtype=8,addr1='ff:ff:ff:ff:ff:ff',addr2='aa:bb:cc:dd:ee:ff',addr3='aa:bb:cc:dd:ee:ff')/Dot11Beacon()/Dot11Elt(ID=0,info=b'Fixture'))
data = block(0x0a0d0d0a, struct.pack('<IHHq',0x1a2b3c4d,1,0,-1)) + block(1,struct.pack('<HHI',127,0,65535))
for ts in [1700000000000000,1700000001000000]: data += block(6,struct.pack('<IIIII',0,ts>>32,ts&0xffffffff,len(raw),len(raw))+raw)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--captures', type=int, default=1000)
parser.add_argument('--samples', type=int, default=100)
args = parser.parse_args()
if args.captures < 1 or args.samples < 1:
 parser.error('captures and samples must be positive')
with tempfile.TemporaryDirectory() as temporary:
 root=Path(temporary); captures=root/'captures'; captures.mkdir()
 for index in range(args.captures): (captures/f'AP_{index:012x}.pcapng').write_bytes(data)
 plugin=module.PwnagotchLink(); plugin.SYNC_DB_PATH=str(root/'index.sqlite3')
 plugin._get_handshakes_dir=lambda:str(captures); plugin._get_potfile_path=lambda:str(root/'missing.potfile')
 tracemalloc.start(); started=time.perf_counter(); plugin._synchronize_handshake_index(); cold=time.perf_counter()-started
 peak=tracemalloc.get_traced_memory()[1]; tracemalloc.stop()
 with closing(plugin._open_handshake_sync_store()) as connection: cursor=connection.execute('SELECT MAX(revision) FROM handshake_changes').fetchone()[0]
 app=Flask(__name__); samples=[]; descriptors_before=len(os.listdir('/proc/self/fd' if Path('/proc/self/fd').exists() else '/dev/fd'))
 with patch.object(plugin,'_build_handshake_entry',wraps=plugin._build_handshake_entry) as build:
  for _ in range(args.samples):
   with app.test_request_context('/?cursor='+str(cursor)):
    started=time.perf_counter(); response,status=plugin._handle_handshake_changes(request); samples.append((time.perf_counter()-started)*1000)
    assert status==200 and response.json['changes']==[]
  analyzed=build.call_count
 descriptors_after=len(os.listdir('/proc/self/fd' if Path('/proc/self/fd').exists() else '/dev/fd'))
 with closing(plugin._open_handshake_sync_store()) as connection, connection: plugin._set_sync_state_value(connection,'handshake_last_reconcile_at',0)
 with patch.object(plugin,'_build_handshake_entry',wraps=plugin._build_handshake_entry) as build:
  started=time.perf_counter(); plugin._synchronize_handshake_index(); reconcile=(time.perf_counter()-started)*1000; reparsed=build.call_count
 print(json.dumps({'environment':platform.platform(),'captures':args.captures,'bytes_per_capture':len(data),'cold_seconds_with_tracemalloc':round(cold,3),'cold_peak_python_MiB':round(peak/1024/1024,2),'warm_delta_requests':args.samples,'warm_delta_median_ms':round(median(samples),3),'warm_delta_p95_ms':round(sorted(samples)[max(0, int(len(samples) * 0.95) - 1)],3),'warm_capture_analyses':analyzed,'open_descriptors_delta':descriptors_after-descriptors_before,'periodic_reconcile_ms':round(reconcile,3),'periodic_reparsed_captures':reparsed},indent=2))
