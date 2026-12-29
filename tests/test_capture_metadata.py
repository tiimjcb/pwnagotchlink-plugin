from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

from flask import Flask

pwnagotchi = types.ModuleType('pwnagotchi')
pwnagotchi.__version__ = '2.9.5.8'
plugins = types.ModuleType('pwnagotchi.plugins')
plugins.Plugin = type('Plugin', (), {})
pwnagotchi.plugins = plugins
sys.modules.setdefault('pwnagotchi', pwnagotchi)
sys.modules.setdefault('pwnagotchi.plugins', plugins)
spec = importlib.util.spec_from_file_location('plugin_under_test', Path(__file__).parents[1] / 'pwnagotchlink.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def option(code, value, endian='<'):
    return struct.pack(endian + 'HH', code, len(value)) + value + bytes(-len(value) % 4)


def block(kind, body, endian='<'):
    body += bytes(-len(body) % 4)
    size = len(body) + 12
    return struct.pack(endian + 'II', kind, size) + body + struct.pack(endian + 'I', size)


def capture(endian='<', timestamps=(1700000000000000, 1700000001250000), resolution=6):
    section = struct.pack(endian + 'IHHq', 0x1a2b3c4d, 1, 0, -1)
    section += option(2, b'arm64', endian) + option(3, b'linux', endian) + option(4, b'Pwnagotchi', endian)
    interface = struct.pack(endian + 'HHI', 1, 0, 65535)
    interface += option(2, b'mon0', endian) + option(9, bytes([resolution]), endian)
    output = block(0x0a0d0d0a, section, endian) + block(1, interface, endian)
    for timestamp in timestamps:
        output += block(6, struct.pack(endian + 'IIIII', 0, timestamp >> 32, timestamp & 0xffffffff, 4, 4) + b'test', endian)
    return output


class CaptureMetadataTests(unittest.TestCase):
    def setUp(self):
        self.plugin = module.PwnagotchLink()

    def test_sections_endianness_and_timestamp_resolution(self):
        for endian in ('<', '>'):
            data = capture(endian)
            metadata = self.plugin._parse_capture_metadata(data)
            self.assertEqual(metadata['packet_count'], 2)
            self.assertEqual(metadata['duration_seconds'], 1.25)
            self.assertEqual(metadata['application'], 'Pwnagotchi')
            self.assertEqual(metadata['interface_names'], ['mon0'])
            self.assertFalse(metadata['analysis_truncated'])
        binary = self.plugin._parse_capture_metadata(capture(timestamps=(1024, 2048), resolution=138))
        self.assertEqual(binary['first_packet_at'], 1)
        self.assertEqual(binary['duration_seconds'], 1)
        combined = self.plugin._parse_capture_metadata(capture('<') + capture('>'))
        self.assertEqual(combined['packet_count'], 4)

    def test_partial_and_malformed_files_never_claim_full_statistics(self):
        data = capture()
        for incomplete in (data[:-3], data + b'bad', data[:-4] + struct.pack('<I', 12)):
            metadata = self.plugin._parse_capture_metadata(incomplete)
            self.assertTrue(metadata['analysis_truncated'])
            self.assertNotIn('packet_count', metadata)
            self.assertNotIn('duration_seconds', metadata)
        self.assertIsNone(self.plugin._parse_capture_metadata(b'not a capture'))
        self.assertIsNone(self.plugin._parse_capture_metadata(b'\xd4\xc3\xb2\xa1'))

    def test_legacy_pcap_detected_from_header_not_extension(self):
        header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        packet = struct.pack('<IIII', 1700000000, 500000, 4, 4) + b'test'
        result = self.plugin._parse_capture_metadata(header + packet)
        self.assertEqual(result['format'], 'pcap')
        self.assertEqual(result['packet_count'], 1)
        self.assertEqual(result['first_packet_at'], 1700000000.5)

    def test_cache_invalidation_and_read_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = Path(directory) / 'test.pcapng'
            filename.write_bytes(capture())
            with patch.object(self.plugin, '_parse_capture_metadata', wraps=self.plugin._parse_capture_metadata) as parse:
                self.plugin._capture_metadata(str(filename))
                self.plugin._capture_metadata(str(filename))
                self.assertEqual(parse.call_count, 1)
                filename.write_bytes(capture(timestamps=(1000000,)))
                self.assertEqual(self.plugin._capture_metadata(str(filename))['packet_count'], 1)
                self.assertEqual(parse.call_count, 2)
            self.plugin.CAPTURE_ANALYSIS_MAX_BYTES = 40
            self.plugin._capture_metadata_cache.clear()
            self.assertTrue(self.plugin._capture_metadata(str(filename))['analysis_truncated'])

    def test_radio_metadata_when_scapy_available(self):
        from scapy.layers.dot11 import RadioTap, Dot11, Dot11Beacon, Dot11Elt
        packet = RadioTap(present='Channel+dBm_AntSignal', ChannelFrequency=2412, ChannelFlags=0, dBm_AntSignal=-42)
        packet /= Dot11(type=0, subtype=8, addr1='ff:ff:ff:ff:ff:ff', addr2='aa:bb:cc:dd:ee:ff', addr3='aa:bb:cc:dd:ee:ff')
        packet /= Dot11Beacon(cap=0) / Dot11Elt(ID='SSID', info=b'Test')
        metadata = {}
        summary = {'count': 0, 'timestamps': [], 'radio_samples': 0}
        self.plugin._summarize_capture_packet(bytes(packet), 127, 1, metadata, summary)
        self.assertEqual(metadata['frequency_mhz'], 2412)
        self.assertEqual(metadata['signal_dbm'], -42)
        self.assertEqual(metadata['security'], ['OPN'])
        self.assertEqual(self.plugin._capture_channel(metadata['frequency_mhz']), 1)

    def test_index_detail_and_sse_share_metadata_and_refresh_on_growth(self):
        with tempfile.TemporaryDirectory() as directory, Flask(__name__).app_context():
            self.plugin.SYNC_DB_PATH = os.path.join(directory, 'index.sqlite3')
            self.plugin.options = {}
            self.plugin._get_handshakes_dir = lambda: directory
            self.plugin._load_potfile_index = lambda **kwargs: set()
            self.plugin._broadcast_event = Mock()
            self.plugin._queue_backend_handshake = Mock()
            filename = 'Test_aabbccddeeff.pcapng'
            file = Path(directory) / filename
            file.write_bytes(capture())
            first = self.plugin._list_handshakes(force=True)[0]
            detail, error = self.plugin._get_handshake_by_filename(filename)
            self.assertIsNone(error)
            self.assertEqual(first['capture'], detail['capture'])
            self.plugin._publish_handshake_event(1, filename, 'Test', wait=False)
            event = self.plugin._broadcast_event.call_args_list[-1].args
            self.assertEqual(event[0], 'new_handshake')
            self.assertEqual(event[1]['handshake']['capture'], first['capture'])
            file.write_bytes(capture(timestamps=(1000000, 2000000, 3000000)))
            second = self.plugin._list_handshakes(force=True)[0]
            self.assertEqual(second['capture']['packet_count'], 3)
            self.assertEqual(first['id'], second['id'])
            self.plugin._broadcast_event.assert_any_call('handshake_updated', {'filename': filename})
            with closing(self.plugin._open_handshake_sync_store()) as connection:
                payload = connection.execute('SELECT payload_json FROM handshake_changes ORDER BY revision DESC LIMIT 1').fetchone()[0]
            self.assertEqual(json.loads(payload)['capture'], second['capture'])


if __name__ == '__main__':
    unittest.main()
