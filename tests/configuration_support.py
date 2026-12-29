import base64
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Flask, request
from flask_wtf.csrf import CSRFProtect
from test_capture_metadata import module

CONFIG = '''# preserve my comments
[main]
name = "pwnagotchi"
lang = "en"
iface = "wlan0mon"
mon_start_cmd = "/usr/bin/monstart"
whitelist = ["local"]
[main.plugins.example]
enabled = true
value = 1
[main.plugins.pwnagotchlink]
enabled = true
[personality]
min_rssi = -80
channels = []
recon_time = 30
[ui.web]
password = "not-exported"
port = 8080
'''


class ConfigurationTestCase(unittest.TestCase):
    def setUp(self):
        self.plugin = module.PwnagotchLink()
        self.plugin._auth_token = 'fixture-paired-token'
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'config.toml'
        self.path.write_text(CONFIG)
        self.plugin.PWNAGOTCHI_CONFIG_PATHS = [str(self.path)]
        self.plugin.IDENTITY_PATH = str(Path(self.directory.name) / 'identity.json')
        self.plugin.SYNC_DB_PATH = str(Path(self.directory.name) / 'sync.sqlite3')
        module.plugins.database = {'example': object(), 'pwnagotchlink': object()}
        module.plugins.loaded = {}
        self.app = Flask(__name__)
        self.app.config.update(SECRET_KEY='fixture-session-key', WTF_CSRF_CHECK_DEFAULT=False)
        CSRFProtect(self.app)
        self.app.add_url_rule('/plugins/pwnagotchlink/<path:path>', 'plugin',
                              lambda path: self.plugin.on_webhook(path, request), methods=['GET', 'POST'])
        self.client = self.app.test_client()
        self.revision = self.plugin._config_revision(self.path.read_bytes())

    def signed(self, path, method='GET', body=None, headers=None, client=None):
        url = '/plugins/pwnagotchlink/' + path
        headers = dict(headers or {})
        timestamp = self.plugin._now_ts()
        nonce = secrets.token_hex(16)
        with self.app.test_request_context(url, method=method, data=body, headers=headers):
            signature = self.plugin._compute_expected_signature(path, request, timestamp, nonce)
        headers.update({'X-PwnagotchLink-Timestamp': str(timestamp), 'X-PwnagotchLink-Nonce': nonce,
                        'X-PwnagotchLink-Signature': signature})
        return (client or self.client).open(url, method=method, data=body, headers=headers)

    def payload(self, changes, scope=None):
        result = {'revision': self.plugin._config_revision(self.path.read_bytes()), 'changes': changes,
                  'acknowledge_sensitive': True}
        if scope is not None:
            result['scope'] = scope
        return result

    def envelope(self, payload, path='config/save', plugin=''):
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b'PwnagotchLink/config/sealed-v1',
                   info=b'configuration-save').derive(self.plugin._auth_token.encode())
        nonce = os.urandom(12)
        aad = ('POST\n/plugins/pwnagotchlink/' + path + '\n' + plugin).encode()
        sealed = nonce + AESGCM(key).encrypt(nonce, json.dumps(payload).encode(), aad)
        return json.dumps({'transport': 'sealed-v1', 'sealed': base64.b64encode(sealed).decode()})

    def csrf_headers(self):
        response = self.client.get('/plugins/pwnagotchlink/csrf-token')
        self.assertEqual(response.status_code, 200)
        return {'Content-Type': 'application/json', 'X-CSRFToken': response.json['csrf_token']}

