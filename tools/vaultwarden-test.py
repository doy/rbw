"""Run after cargo build. Requires Docker, Python 3 with cryptography and cbor2, and OpenSSH."""
import base64
import cbor2
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request
import uuid

from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

EMAIL = 'test@example.org'
PASSWORD = b'disposable-test-password'
IMAGE = 'vaultwarden/server:1.37.5'


def b64(data):
    return base64.b64encode(data).decode()


def encrypt(key, data):
    iv = os.urandom(16)
    pad = padding.PKCS7(128).padder()
    cipher = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    body = cipher.update(pad.update(data) + pad.finalize()) + cipher.finalize()
    mac = hmac.digest(key[32:], iv + body, 'sha256')
    return '2.' + '|'.join(map(b64, [iv, body, mac]))


def register(url):
    def post(path, **data):
        req = urllib.request.Request(url + '/identity/accounts/register/' + path,
                                     json.dumps(data).encode(),
                                     {'Content-Type': 'application/json', 'Accept': 'application/json'})
        return json.load(urllib.request.urlopen(req, timeout=15))

    token = post('send-verification-email', email=EMAIL)
    key = hashlib.pbkdf2_hmac('sha256', PASSWORD, EMAIL.encode(), 600000)
    stretched = b''.join(hmac.digest(key, label + b'\x01', 'sha256') for label in (b'enc', b'mac'))
    vault = os.urandom(64)
    rsa_key = rsa.generate_private_key(65537, 2048)
    der = serialization.Encoding.DER
    priv = rsa_key.private_bytes(der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = rsa_key.public_key().public_bytes(der, serialization.PublicFormat.SubjectPublicKeyInfo)
    post('finish', email=EMAIL, emailVerificationToken=token, kdf=0, kdfIterations=600000,
         masterPasswordHash=b64(hashlib.pbkdf2_hmac('sha256', key, PASSWORD, 1)),
         userSymmetricKey=encrypt(stretched, vault),
         userAsymmetricKeys=dict(publicKey=b64(pub), encryptedPrivateKey=encrypt(vault, priv)))
    return vault


def keyed_item(url, home, vault, cli, env):
    # Use a second client so that frbw cannot mask a bad write on readback.
    cache = next(Path(home).rglob('*:' + EMAIL + '.json'))
    db = json.loads(cache.read_text())
    item = os.urandom(64)
    wrapped_key = encrypt(vault, item)

    def api(path, body=None):
        req = urllib.request.Request(url + '/api/ciphers' + path,
                                     json.dumps(body).encode() if body else None,
                                     {'Authorization': 'Bearer ' + db['access_token'],
                                      'Content-Type': 'application/json'})
        return json.load(urllib.request.urlopen(req, timeout=15))

    entry = api('', dict(type=1, key=wrapped_key, name=encrypt(item, b'keyed'),
                         notes=encrypt(item, b'keyed notes'), favorite=True, reprompt=0,
                         encryptedFor=db['user_id'], login=dict(username=encrypt(item, b'owner'),
                         password=encrypt(item, b'original'), fido2Credentials=[])))
    cli('sync')
    assert cli('get', 'keyed') == 'original'
    cli('edit', 'keyed', data='changed\n\nupdated notes\n')
    cli('sync')
    assert cli('get', 'keyed') == 'changed'
    assert 'original' in cli('history', 'keyed')
    updated = api('/' + entry['id'])
    assert updated['key'] == wrapped_key and updated['favorite']
    assert updated['login']['fido2Credentials'] == []
    for value, expected in [(updated['login']['password'], b'changed'),
                            (updated['notes'], b'updated notes')]:
        assert value.startswith('2.')
        iv, body, mac = map(base64.b64decode, value[2:].split('|'))
        assert hmac.compare_digest(mac, hmac.digest(item[32:], iv + body, 'sha256'))
        decryptor = Cipher(algorithms.AES(item[:32]), modes.CBC(iv)).decryptor()
        pad = padding.PKCS7(128).unpadder()
        assert pad.update(decryptor.update(body) + decryptor.finalize()) + pad.finalize() == expected
    cli('edit', 'keyed', data='changed\n\nupdated notes\n')
    assert api('/' + entry['id'])['revisionDate'] == updated['revisionDate']
    cli('rm', 'keyed')

    protected = api('', dict(type=1, key=wrapped_key, name=encrypt(item, b'protected'),
                        reprompt=1, encryptedFor=db['user_id'], login=dict(password=encrypt(item, b'guarded'))))
    cli('sync')
    marker = Path(home) / 'prompted'
    marker.unlink(missing_ok=True)
    for name in ('protected', protected['id']):
        assert not cli('get', '--no-prompt', name, fails=True)
    assert cli('get', '--no-prompt', 'test') == 'second'
    cli('lock')
    assert not cli('get', '--no-prompt', 'test', fails=True)
    assert not marker.exists(), 'unattended read invoked pinentry'
    cli('unlock')
    cli('rm', 'protected')
    print('Noninteractive reads passed')

    # A shared-agent Nix wrapper overrides TMPDIR on Darwin. Use only our
    # unique profile, never a socket belonging to the normal user session.
    sock = next(Path(home).rglob('ssh-agent-socket'), None)
    if sock is None:
        tmp = subprocess.check_output(['/usr/bin/getconf', 'DARWIN_USER_TEMP_DIR'], text=True).strip()
        sock = Path(tmp) / f"frbw-{env['FRBW_PROFILE']}-{os.getuid()}" / 'ssh-agent-socket'
    assert sock.is_socket()
    # ssh-add -T signs and verifies a challenge without connecting to a host.
    ssh_env = dict(env, SSH_AUTH_SOCK=str(sock))
    for kind in ('ed25519', 'rsa'):
        path = Path(home) / kind
        subprocess.run(['ssh-keygen', '-q', '-t', kind, '-C', 'test key ' + kind,
                        '-N', '', '-f', path], check=True, env=env)
        public = path.with_suffix('.pub')
        entry = api('', dict(type=5, key=wrapped_key, name=encrypt(item, kind.encode()),
                    reprompt=0, encryptedFor=db['user_id'], sshKey=dict(
                    privateKey=encrypt(item, path.read_bytes()),
                    publicKey=encrypt(item, public.read_bytes().strip()),
                    keyFingerprint=encrypt(item, b'test'))))
        path.unlink()
        cli('sync')
        assert public.read_bytes().strip() in subprocess.check_output(['ssh-add', '-L'], env=ssh_env)
        subprocess.run(['ssh-add', '-T', public], env=ssh_env, check=True, timeout=15)
        cli('rm', kind)
        print(kind, 'agent signing passed')


def mixed_vault(url, home, vault, cli):
    """Serve a captured disposable sync plus an independently sealed SDK v1 item."""
    cli('stop-agent')
    cache = next(Path(home).rglob('*:' + EMAIL + '.json'))
    db = json.loads(cache.read_text())
    request = urllib.request.Request(url + '/api/sync', headers={
        'Authorization': 'Bearer ' + db['access_token']})
    sync = json.load(urllib.request.urlopen(request, timeout=15))
    login = dict(type='login', username='owner', password='sealed-password',
                 uris=[{'uri': 'https://example.org', 'match': 0}],
                 httpAuthenticationEnabled=True, extraMetadata='keep this')
    content = dict(name='sealed-login', notes='private-note', typeData=login,
                   fields=[dict(type=0, name='custom', value='private-field')])
    key, cek, kid, iv = map(os.urandom, (64, 32, 16, 12))
    protected = cbor2.dumps({1: 3, 3: 'application/x.bitwarden.cbor-padded', 4: kid,
                             -80002: 2, -80001: 1})
    aad = cbor2.dumps(['Encrypt0', protected, b''])
    plaintext = cbor2.dumps(dict(version='1', content=content)) + b'\x01'
    ciphertext = AESGCM(cek).encrypt(iv, plaintext, aad)
    cose = cbor2.dumps({1: 4, 2: kid, 3: 3, 4: [4], -1: cek})
    pad = max(1, 65 - len(cose))
    sealed = dict(format_version=1, wrapped_cek=encrypt(key, cose + bytes([pad])*pad),
                  envelope=b64(cbor2.dumps([protected, {5: iv}, ciphertext])))
    entry = dict(id=str(uuid.uuid4()), type=1, name=None, login=None, reprompt=0,
                 revisionDate='2026-01-02T03:04:05Z', favorite=True,
                 key=encrypt(vault, key), data=json.dumps(sealed))
    sync['ciphers'].append(entry)
    writes = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.split('?')[0] != '/api/sync':
                return self.send_error(404)
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(sync).encode())

        def do_POST(self):
            if self.path != '/api/ciphers':
                return self.send_error(404)
            item = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert 'data' in item and 'key' in item and 'name' not in item
            sync['ciphers'].append(dict(item, id=str(uuid.uuid4()), name=None))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{}')

        def do_PUT(self):
            if self.path != '/api/ciphers/' + entry['id']:
                return self.send_error(404)
            writes.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
            entry['data'] = writes[-1]['data']
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{}')

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        port = str(server.server_port)
        local_cache = cache.with_name(cache.name.replace(url.rsplit(':', 1)[1], port))
        try:
            cli('config', 'set', 'base_url', 'http://127.0.0.1:' + port)
            local_cache.write_bytes(cache.read_bytes())
            cli('sync')  # locked: the agent must expand the encrypted cache on unlock
            assert cli('get', 'sealed-login') == login['password']
            assert cli('get', 'test') == 'second'
            cli('edit', 'sealed-login', data='new-password\n\nnew-note\n')
            cli('stop-agent')
            assert cli('get', 'sealed-login') == 'new-password'
            assert 'sealed-password' in cli('history', 'sealed-login')
            assert len(writes) == 1
            write = writes[0]
            assert write['key'] == entry['key'] and write['favorite']
            assert write['lastKnownRevisionDate'] == entry['revisionDate']
            assert write['encryptedFor'] == db['user_id'] and 'login' not in write
            for secret in ('sealed-login', 'private-field', 'sealed-password', 'new-password', 'new-note'):
                assert secret not in local_cache.read_text() and secret not in json.dumps(write)
            saved = json.loads(write['data'])
            iv, body, mac = map(base64.b64decode, saved['wrapped_cek'][2:].split('|'))
            assert hmac.compare_digest(mac, hmac.digest(key[32:], iv + body, 'sha256'))
            decryptor = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).decryptor()
            unpad = padding.PKCS7(128).unpadder()
            raw = unpad.update(decryptor.update(body) + decryptor.finalize()) + unpad.finalize()
            new_key = cbor2.loads(raw[:-raw[-1]])
            header, params, ct = cbor2.loads(base64.b64decode(saved['envelope']))
            assert new_key[2] == cbor2.loads(header)[4] and new_key[-1] != cek
            clear = AESGCM(new_key[-1]).decrypt(params[5], ct, cbor2.dumps(['Encrypt0', header, b'']))
            updated = cbor2.loads(clear[:-clear[-1]])['content']
            assert updated['fields'] == content['fields'] and updated['notes'] == 'new-note'
            assert updated['typeData']['password'] == 'new-password'
            assert updated['typeData']['extraMetadata'] == 'keep this'
            assert updated['passwordHistory'][0]['password'] == login['password']
            cli('add', 'sealed-create', 'user', data='created-secret\n')
            generated = cli('generate', '22', 'sealed-generate')
            assert cli('get', 'sealed-create') == 'created-secret'
            assert cli('get', 'sealed-generate') == generated and len(generated) == 22
            assert 'created-secret' not in local_cache.read_text()
            before = local_cache.read_bytes()
            payload = bytearray(base64.b64decode(saved['envelope']))
            payload[-1] ^= 1
            entry['data'] = json.dumps(dict(saved, envelope=b64(payload)))
            cli('sync', fails=True)
            assert local_cache.read_bytes() == before
            cli('stop-agent')
            entry['data'] = json.dumps(dict(saved, format_version=2))
            cli('sync', fails=True)
            assert local_cache.read_bytes() == before
            print('Mixed vault, sealed edit and authenticated sync checks passed')
        finally:
            cli('config', 'set', 'base_url', url)
            server.shutdown()
            local_cache.unlink(missing_ok=True)


def provider_test(url, home, vault, cli, env):
    import shutil
    import sys
    root = Path(home)
    exe = Path(shutil.which('frbw', path=env['PATH'])).resolve()
    base = root / 'Library/Application Support/SecretSpec' if sys.platform == 'darwin' else root / 'secretspec'
    claims = base / 'providers.d'
    claims.mkdir(parents=True)
    (claims / 'frbw.secretspec.json').write_text(json.dumps({
        'executable': str(exe), 'environment': ['FRBW_PROFILE']}))
    manifest = root / 'secretspec.toml'
    manifest.write_text(f'''[project]
name = "fixture"
revision = "1.0"
[providers]
operator_secret_store = "frbw://?server={url}&type=securenote"
[profiles.box]
TOKEN = {{ description = "Synthetic", providers = ["operator_secret_store"] }}
[profiles.default]
TOKEN = {{ description = "Synthetic", providers = ["operator_secret_store"] }}
''')
    def ss(operation, profile='box', value=None, fails=False, key='TOKEN'):
        cmd = ['secretspec', operation, '--profile', profile, '--provider', 'operator_secret_store', key]
        if value is not None:
            cmd += ['--from-file', '-']
        result = subprocess.run(cmd, cwd=root, env=env, input=value or b'', capture_output=True, timeout=30)
        assert (result.returncode != 0) == fails, (operation, profile, result.returncode)
        if value is not None:
            assert value not in result.stdout + result.stderr
        return result.stdout.rstrip(b'\n')

    db = json.loads(next(root.rglob('*:' + EMAIL + '.json')).read_text())
    def api(path, body=None):
        req = urllib.request.Request(url + '/api/ciphers' + path,
                                     json.dumps(body).encode() if body else None,
                                     {'Authorization': 'Bearer ' + db['access_token'],
                                      'Content-Type': 'application/json'})
        return json.load(urllib.request.urlopen(req, timeout=15))

    title = 'secretspec/fixture/box/TOKEN'
    key = os.urandom(64)
    def enc(data):
        return encrypt(key, data)
    def note(**overrides):
        body = dict(type=2, key=encrypt(vault, key), encryptedFor=db['user_id'],
                    name=enc(title.encode()), favorite=True, reprompt=0, notes=enc(b'preserve me'),
                    secureNote={'type': 0}, fields=[{'type': 0, 'name': enc(b'other'), 'value': enc(b'metadata')},
                                                   {'type': 1, 'name': enc(b'value'), 'value': enc(b'first')}])
        return api('', dict(body, **overrides))

    existing = note()
    cli('sync')
    assert ss('get') == b'first'
    ss('set', value=b'second')
    assert ss('get') == b'second'
    updated = api('/' + existing['id'])
    for prop in ['notes', 'favorite', 'key', 'name']:
        assert existing[prop] == updated[prop], prop
    before, after = existing['fields'][0], updated['fields'][0]
    # Vaultwarden may return an absent linkedId as null after a PUT.
    assert all(before.get(k) == after.get(k) for k in set(before) | set(after))
    assert cli('get', '--no-prompt', '--field', 'value', title) == 'second'
    print('Existing secure note rotation and metadata passed')
    ss('set', 'default', b'new\nvalue')
    assert ss('get', 'default') == b'new\nvalue'
    assert ss('get') == b'second'
    assert cli('get', '--no-prompt', '--field', 'value', 'secretspec/fixture/default/TOKEN') == 'new\nvalue'
    print('Secure note creation and separate profiles passed')
    marker = root / 'prompted'
    marker.unlink(missing_ok=True)
    cli('lock')
    ss('get', fails=True)
    ss('set', value=b'locked', fails=True)
    assert not marker.exists()
    cli('unlock')
    assert ss('get') == b'second'
    original = manifest.read_text()
    manifest.write_text(original.replace(url, 'https://other.invalid'))
    ss('get', fails=True)
    ss('set', value=b'wrong', fails=True)
    manifest.write_text(original)
    for suffix, options in [('PROTECTED', {'reprompt': 1}), ('MALFORMED', {'fields': []})]:
        note(name=enc(f'secretspec/fixture/box/{suffix}'.encode()), **options)
        cli('sync')
        manifest.write_text(original.replace('TOKEN', suffix))
        marker.unlink(missing_ok=True)
        ss('get', fails=True, key=suffix)
        ss('set', value=b'refused', fails=True, key=suffix)
        assert not marker.exists()
    manifest.write_text(original)
    note()
    cli('sync')
    ss('get', fails=True)
    ss('set', value=b'ambiguous', fails=True)
    assert updated['revisionDate'] == api('/' + existing['id'])['revisionDate']
    print('Locked agent, wrong server, reprompt, malformed field and duplicate title refused')


def test(url, home, vault):
    env = dict(os.environ, HOME=home, TMPDIR=home, FRBW_PROFILE=uuid.uuid4().hex[:8],
               PATH=str(Path(os.getenv('FRBW_TEST_BIN', 'target/debug')).resolve()) + os.pathsep + os.environ['PATH'])
    for key in ('XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_RUNTIME_DIR'):
        env[key] = home

    def cli(*args, data='', fails=False):
        p = subprocess.run(['frbw', *args], input=data, text=True, stdout=subprocess.PIPE,
                           env=env, timeout=30)
        assert (p.returncode != 0) == fails, (args, p.returncode)
        return p.stdout.strip()

    pin = Path(home) / 'pinentry'
    pin.write_text('#!/bin/sh\n: > "$HOME/prompted"\necho OK\nwhile read -r line; do\n'
                   f'  if [ "$line" = GETPIN ]; then echo D {PASSWORD.decode()}; fi\n'
                   '  echo OK\ndone\n')
    pin.chmod(0o700)
    try:
        cli('config', 'set', 'base_url', url)
        cli('config', 'set', 'email', EMAIL)
        cli('config', 'set', 'pinentry', str(pin))
        cli('login')
        cli('sync')
        if os.getenv('FRBW_TEST_SECRETSPEC'):
            return provider_test(url, home, vault, cli, env)
        cli('stop-agent')
        cache = next(Path(home).rglob('*:' + EMAIL + '.json'))
        db = json.loads(cache.read_text())
        db['access_token'] = 'expired'
        cache.write_text(json.dumps(db))
        cli('sync')
        assert json.loads(cache.read_text())['access_token'] != 'expired'
        cli('add', 'test', 'user', data='first\n\nnotes\n')
        assert cli('get', 'test') == 'first'
        cli('edit', 'test', data='second\n\nupdated\n')
        generated = cli('generate', '20', 'generated')
        cli('stop-agent')
        cli('sync')
        assert cli('get', 'generated') == generated and len(generated) == 20
        assert cli('get', 'test') == 'second'
        assert 'first' in cli('history', 'test')
        cli('edit', 'test', fails=True)
        cli('sync')
        assert cli('get', 'test') == 'second'
        keyed_item(url, home, vault, cli, env)
        mixed_vault(url, home, vault, cli)
        cli('rm', 'test')
        cli('rm', 'generated')
        assert not cli('ls')
        print('Vaultwarden round trip passed')
    finally:
        cli('stop-agent')


if __name__ == '__main__':
    container = subprocess.check_output(['docker', 'run', '--rm', '-d', '--tmpfs', '/data',
                                         '-p', '127.0.0.1::80', IMAGE], text=True).strip()
    try:
        host = subprocess.check_output(['docker', 'port', container, '80/tcp'], text=True).strip()
        url = 'http://' + host
        for _ in range(60):
            try:
                urllib.request.urlopen(url + '/alive', timeout=1).close()
                break
            except OSError:
                time.sleep(0.5)
        vault = register(url)
        with tempfile.TemporaryDirectory(dir='/tmp') as home:
            test(url, home, vault)
    finally:
        subprocess.run(['docker', 'rm', '-f', container], check=True)
