"""Run the production compute listeners in a test thread, with a controlled Keycloak server.

The Keycloak server is a local HTTPS test double because the ordinary suite must not depend
on a running Keycloak instance.
"""

import base64
from collections.abc import Iterator
from contextlib import contextmanager
from email.message import Message
import json
import time
from urllib.parse import parse_qs, quote_plus

from crypt4gh_recryptor_service import compute_server
from crypt4gh_recryptor_service.config import ComputeSettings
import httpx
from nacl.public import PrivateKey
import uvicorn

from crypt4gh_test_data import public_key_pem
from local_services import HttpsTestServer, serving_in_thread, tls_client
from tls_certificates import TlsMaterial

ACCESS_TOKEN = 'synthetic-access-token'
AUTHORIZATION = {'Authorization': f'Bearer {ACCESS_TOKEN}'}
CLIENT_ID = 'test-compute-client'
CLIENT_SECRET = 'non-secret-test-client-secret'
PASSPHRASE = 'non-secret-test-passphrase'
ISSUER = 'https://realm.test'
AUDIENCE = 'compute-service'


class MockKeycloakTokenIntrospection(HttpsTestServer):
    """Local HTTPS introspection server that accepts only known tokens."""
    def __init__(self, tls: TlsMaterial) -> None:
        super().__init__(tls)
        self.calls = 0
        self.raw_payload: bytes | None = None
        self.claim_overrides: dict[str, object] = {}
        self.subjects: dict[str, str] = {ACCESS_TOKEN: 'user-a'}

    @property
    def url(self) -> str:
        return f'{self.base_url}/introspect'

    def handle_post(self, path: str, headers: Message, body: bytes) -> tuple[int, bytes]:
        form = parse_qs(body.decode())
        self.calls += 1
        encoded = f'{quote_plus(CLIENT_ID)}:{quote_plus(CLIENT_SECRET)}'
        expected_basic = base64.b64encode(encoded.encode()).decode()
        if path != '/introspect' or headers.get('Authorization') != f'Basic {expected_basic}':
            return 401, b''
        return 200, self.raw_payload or json.dumps({
            'active': form.get('token', [''])[0] in self.subjects,
            'iss': ISSUER,
            'aud': [AUDIENCE],
            'exp': int(time.time()) + 300,
            'sub': self.subjects.get(form.get('token', [''])[0]),
        } | self.claim_overrides).encode()


def keycloak_settings(keycloak: MockKeycloakTokenIntrospection, tls: TlsMaterial) -> dict[str, str]:
    return {
        'keycloak.introspection_url': keycloak.url,
        'keycloak.ca_path': str(tls.ca),
        'keycloak.issuer': ISSUER,
        'keycloak.audience': AUDIENCE,
        'keycloak.client_id': CLIENT_ID,
    }


@contextmanager
def serving_compute(settings: ComputeSettings, passphrase: str = PASSPHRASE) -> Iterator[None]:
    """Serve both production compute listeners, including their OpenBao startup."""
    servers: list[uvicorn.Server] = []

    async def serve() -> None:
        # The test settings name existing TLS files, so TLS setup does nothing.
        async with compute_server.compute_servers(settings, passphrase, lambda: None) as created:
            servers.extend(created)
            await compute_server.serve_until_either_stops(created)

    with serving_in_thread(
            serve(),
            servers,
            ready=lambda: bool(servers) and all(s.started for s in servers),
            description='compute listeners'):
        yield


def request_compute_key(tls: TlsMaterial,
                        public_url: str,
                        user_key: PrivateKey | str,
                        headers: dict[str, str] = AUTHORIZATION) -> httpx.Response:
    key = user_key if isinstance(user_key, str) else public_key_pem(user_key)
    with tls_client(tls) as client:
        return client.post(
            f'{public_url}/get_compute_key_info',
            headers=headers,
            json={'crypt4gh_user_public_key': key})
