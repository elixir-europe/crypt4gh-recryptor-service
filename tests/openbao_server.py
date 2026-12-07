"""Run a disposable, TLS-verified OpenBao server with persistent storage for integration tests.

The server is a Docker container from a pinned image (OpenBaoContainer), or a local `bao`
binary (OpenBaoProcess) when C4GH_TEST_OPENBAO_BIN names one. Both use Raft storage that a
restart keeps. Tests provision the server as an operator would: a
KV v2 mount, a least-privilege service policy, a service token and the Keycloak client secret.
The root token stays with the test, which uses it only to provision, inspect and damage records.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import time
from typing import Any, Callable

import httpx

from local_services import (docker_image_digest,
                            environment_setting,
                            free_port,
                            PrerequisiteError,
                            report_once)
from tls_certificates import TlsMaterial

BINARY_ENVIRONMENT = 'C4GH_TEST_OPENBAO_BIN'
IMAGE_ENVIRONMENT = 'C4GH_TEST_OPENBAO_IMAGE'
# The same OpenBao version as the binary used to qualify this release.
DEFAULT_IMAGE = 'quay.io/openbao/openbao:2.7.3'
MOUNT = 'recryptor-test'
PATH_PREFIX = 'deployment-a'
SERVICE_POLICY_NAME = 'crypt4gh-recryptor-compute'
SERVICE_POLICY = f"""
path "{MOUNT}/data/{PATH_PREFIX}/claims/*" {{
  capabilities = ["create", "read", "update"]
}}
path "{MOUNT}/metadata/{PATH_PREFIX}/claims/*" {{
  capabilities = ["read"]
}}
path "{MOUNT}/data/{PATH_PREFIX}/keycloak" {{
  capabilities = ["read"]
}}
path "{MOUNT}/data/{PATH_PREFIX}/passphrase-check" {{
  capabilities = ["create", "read"]
}}
path "{MOUNT}/metadata/{PATH_PREFIX}/passphrase-check" {{
  capabilities = ["read"]
}}
"""
STARTUP_TIMEOUT_SECS = 60
DOCKER_TIMEOUT_SECS = 180
CONTAINER_DIR = '/openbao-test'
CONTAINER_API_PORT = 8200


class OpenBaoTestError(PrerequisiteError):
    """The test OpenBao server is misconfigured or could not run."""


def configured_openbao(directory: Path, tls: TlsMaterial) -> 'OpenBaoServer':
    """Return the binary that C4GH_TEST_OPENBAO_BIN names, or else a container.

    The container uses the image that C4GH_TEST_OPENBAO_IMAGE names, or else the pinned image.
    Empty settings and both settings together are refused rather than guessed.
    """
    binary, image = environment_setting(BINARY_ENVIRONMENT), environment_setting(IMAGE_ENVIRONMENT)
    if binary and image:
        raise OpenBaoTestError(f'Set only one of {BINARY_ENVIRONMENT} and {IMAGE_ENVIRONMENT}')
    if binary:
        return OpenBaoProcess(Path(binary), directory, tls)
    return OpenBaoContainer(image or DEFAULT_IMAGE, directory, tls)


@contextmanager
def running_openbao(directory: Path, tls: TlsMaterial) -> Iterator['OpenBaoServer']:
    """Start the selected server, report its version and source, and remove it afterwards.

    A cleanup failure after an earlier failure is reported without hiding that failure.
    """
    server = configured_openbao(directory, tls)
    try:
        server.start()
        report_once(server.describe())
        yield server
    finally:
        earlier_failure = sys.exc_info()[0] is not None
        try:
            server.close()
        except PrerequisiteError:
            if not earlier_failure:
                raise
            print('OpenBao cleanup failed; a container may remain', file=sys.stderr, flush=True)


def run_docker(*args: str) -> str:
    """Run one docker command; report failures without Docker's output, which can hold secrets."""
    try:
        result = subprocess.run(['docker', *args],
                                check=True,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                text=True,
                                timeout=DOCKER_TIMEOUT_SECS)
    except subprocess.CalledProcessError as error:
        raise OpenBaoTestError(
            f'docker {args[0]} failed (exit status {error.returncode})') from None
    except subprocess.TimeoutExpired:
        raise OpenBaoTestError(f'docker {args[0]} timed out') from None
    except OSError:
        raise OpenBaoTestError(f'docker {args[0]} could not start') from None
    return result.stdout.strip()


class OpenBaoServer:
    """The operator API of one disposable server. Subclasses run and stop the server.

    Start, stop and restart keep the same storage; close() also removes what start() created.
    """
    def __init__(self, directory: Path, tls: TlsMaterial) -> None:
        self.directory = directory
        self.tls = tls
        self.port = free_port()
        self.unseal_key = ''
        self.root_token = ''
        directory.mkdir(parents=True, exist_ok=True)

    def _launch(self) -> None:
        raise NotImplementedError

    def _halt(self) -> None:
        raise NotImplementedError

    def _running(self) -> bool:
        raise NotImplementedError

    def _source(self) -> str:
        raise NotImplementedError

    def close(self) -> None:
        self.stop()

    def describe(self) -> str:
        """Name the version that the running server reports and where it came from."""
        with self.client('') as client:
            version = client.get('/v1/sys/health').json().get('version', 'unknown')
        return f'OpenBao test server: version {version}, {self._source()}'

    @property
    def address(self) -> str:
        return f'https://127.0.0.1:{self.port}'

    def client(self, token: str | None = None) -> httpx.Client:
        headers = {'X-Vault-Token': token if token is not None else self.root_token}
        return httpx.Client(
            base_url=self.address,
            verify=ssl.create_default_context(cafile=str(self.tls.ca)),
            headers=headers,
            timeout=STARTUP_TIMEOUT_SECS,
            trust_env=False)

    def start(self) -> None:
        self._launch()
        with self.client('') as client:
            self._wait_until_listening(client)
            if not self.root_token:
                initialized = client.put(
                    '/v1/sys/init', json={
                        'secret_shares': 1, 'secret_threshold': 1
                    }).json()
                self.unseal_key, self.root_token = initialized['keys'][0], initialized['root_token']
            client.put('/v1/sys/unseal', json={'key': self.unseal_key}).raise_for_status()
            self._wait_until_active(client)

    def stop(self) -> None:
        self._halt()

    def restart(self) -> None:
        self.stop()
        self.start()

    def seal(self) -> None:
        with self.client() as client:
            client.put('/v1/sys/seal').raise_for_status()

    def provision(self, keycloak_client_secret: str) -> Path:
        """Provision the namespace and return the service token file."""
        with self.client() as client:
            client.post(
                f'/v1/sys/mounts/{MOUNT}', json={
                    'type': 'kv', 'options': {
                        'version': '2'
                    }
                }).raise_for_status()
            client.put(
                f'/v1/sys/policies/acl/{SERVICE_POLICY_NAME}', json={
                    'policy': SERVICE_POLICY
                }).raise_for_status()
            self._retry_while_mount_upgrades(
                lambda: self.write_secret('keycloak', {'client_secret': keycloak_client_secret}))
            token = client.post(
                '/v1/auth/token/create', json={
                    'policies': [SERVICE_POLICY_NAME], 'ttl': '1h'
                }).json()['auth']['client_token']
        token_file = self.directory / 'service-token'
        token_file.write_text(token + '\n')
        token_file.chmod(0o600)
        return token_file

    def write_secret(self, path: str, data: dict[str, Any]) -> httpx.Response:
        with self.client() as client:
            return client.post(f'/v1/{MOUNT}/data/{PATH_PREFIX}/{path}', json={'data': data})

    def read_record(self, path: str) -> dict[str, Any]:
        """Read the latest version as a test-only verifier, independently of the service."""
        with self.client() as client:
            response = client.get(f'/v1/{MOUNT}/data/{PATH_PREFIX}/{path}')
            response.raise_for_status()
            return response.json()['data']

    def list_records(self, path: str) -> list[str]:
        with self.client() as client:
            response = client.request('LIST', f'/v1/{MOUNT}/metadata/{PATH_PREFIX}/{path}')
            if response.status_code == 404:
                return []
            response.raise_for_status()
            return response.json()['data']['keys']

    def delete_latest_version(self, path: str) -> None:
        with self.client() as client:
            client.delete(f'/v1/{MOUNT}/data/{PATH_PREFIX}/{path}').raise_for_status()

    def destroy_versions(self, path: str, versions: list[int]) -> None:
        with self.client() as client:
            client.put(
                f'/v1/{MOUNT}/destroy/{PATH_PREFIX}/{path}', json={
                    'versions': versions
                }).raise_for_status()

    def delete_metadata(self, path: str) -> None:
        """Remove every version and the metadata of a record, as an operator could."""
        with self.client() as client:
            client.delete(f'/v1/{MOUNT}/metadata/{PATH_PREFIX}/{path}').raise_for_status()

    def _wait_until_listening(self, client: httpx.Client) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT_SECS
        while time.monotonic() < deadline:
            if not self._running():
                raise OpenBaoTestError('OpenBao exited')
            try:
                client.get('/v1/sys/health')
                return
            except httpx.TransportError:
                time.sleep(0.1)
        raise TimeoutError('OpenBao did not start listening')

    def _wait_until_active(self, client: httpx.Client) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT_SECS
        while client.get('/v1/sys/health').status_code != 200:
            if time.monotonic() > deadline:
                raise TimeoutError('OpenBao did not become active')
            time.sleep(0.1)

    @staticmethod
    def _retry_while_mount_upgrades(write: Any) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT_SECS
        while (response := write()).status_code != 200:
            if time.monotonic() > deadline:
                response.raise_for_status()
            time.sleep(0.1)


class OpenBaoProcess(OpenBaoServer):
    """OpenBao from a local `bao` binary, with Raft storage in the test directory."""
    def __init__(self, binary: Path, directory: Path, tls: TlsMaterial) -> None:
        super().__init__(directory, tls)
        self.binary = binary
        self.process: subprocess.Popen[bytes] | None = None
        (directory / 'raft').mkdir()
        self.config = directory / 'openbao.hcl'
        self.config.write_text(f"""
storage "raft" {{
  path = "{directory / "raft"}"
  node_id = "test-node"
}}
listener "tcp" {{
  address = "127.0.0.1:{self.port}"
  tls_cert_file = "{tls.server_certificate}"
  tls_key_file = "{tls.server_key}"
}}
api_addr = "https://127.0.0.1:{self.port}"
cluster_addr = "https://127.0.0.1:{free_port(self.port)}"
""")

    def _launch(self) -> None:
        with (self.directory / 'openbao.log').open('ab') as log:
            self.process = subprocess.Popen(
                [str(self.binary), 'server', '-config', str(self.config)],
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True)

    def _halt(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=30)
            self.process = None

    def _running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def _source(self) -> str:
        return f'binary {self.binary}'


class OpenBaoContainer(OpenBaoServer):
    """OpenBao in a Docker container that publishes its API on the loopback address only.

    The configuration, TLS files and Raft storage are copied into the container, so the test
    also works with a Docker daemon that cannot see the test directory. Stop and start reuse the
    container, so its storage survives a restart; close() removes it. The container runs as
    root so that it can read the copied, root-owned files.
    """
    def __init__(self,
                 image: str,
                 directory: Path,
                 tls: TlsMaterial,
                 docker: Callable[..., str] = run_docker) -> None:
        super().__init__(directory, tls)
        self.image = image
        self.name = f'recryptor-openbao-{secrets.token_hex(8)}'
        self._docker = docker
        self._created = False
        self._started = False

    def _launch(self) -> None:
        if not self._created:
            staged = self._stage_files()
            self._create()
            self._created = True
            self._docker('cp', str(staged), f'{self.name}:{CONTAINER_DIR}')
        self._started = True
        self._docker('start', self.name)

    def _create(self) -> None:
        try:
            self._docker('create',
                         '--name',
                         self.name,
                         '--user',
                         '0:0',
                         '--publish',
                         f'127.0.0.1:{self.port}:{CONTAINER_API_PORT}',
                         '--entrypoint',
                         'bao',
                         self.image,
                         'server',
                         f'-config={CONTAINER_DIR}/openbao.hcl')
        except OpenBaoTestError as error:
            raise OpenBaoTestError(
                f'{error}; Docker may be unavailable or unable to get the image: install or '
                f'start Docker, or set {BINARY_ENVIRONMENT} to a local OpenBao binary') from None

    def _halt(self) -> None:
        if self._started:
            self._started = False
            self._docker('stop', '--time', '30', self.name)

    def _running(self) -> bool:
        return self._docker('inspect', '--format', '{{.State.Running}}', self.name) == 'true'

    def _source(self) -> str:
        return f'container {self.image} ({docker_image_digest(self.image)})'

    def close(self) -> None:
        if self._created:
            self._created = self._started = False
            self._docker('rm', '--force', '--volumes', self.name)

    def _stage_files(self) -> Path:
        staged = self.directory / 'container'
        (staged / 'raft').mkdir(parents=True)
        shutil.copyfile(self.tls.server_certificate, staged / 'server.pem')
        key = staged / 'server-key.pem'
        key.touch(mode=0o600)
        key.write_bytes(self.tls.server_key.read_bytes())
        (staged / 'openbao.hcl').write_text(f"""
storage "raft" {{
  path = "{CONTAINER_DIR}/raft"
  node_id = "test-node"
}}
listener "tcp" {{
  address = "0.0.0.0:{CONTAINER_API_PORT}"
  tls_cert_file = "{CONTAINER_DIR}/server.pem"
  tls_key_file = "{CONTAINER_DIR}/server-key.pem"
}}
api_addr = "https://127.0.0.1:{self.port}"
cluster_addr = "https://127.0.0.1:{CONTAINER_API_PORT + 1}"
disable_mlock = true
""")
        return staged
