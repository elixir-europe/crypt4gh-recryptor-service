"""Run Crypt4GH operations in a short-lived process with private stdin and stdout pipes.

The header, the passphrase and key text arrive on stdin as the JSON form of the operation's
input dataclass. The recrypted header or a generated key pair leaves on stdout. None of them
travels through files, arguments or the environment. Only the paths of user key files are
arguments.

This is an internal interface: the service process and this process are the same package, and
they share the input dataclasses, so that each field is defined once.
"""

import argparse
import base64
from collections.abc import Callable, Iterator
import contextlib
from dataclasses import asdict, dataclass, field
import io
import json
import sys
from typing import ClassVar

import crypt4gh.header
import crypt4gh.keys
from crypt4gh.keys import c4gh, ssh
from crypt4gh_recryptor.operations import do_generate_keypair, do_recrypt_stream
from crypt4gh_recryptor_service.key_text import KeypairMaterial, pem_lines, to_pem
from crypt4gh_recryptor_service.keypair_status import KeypairStatus
from nacl.public import PrivateKey

# The runner keeps the exit statuses of crypt4gh_recryptor.operations.do_recrypt_header, so
# callers keep the same contract. KEYPAIR_MISMATCH is the runner's own: a stored compute
# private key that does not belong to its stored public key.
DECRYPTION_KEY_UNUSABLE = 1
ENCRYPTION_KEY_UNUSABLE = 2
HEADER_UNREADABLE = 3
KEYPAIR_MISMATCH = 5

KEY_LENGTH = 32

# Inputs. The header is base64 text, because JSON cannot hold bytes.


@dataclass(frozen=True)
class RunnerInput:
    operation: ClassVar[str]
    passphrase: str | None = field(repr=False)

    def to_json(self) -> bytes:
        return json.dumps(asdict(self)).encode()


@dataclass(frozen=True)
class GenerateKeypairInput(RunnerInput):
    """Writes a new key pair to the --private-key and --public-key files."""
    operation = 'generate-keypair'


@dataclass(frozen=True)
class GenerateKeypairMaterialInput(RunnerInput):
    """Gives a new key pair as KeypairMaterial JSON on stdout."""
    operation = 'generate-keypair-material'
    comment: str


@dataclass(frozen=True)
class InspectKeypairInput(RunnerInput):
    """Inspects the --private-key and --public-key files; the exit status is a KeypairStatus."""
    operation = 'inspect-keypair'


@dataclass(frozen=True)
class InspectKeyMaterialInput(RunnerInput):
    """Inspects key text; the exit status is a KeypairStatus."""
    operation = 'inspect-key-material'
    private_key: str = field(repr=False)
    public_key: str


@dataclass(frozen=True)
class RecryptInput(RunnerInput):
    """Recrypts with the --decryption-key file for the encryption public key text."""
    operation = 'recrypt'
    header: str = field(repr=False)
    encryption_key: str


@dataclass(frozen=True)
class RecryptWithKeyMaterialInput(RunnerInput):
    """Recrypts with a compute key pair given as key text."""
    operation = 'recrypt-with-key-material'
    header: str = field(repr=False)
    private_key: str = field(repr=False)
    public_key: str
    encryption_key: str


_INPUTS: dict[str, type[RunnerInput]] = {
    kind.operation: kind for kind in (GenerateKeypairInput,
                                      GenerateKeypairMaterialInput,
                                      InspectKeypairInput,
                                      InspectKeyMaterialInput,
                                      RecryptInput,
                                      RecryptWithKeyMaterialInput)
}


class OperationFailed(Exception):
    def __init__(self, exit_status: int):
        super().__init__(exit_status)
        self.exit_status = exit_status


@contextlib.contextmanager
def _fails_with(exit_status: int) -> Iterator[None]:
    try:
        yield
    # The library exits with status 2 when an OpenSSH key does not unlock. Catch the exit, so
    # that the runner's status names the input that failed.
    except (Exception, SystemExit):
        raise OperationFailed(exit_status) from None


# Operations


def generate_keypair_material(passphrase: str | None, comment: str) -> KeypairMaterial:
    key = PrivateKey.generate()
    encoded = c4gh.encode_private_key(key,
                                      passphrase.encode() if passphrase else None,
                                      comment.encode() if comment else None)
    return KeypairMaterial(
        public_key=to_pem('PUBLIC', bytes(key.public_key)), private_key=to_pem('PRIVATE', encoded))


def recrypt_header(header: bytes,
                   decryption_key_path: str,
                   encryption_key: str,
                   passphrase: str | None) -> bytes:
    with _fails_with(DECRYPTION_KEY_UNUSABLE):
        decryption_key = crypt4gh.keys.get_private_key(decryption_key_path, lambda: passphrase)
    return _recrypt(header, decryption_key, encryption_key)


def recrypt_with_key_material(header: bytes,
                              private_key: str,
                              public_key: str,
                              encryption_key: str,
                              passphrase: str | None) -> bytes:
    with _fails_with(DECRYPTION_KEY_UNUSABLE):
        decryption_key = _private_key(private_key, lambda: passphrase)
        expected_public_key = _public_key(public_key)
    if bytes(PrivateKey(decryption_key).public_key) != expected_public_key:
        raise OperationFailed(KEYPAIR_MISMATCH)
    return _recrypt(header, decryption_key, encryption_key)


def _recrypt(header: bytes, decryption_key: bytes, encryption_key: str) -> bytes:
    """The recryption core: decrypt the header packets and encrypt them for encryption_key."""
    with _fails_with(ENCRYPTION_KEY_UNUSABLE):
        encryption_public_key = _public_key(encryption_key)
    with _fails_with(HEADER_UNREADABLE):
        packets = do_recrypt_stream(
            io.BytesIO(header), [(0, decryption_key, None)],
            [(0, decryption_key, encryption_public_key)])
        return crypt4gh.header.serialize(packets)


def _header(encoded: str) -> bytes:
    with _fails_with(HEADER_UNREADABLE):
        return base64.b64decode(encoded, validate=True)


def inspect_keypair(private_key: str, public_key: str, passphrase: str | None) -> KeypairStatus:
    """Inspect a key pair in files."""
    return _inspect(lambda: crypt4gh.keys.get_public_key(public_key),
                    lambda unlock: crypt4gh.keys.get_private_key(private_key, unlock),
                    passphrase)


def inspect_key_material(private_key: str, public_key: str,
                         passphrase: str | None) -> KeypairStatus:
    """Inspect a key pair given as Crypt4GH key text."""
    return _inspect(lambda: _public_key(public_key),
                    lambda unlock: _private_key(private_key, unlock),
                    passphrase)


class _PassphraseRequired(Exception):
    pass


def _inspect(load_public: Callable[[], bytes],
             load_private: Callable[[Callable[[], str]], bytes],
             passphrase: str | None) -> KeypairStatus:
    passphrase_used = False

    def provide_passphrase() -> str:
        # The library calls this only for an encrypted private key.
        nonlocal passphrase_used
        if not passphrase:
            raise _PassphraseRequired
        passphrase_used = True
        return passphrase

    try:
        public_bytes = load_public()
        private_bytes = load_private(provide_passphrase)
        if len(public_bytes) != KEY_LENGTH or len(private_bytes) != KEY_LENGTH:
            return KeypairStatus.UNUSABLE
        derived_public_bytes = bytes(PrivateKey(private_bytes).public_key)
    except _PassphraseRequired:
        return KeypairStatus.PASSPHRASE_REQUIRED
    except (Exception, SystemExit):
        # After the passphrase is used, a failure cannot tell a wrong passphrase from a
        # damaged encrypted key. The library raises or exits, depending on the key format.
        if passphrase_used:
            return KeypairStatus.COULD_NOT_UNLOCK
        return KeypairStatus.UNUSABLE

    if derived_public_bytes != public_bytes:
        return KeypairStatus.MISMATCHED
    if passphrase_used:
        return KeypairStatus.UNLOCKED_MATCHING
    return KeypairStatus.UNENCRYPTED_MATCHING


# Key text


def _private_key(text: str, unlock: Callable[[], str | None]) -> bytes:
    """Read a Crypt4GH private key; the library calls unlock only for an encrypted key."""
    stream = io.BytesIO(base64.b64decode(''.join(pem_lines(text)[1:-1]), validate=True))
    if stream.read(len(c4gh.MAGIC_WORD)) != c4gh.MAGIC_WORD:
        raise ValueError('Not a Crypt4GH private key')
    return c4gh.parse_private_key(stream, unlock)


def _public_key(text: str) -> bytes:
    """Read a Crypt4GH or OpenSSH ed25519 public key, as crypt4gh.keys.get_public_key does."""
    lines = pem_lines(text)
    if lines and 'CRYPT4GH' in lines[0]:
        return base64.b64decode(''.join(lines[1:-1]), validate=True)
    if lines and lines[0].startswith('ssh-'):
        return ssh.get_public_key(lines[0].encode())
    raise ValueError('Unsupported public key format')


# The process


def _run(args: argparse.Namespace, given: RunnerInput) -> bytes | KeypairStatus:
    """The operation's result for stdout, or an inspection's status for the exit status."""
    match given:
        case GenerateKeypairInput():
            exit_status = do_generate_keypair(args.private_key,
                                              args.public_key,
                                              given.passphrase,
                                              args.comment)
            if exit_status:
                raise OperationFailed(exit_status)
            return b''
        case GenerateKeypairMaterialInput():
            material = generate_keypair_material(given.passphrase, given.comment)
            return json.dumps(asdict(material)).encode()
        case InspectKeypairInput():
            return inspect_keypair(args.private_key, args.public_key, given.passphrase)
        case InspectKeyMaterialInput():
            return inspect_key_material(given.private_key, given.public_key, given.passphrase)
        case RecryptInput():
            return recrypt_header(
                _header(given.header), args.decryption_key, given.encryption_key, given.passphrase)
        case RecryptWithKeyMaterialInput():
            return recrypt_with_key_material(
                _header(given.header),
                given.private_key,
                given.public_key,
                given.encryption_key,
                given.passphrase)
    raise ValueError(f'Unknown runner input {type(given).__name__}')


def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='operation', required=True)
    generate = commands.add_parser(GenerateKeypairInput.operation)
    generate.add_argument('--private-key', required=True)
    generate.add_argument('--public-key', required=True)
    generate.add_argument('--comment', default='')
    recrypt = commands.add_parser(RecryptInput.operation)
    recrypt.add_argument('--decryption-key', required=True)
    inspect = commands.add_parser(InspectKeypairInput.operation)
    inspect.add_argument('--private-key', required=True)
    inspect.add_argument('--public-key', required=True)
    for operation in (GenerateKeypairMaterialInput.operation,
                      InspectKeyMaterialInput.operation,
                      RecryptWithKeyMaterialInput.operation):
        commands.add_parser(operation)
    return parser.parse_args()


def main() -> int:
    args = _parse_arguments()
    given = _INPUTS[args.operation](**json.load(sys.stdin))
    result_pipe = sys.stdout.buffer
    # Library messages go to stderr, so stdout carries only the operation's result.
    with contextlib.redirect_stdout(sys.stderr):
        try:
            result = _run(args, given)
        except OperationFailed as failure:
            return failure.exit_status
    # Every inspection result is a nonzero exit status, so stdout stays empty for them.
    if isinstance(result, KeypairStatus):
        return result
    result_pipe.write(result)
    return 0


if __name__ == '__main__':
    sys.exit(main())
