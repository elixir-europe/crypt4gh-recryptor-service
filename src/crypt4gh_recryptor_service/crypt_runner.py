"""Run Crypt4GH operations in a short-lived process with private stdin and stdout pipes.

The header and the passphrase arrive as JSON on stdin; the recrypted header leaves as raw bytes on
stdout. Neither travels through files, arguments or the environment.
"""

import argparse
import base64
from collections.abc import Callable, Iterator
import contextlib
import io
import json
import sys
from typing import Any

import crypt4gh.header
import crypt4gh.keys
from crypt4gh_recryptor.operations import do_generate_keypair, do_recrypt_stream
from crypt4gh_recryptor_service.keypair_status import KeyPairStatus
from nacl.public import PrivateKey

# The runner keeps the exit statuses of crypt4gh_recryptor.operations.do_recrypt_header, so
# callers keep the same contract.
DECRYPTION_KEY_UNUSABLE = 1
ENCRYPTION_KEY_UNUSABLE = 2
HEADER_UNREADABLE = 3

KEY_LENGTH = 32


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


def recrypt_header(header: bytes,
                   decryption_key_path: str,
                   encryption_key_path: str,
                   passphrase: str | None) -> bytes:
    with _fails_with(DECRYPTION_KEY_UNUSABLE):
        decryption_key = crypt4gh.keys.get_private_key(decryption_key_path, lambda: passphrase)
    with _fails_with(ENCRYPTION_KEY_UNUSABLE):
        encryption_key = crypt4gh.keys.get_public_key(encryption_key_path)
    with _fails_with(HEADER_UNREADABLE):
        packets = do_recrypt_stream(
            io.BytesIO(header), [(0, decryption_key, None)], [(0, decryption_key, encryption_key)])
        recrypted = crypt4gh.header.serialize(packets)
    return recrypted


def _generate_keypair(args: argparse.Namespace, payload: dict[str, Any]) -> bytes:
    exit_status = do_generate_keypair(args.private_key,
                                      args.public_key,
                                      payload['passphrase'],
                                      args.comment)
    if exit_status:
        raise OperationFailed(exit_status)
    return b''


def _recrypt(args: argparse.Namespace, payload: dict[str, Any]) -> bytes:
    return recrypt_header(
        base64.b64decode(payload['header']),
        args.decryption_key,
        args.encryption_key,
        payload['passphrase'])


_OPERATIONS: dict[str, Callable[[argparse.Namespace, dict[str, Any]], bytes]] = {
    'generate-keypair': _generate_keypair,
    'recrypt': _recrypt,
}


class _PassphraseRequired(Exception):
    pass


def inspect_keypair(private_key: str, public_key: str, passphrase: str | None) -> KeyPairStatus:
    passphrase_used = False

    def provide_passphrase() -> str:
        # The library calls this only for an encrypted private key.
        nonlocal passphrase_used
        if not passphrase:
            raise _PassphraseRequired
        passphrase_used = True
        return passphrase

    try:
        public_bytes = crypt4gh.keys.get_public_key(public_key)
        private_bytes = crypt4gh.keys.get_private_key(private_key, provide_passphrase)
        if len(public_bytes) != KEY_LENGTH or len(private_bytes) != KEY_LENGTH:
            return KeyPairStatus.UNUSABLE
        derived_public_bytes = bytes(PrivateKey(private_bytes).public_key)
    except _PassphraseRequired:
        return KeyPairStatus.PASSPHRASE_REQUIRED
    except (Exception, SystemExit):
        # After the passphrase is used, a failure cannot tell a wrong passphrase from a
        # damaged encrypted key. The library raises or exits, depending on the key format.
        if passphrase_used:
            return KeyPairStatus.COULD_NOT_UNLOCK
        return KeyPairStatus.UNUSABLE

    if derived_public_bytes != public_bytes:
        return KeyPairStatus.MISMATCHED
    if passphrase_used:
        return KeyPairStatus.UNLOCKED_MATCHING
    return KeyPairStatus.UNENCRYPTED_MATCHING


def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='operation', required=True)
    generate = commands.add_parser('generate-keypair')
    generate.add_argument('--private-key', required=True)
    generate.add_argument('--public-key', required=True)
    generate.add_argument('--comment', default='')
    recrypt = commands.add_parser('recrypt')
    recrypt.add_argument('--decryption-key', required=True)
    recrypt.add_argument('--encryption-key', required=True)
    inspect = commands.add_parser('inspect-keypair')
    inspect.add_argument('--private-key', required=True)
    inspect.add_argument('--public-key', required=True)
    return parser.parse_args()


def main() -> int:
    args = _parse_arguments()
    payload = json.load(sys.stdin)
    result_pipe = sys.stdout.buffer
    # Library messages go to stderr, so stdout carries only the operation's result.
    with contextlib.redirect_stdout(sys.stderr):
        # Inspection gives its result only as the exit status, and every result is nonzero, so
        # it is not one of the operations in the table.
        if args.operation == 'inspect-keypair':
            return inspect_keypair(args.private_key, args.public_key, payload['passphrase'])
        try:
            result = _OPERATIONS[args.operation](args, payload)
        except OperationFailed as failure:
            return failure.exit_status
    result_pipe.write(result)
    return 0


if __name__ == '__main__':
    sys.exit(main())
