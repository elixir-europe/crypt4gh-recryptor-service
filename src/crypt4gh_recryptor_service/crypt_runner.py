"""Run Crypt4GH operations in a short-lived process with private stdin and stdout pipes.

The header and the passphrase arrive as JSON on stdin; the recrypted header leaves as raw bytes on
stdout. Neither travels through files, arguments or the environment.
"""

import argparse
import base64
import contextlib
import io
import json
import sys

import crypt4gh.header
import crypt4gh.keys
from crypt4gh_recryptor.operations import do_generate_keypair, do_recrypt_stream

# The exit statuses of crypt4gh_recryptor.operations.do_recrypt_header.
UNUSABLE_DECRYPTION_KEY = 1
UNUSABLE_ENCRYPTION_KEY = 2
UNUSABLE_HEADER = 3


class UnusableInput(Exception):
    def __init__(self, exit_status: int):
        super().__init__(exit_status)
        self.exit_status = exit_status


def recrypt_header(header: bytes,
                   decryption_key_path: str,
                   encryption_key_path: str,
                   passphrase: str | None) -> bytes:
    try:
        decryption_key = crypt4gh.keys.get_private_key(decryption_key_path, lambda: passphrase)
    except Exception:
        raise UnusableInput(UNUSABLE_DECRYPTION_KEY) from None
    try:
        encryption_key = crypt4gh.keys.get_public_key(encryption_key_path)
    except Exception:
        raise UnusableInput(UNUSABLE_ENCRYPTION_KEY) from None
    try:
        packets = do_recrypt_stream(
            io.BytesIO(header), [(0, decryption_key, None)], [(0, decryption_key, encryption_key)])
        return crypt4gh.header.serialize(packets)
    except Exception:
        raise UnusableInput(UNUSABLE_HEADER) from None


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
    return parser.parse_args()


def main() -> int:
    args = _parse_arguments()
    payload = json.load(sys.stdin)
    result_pipe = sys.stdout.buffer
    # Library messages go to stderr, so stdout carries only the recrypted header.
    with contextlib.redirect_stdout(sys.stderr):
        if args.operation == 'generate-keypair':
            return do_generate_keypair(args.private_key,
                                       args.public_key,
                                       payload['passphrase'],
                                       args.comment)
        try:
            recrypted = recrypt_header(
                base64.b64decode(payload['header']),
                args.decryption_key,
                args.encryption_key,
                payload['passphrase'])
        except UnusableInput as error:
            return error.exit_status
    result_pipe.write(recrypted)
    return 0


if __name__ == '__main__':
    sys.exit(main())
