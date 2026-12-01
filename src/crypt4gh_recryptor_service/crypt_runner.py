"""Run Crypt4GH operations in a short-lived process with a private stdin pipe."""

import argparse
import json
import sys

from crypt4gh_recryptor.operations import do_generate_keypair, do_recrypt_header


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='operation', required=True)
    generate = commands.add_parser('generate-keypair')
    generate.add_argument('--private-key', required=True)
    generate.add_argument('--public-key', required=True)
    generate.add_argument('--comment', default='')
    recrypt = commands.add_parser('recrypt')
    recrypt.add_argument('--input', required=True)
    recrypt.add_argument('--output', required=True)
    recrypt.add_argument('--decryption-key', required=True)
    recrypt.add_argument('--encryption-key', required=True)
    args = parser.parse_args()
    passphrase = json.load(sys.stdin)['passphrase']
    if args.operation == 'generate-keypair':
        return do_generate_keypair(args.private_key, args.public_key, passphrase, args.comment)
    return do_recrypt_header(
        args.input,
        args.decryption_key, [args.encryption_key],
        args.output,
        decryption_passphrase=passphrase)


if __name__ == '__main__':
    sys.exit(main())
