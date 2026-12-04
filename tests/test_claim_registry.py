"""Registry behavior on real temporary files; child processes share the stable lock."""

import base64
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import time

from crypt4gh_recryptor_service.claim_registry import (canonical_public_key,
                                                       claim,
                                                       ClaimConflict,
                                                       RegistryUnavailable)
from nacl.public import PrivateKey
import pytest

from crypt4gh_test_data import public_key_pem


def test_same_subject_from_another_issuer_conflicts(tmp_path: Path) -> None:
    key = canonical_public_key(public_key_pem(PrivateKey.generate()))
    claim(tmp_path, key, 'issuer-a', 'subject')
    with pytest.raises(ClaimConflict):
        claim(tmp_path, key, 'issuer-b', 'subject')


@pytest.mark.parametrize('content', ['', '{', '[]', '{"bad": ["issuer", "subject"]}'])
def test_existing_invalid_snapshot_is_never_overwritten(tmp_path: Path, content: str) -> None:
    registry = tmp_path / 'claim_registry.json'
    registry.write_text(content)
    key = canonical_public_key(public_key_pem(PrivateKey.generate()))
    with pytest.raises(RegistryUnavailable):
        claim(tmp_path, key, 'issuer', 'subject')
    assert registry.read_text() == content


def test_unreadable_snapshot_fails_closed(tmp_path: Path) -> None:
    registry = tmp_path / 'claim_registry.json'
    registry.write_text('{}')
    registry.chmod(0)
    key = canonical_public_key(public_key_pem(PrivateKey.generate()))
    try:
        with pytest.raises(RegistryUnavailable):
            claim(tmp_path, key, 'issuer', 'subject')
    finally:
        registry.chmod(0o600)
    assert registry.read_text() == '{}'


@pytest.mark.parametrize('material', [bytes(32), b'\x01' + bytes(31)])
def test_snapshot_with_unusable_key_fails_closed_without_changes(tmp_path: Path,
                                                                 material: bytes) -> None:
    invalid = ('-----BEGIN CRYPT4GH PUBLIC KEY-----\n' + base64.b64encode(material).decode('ascii')
               + '\n-----END CRYPT4GH PUBLIC KEY-----\n')
    existing = public_key_pem(PrivateKey.generate())
    registry = tmp_path / 'claim_registry.json'
    original = json.dumps({existing: ['issuer', 'owner'], invalid: ['issuer', 'other']})
    registry.write_text(original)
    requested = public_key_pem(PrivateKey.generate())

    with pytest.raises(RegistryUnavailable):
        claim(tmp_path, requested, 'issuer', 'caller')
    assert registry.read_text() == original


def test_dangling_registry_link_is_not_treated_as_a_missing_registry(tmp_path: Path) -> None:
    registry = tmp_path / 'claim_registry.json'
    registry.symlink_to(tmp_path / 'missing-target')
    key = canonical_public_key(public_key_pem(PrivateKey.generate()))
    with pytest.raises(RegistryUnavailable):
        claim(tmp_path, key, 'issuer', 'subject')
    assert registry.is_symlink()


def test_loss_of_registry_allows_a_new_first_claim(tmp_path: Path) -> None:
    key = canonical_public_key(public_key_pem(PrivateKey.generate()))
    claim(tmp_path, key, 'issuer', 'first')
    (tmp_path / 'claim_registry.json').unlink()
    claim(tmp_path, key, 'issuer', 'second')
    with pytest.raises(ClaimConflict):
        claim(tmp_path, key, 'issuer', 'first')


def test_whitespace_variants_canonicalize_to_one_key() -> None:
    key = public_key_pem(PrivateKey.generate())
    variant = '\n' + '\r\n'.join('  ' + line + '  ' for line in key.splitlines()) + '\n'
    assert canonical_public_key(variant) == key


@pytest.mark.parametrize('same_key', [True, False])
def test_two_processes_serialize_overlapping_claims(tmp_path: Path, same_key: bool) -> None:
    keys = [public_key_pem(PrivateKey.generate()) for _ in range(2)]
    if same_key:
        keys[1] = keys[0]
    lock_path = tmp_path / 'claim_registry.lock'
    marker_paths = [tmp_path / 'ready-0', tmp_path / 'ready-1']
    script = """
import fcntl, pathlib, sys
from crypt4gh_recryptor_service.claim_registry import claim, ClaimConflict
real_flock = fcntl.flock
def ready_then_lock(fd, operation):
    pathlib.Path(sys.argv[2]).touch()
    return real_flock(fd, operation)
fcntl.flock = ready_then_lock
try:
    claim(pathlib.Path(sys.argv[1]), sys.argv[3], 'issuer', sys.argv[4])
except ClaimConflict:
    sys.exit(3)
"""
    processes = []
    with lock_path.open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            for index in range(2):
                processes.append(
                    subprocess.Popen(
                        [
                            sys.executable,
                            '-c',
                            script,
                            str(tmp_path),
                            str(marker_paths[index]),
                            keys[index],
                            f'user-{index}'
                        ],
                        stdout=subprocess.PIPE,  # noqa: E126
                        stderr=subprocess.PIPE))
            deadline = time.monotonic() + 10
            while not all(path.exists() for path in marker_paths) and time.monotonic() < deadline:
                if any(process.poll() is not None for process in processes):
                    pytest.fail('claim process exited before attempting the lock')
                time.sleep(0.01)
            assert all(path.exists() for path in marker_paths)
            fcntl.flock(lock, fcntl.LOCK_UN)
            results = []
            for process in processes:
                _, error = process.communicate(timeout=10)
                results.append(process.returncode)
                assert process.returncode in (0, 3), error.decode()
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
    if same_key:
        assert sorted(results) == [0, 3]
        winner = results.index(0)
        claim(tmp_path, keys[0], 'issuer', f'user-{winner}')
        with pytest.raises(ClaimConflict):
            claim(tmp_path, keys[0], 'issuer', f'user-{1 - winner}')
    else:
        assert results == [0, 0]
        for index, key in enumerate(keys):
            claim(tmp_path, key, 'issuer', f'user-{index}')
            with pytest.raises(ClaimConflict):
                claim(tmp_path, key, 'issuer', f'user-{1 - index}')
