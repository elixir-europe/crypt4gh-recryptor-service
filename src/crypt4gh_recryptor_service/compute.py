import asyncio
from pathlib import Path
from typing import Annotated

from crypt4gh_recryptor_service.app import common_info
from crypt4gh_recryptor_service.claim_registry import (canonical_public_key,
                                                       claim,
                                                       ClaimConflict,
                                                       RegistryUnavailable)
from crypt4gh_recryptor_service.compute_auth import IntrospectionClaims, require_compute_token
from crypt4gh_recryptor_service.config import ComputeSettings, get_compute_settings
from crypt4gh_recryptor_service.crypt import (crypt4gh_generate_keypair,
                                              crypt4gh_recrypt_header,
                                              decode_header_payload,
                                              encode_header_payload)
from crypt4gh_recryptor_service.models import (ComputeKeyInfoParams,
                                               ComputeKeyInfoResponse,
                                               ComputeRecryptHeaderToJobKeyParams,
                                               ComputeRecryptHeaderToJobKeyResponse,
                                               ComputeRecryptHeaderToUserKeyParams,
                                               ComputeRecryptHeaderToUserKeyResponse)
from crypt4gh_recryptor_service.passphrase import get_private_key_passphrase
from crypt4gh_recryptor_service.storage import (ComputeKeypairFiles,
                                                ComputeKeyPairIndexFile,
                                                HashedStrFile,
                                                timestamp_is_expired_or_near_expiry)
from crypt4gh_recryptor_service.util import request_staging_dir
from fastapi import APIRouter, Depends, HTTPException

_compute_key_lock = asyncio.Lock()
public_router = APIRouter()
internal_router = APIRouter()


@public_router.get('/info')
async def info(settings: Annotated[ComputeSettings, Depends(get_compute_settings)]) -> dict:
    return common_info(settings)


@public_router.post('/get_compute_key_info')
async def get_compute_key_info(
    params: ComputeKeyInfoParams,
    settings: Annotated[ComputeSettings, Depends(get_compute_settings)],
    identity: Annotated[IntrospectionClaims, Depends(require_compute_token)],
    passphrase: Annotated[str | None, Depends(get_private_key_passphrase)],
) -> ComputeKeyInfoResponse:
    try:
        public_key = canonical_public_key(params.user_public_key)
    except ValueError:
        raise HTTPException(status_code=400, detail='Invalid Crypt4GH public key') from None
    try:
        await asyncio.to_thread(claim,
                                settings.compute_keys_dir,
                                public_key,
                                identity.iss,
                                identity.sub)
    except ClaimConflict:
        raise HTTPException(status_code=409, detail={'code': 'key_claim_conflict'}) from None
    except RegistryUnavailable:
        raise HTTPException(status_code=503, detail='Claim registry unavailable') from None
    async with _compute_key_lock:
        user_public_key_file = HashedStrFile(
            settings.user_keys_dir, public_key, write_to_storage=True)
        key_id_dir = ComputeKeypairFiles.lookup_last_exp_key_id_dir_or_create_new(
            settings,
            user_public_key_file.path.name,
        )
        compute_keypair = ComputeKeypairFiles(key_id_dir)

        existing_key_files: int = sum(1 for f in (compute_keypair.private_key_file,
                                                  compute_keypair.public_key_file)
                                      if f.path.exists())

        if existing_key_files == 0:
            await crypt4gh_generate_keypair(
                compute_keypair.private_key_file.path,
                compute_keypair.public_key_file.path,
                passphrase,
                settings.private_key_comment,
                verbose=settings.dev_mode)
        elif existing_key_files == 1:
            # TODO: Fix special case when key expires in between the checks of the public and
            #       private keys. Suggestion: allow a couple of retries.
            raise HTTPException(status_code=500, detail='Compute keypair is incomplete')
        else:
            assert existing_key_files == 2

        compute_keypair.read_from_storage()

        ComputeKeyPairIndexFile(settings, compute_keypair, write_to_storage=True)

        return ComputeKeyInfoResponse(  # type: ignore
            compute_public_key=compute_keypair.public_key_file.content,  # type: ignore
            compute_keypair_id=compute_keypair.key_id,  # type: ignore
            compute_keypair_expiration_date=compute_keypair.expiration_date,  # type: ignore
        )


def _lookup_compute_keypair_by_id_or_raise(
    settings: ComputeSettings,
    key_id: str,
) -> ComputeKeypairFiles:
    keypair = ComputeKeyPairIndexFile.lookup_compute_keypair_by_id(settings, key_id)
    if keypair is None:
        raise HTTPException(status_code=404, detail='Unknown crypt4gh_compute_keypair_id')
    if timestamp_is_expired_or_near_expiry(settings, keypair.expiration_date):
        raise HTTPException(status_code=410, detail='Expired crypt4gh_compute_keypair_id')
    return keypair


async def _recrypt(settings: ComputeSettings,
                   compute_keypair: ComputeKeypairFiles,
                   header: bytes,
                   encryption_key_path: Path,
                   passphrase: str | None) -> str:
    """Recrypt the header from the compute key to the encryption key; return it as base64."""
    out_header = await crypt4gh_recrypt_header(
        header,
        compute_keypair.private_key_file.path,
        encryption_key_path,
        decryption_passphrase=passphrase,
        verbose=settings.dev_mode)
    return encode_header_payload(out_header)


@internal_router.post('/recrypt_header_to_job_key')
async def recrypt_header_to_job_key(
    params: ComputeRecryptHeaderToJobKeyParams,
    settings: Annotated[ComputeSettings, Depends(get_compute_settings)],
    passphrase: Annotated[str | None, Depends(get_private_key_passphrase)],
) -> ComputeRecryptHeaderToJobKeyResponse:
    compute_keypair = _lookup_compute_keypair_by_id_or_raise(settings, params.compute_keypair_id)
    in_header = decode_header_payload(params.header)
    with request_staging_dir(settings.headers_dir) as directory:
        job_public_key_file = HashedStrFile(directory, params.job_public_key, write_to_storage=True)
        out_header = await _recrypt(settings,
                                    compute_keypair,
                                    in_header,
                                    job_public_key_file.path,
                                    passphrase)

    return ComputeRecryptHeaderToJobKeyResponse(  # type: ignore
        header=out_header,  # type: ignore
        compute_public_key=compute_keypair.public_key_file.path.read_text(),  # type: ignore
        compute_keypair_id=compute_keypair.key_id,  # type: ignore
        compute_keypair_expiration_date=compute_keypair.expiration_date,  # type: ignore
    )


@internal_router.post('/recrypt_header_to_user_key')
async def recrypt_header_to_user_key(
    params: ComputeRecryptHeaderToUserKeyParams,
    settings: Annotated[ComputeSettings, Depends(get_compute_settings)],
    passphrase: Annotated[str | None, Depends(get_private_key_passphrase)],
) -> ComputeRecryptHeaderToUserKeyResponse:
    compute_keypair = _lookup_compute_keypair_by_id_or_raise(settings, params.compute_keypair_id)
    user_public_key_path = settings.user_keys_dir.joinpath(compute_keypair.user_hash)
    out_header = await _recrypt(settings,
                                compute_keypair,
                                decode_header_payload(params.header),
                                user_public_key_path,
                                passphrase)

    return ComputeRecryptHeaderToUserKeyResponse(
        header=out_header,  # type: ignore
        compute_keypair_id=compute_keypair.key_id,  # type: ignore
        compute_keypair_expiration_date=compute_keypair.expiration_date,  # type: ignore
    )
