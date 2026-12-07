from typing import Annotated

from crypt4gh_recryptor_service.app import service_info
from crypt4gh_recryptor_service.compute_auth import IntrospectionClaims, require_compute_token
from crypt4gh_recryptor_service.compute_store import (canonical_public_key,
                                                      Claimant,
                                                      ClaimConflict,
                                                      ComputeStore,
                                                      ComputeStoreUnavailable,
                                                      ExpiredComputeKey,
                                                      IssuedKey,
                                                      KeypairMaterial,
                                                      UnknownComputeKey)
from crypt4gh_recryptor_service.config import ComputeSettings, ServerMode
from crypt4gh_recryptor_service.crypt import (crypt4gh_generate_keypair_material,
                                              crypt4gh_recrypt_header_with_key_material,
                                              decode_header_payload,
                                              encode_header_payload)
from crypt4gh_recryptor_service.models import (ComputeKeyInfoParams,
                                               ComputeKeyInfoResponse,
                                               ComputeRecryptHeaderToJobKeyParams,
                                               ComputeRecryptHeaderToJobKeyResponse,
                                               ComputeRecryptHeaderToUserKeyParams,
                                               ComputeRecryptHeaderToUserKeyResponse,
                                               InfoResponse)
from crypt4gh_recryptor_service.passphrase import get_private_key_passphrase
from fastapi import APIRouter, Depends, HTTPException, Request

public_router = APIRouter()
internal_router = APIRouter()


def compute_store(request: Request) -> ComputeStore:
    return request.state.compute_store


async def generate_compute_keypair(settings: ComputeSettings, passphrase: str) -> KeypairMaterial:
    return await crypt4gh_generate_keypair_material(passphrase, settings.private_key_comment)


@public_router.get('/info')
async def info() -> InfoResponse:
    return service_info(ServerMode.COMPUTE)


@public_router.post('/get_compute_key_info')
async def get_compute_key_info(
    params: ComputeKeyInfoParams,
    store: Annotated[ComputeStore, Depends(compute_store)],
    identity: Annotated[IntrospectionClaims, Depends(require_compute_token)],
) -> ComputeKeyInfoResponse:
    try:
        public_key = canonical_public_key(params.user_public_key)
    except ValueError:
        raise HTTPException(status_code=400, detail='Invalid Crypt4GH public key') from None
    try:
        issued = await store.issue(public_key, Claimant(identity.iss, identity.sub))
    except ClaimConflict:
        raise HTTPException(status_code=409, detail={'code': 'key_claim_conflict'}) from None
    except ComputeStoreUnavailable:
        raise _store_unavailable() from None
    return ComputeKeyInfoResponse(  # type: ignore
        compute_public_key=issued.keypair.public_key,  # type: ignore
        compute_keypair_id=issued.key_id,  # type: ignore
        compute_keypair_expiration_date=issued.keypair.expiration,  # type: ignore
    )


@internal_router.post('/recrypt_header_to_job_key')
async def recrypt_header_to_job_key(
    params: ComputeRecryptHeaderToJobKeyParams,
    store: Annotated[ComputeStore, Depends(compute_store)],
    passphrase: Annotated[str | None, Depends(get_private_key_passphrase)],
) -> ComputeRecryptHeaderToJobKeyResponse:
    issued = await _resolve_or_raise(store, params.compute_keypair_id)
    header = await _recrypt(issued, params.header, params.job_public_key, passphrase)
    return ComputeRecryptHeaderToJobKeyResponse(  # type: ignore
        header=header,  # type: ignore
        compute_public_key=issued.keypair.public_key,  # type: ignore
        compute_keypair_id=issued.key_id,  # type: ignore
        compute_keypair_expiration_date=issued.keypair.expiration,  # type: ignore
    )


@internal_router.post('/recrypt_header_to_user_key')
async def recrypt_header_to_user_key(
    params: ComputeRecryptHeaderToUserKeyParams,
    store: Annotated[ComputeStore, Depends(compute_store)],
    passphrase: Annotated[str | None, Depends(get_private_key_passphrase)],
) -> ComputeRecryptHeaderToUserKeyResponse:
    issued = await _resolve_or_raise(store, params.compute_keypair_id)
    header = await _recrypt(issued, params.header, issued.user_public_key, passphrase)
    return ComputeRecryptHeaderToUserKeyResponse(
        header=header,  # type: ignore
        compute_keypair_id=issued.key_id,  # type: ignore
        compute_keypair_expiration_date=issued.keypair.expiration,  # type: ignore
    )


async def _resolve_or_raise(store: ComputeStore, key_id: str) -> IssuedKey:
    try:
        return await store.resolve(key_id)
    except UnknownComputeKey:
        raise HTTPException(status_code=404, detail='Unknown crypt4gh_compute_keypair_id') from None
    except ExpiredComputeKey:
        raise HTTPException(status_code=410, detail='Expired crypt4gh_compute_keypair_id') from None
    except ComputeStoreUnavailable:
        raise _store_unavailable() from None


async def _recrypt(issued: IssuedKey,
                   header: str,
                   encryption_public_key: str,
                   passphrase: str | None) -> str:
    """Recrypt the header from the compute key to the encryption key; return it as base64."""
    recrypted = await crypt4gh_recrypt_header_with_key_material(
        decode_header_payload(header),
        issued.keypair,
        encryption_public_key,
        decryption_passphrase=passphrase)
    return encode_header_payload(recrypted)


def _store_unavailable() -> HTTPException:
    return HTTPException(status_code=503, detail='Compute key store unavailable')
