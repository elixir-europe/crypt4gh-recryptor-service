from dataclasses import dataclass, field
from typing import Annotated, Any, Awaitable, Callable

from crypt4gh_recryptor_service.app import service_info
from crypt4gh_recryptor_service.compute_auth import IntrospectionClaims, require_compute_token
from crypt4gh_recryptor_service.compute_store import (Claimant,
                                                      ClaimConflict,
                                                      ComputeStore,
                                                      ComputeStoreUnavailable,
                                                      ExpiredComputeKey,
                                                      IssuedKey,
                                                      UnknownComputeKey)
from crypt4gh_recryptor_service.config import ServerMode
from crypt4gh_recryptor_service.crypt import crypt4gh_recrypt_header_with_key_material
from crypt4gh_recryptor_service.key_text import canonical_public_key
from crypt4gh_recryptor_service.models import (ClaimConflictDetail,
                                               ComputeKeyInfoParams,
                                               ComputeKeyInfoResponse,
                                               ComputeRecryptHeaderToJobKeyParams,
                                               ComputeRecryptHeaderToJobKeyResponse,
                                               ComputeRecryptHeaderToUserKeyParams,
                                               ComputeRecryptHeaderToUserKeyResponse,
                                               InfoResponse)
from fastapi import APIRouter, Depends, HTTPException, Request

public_router = APIRouter()
internal_router = APIRouter()


@dataclass(frozen=True)
class ComputeKeys:
    """The compute key store and the passphrase that unlocks its private keys."""
    store: ComputeStore
    passphrase: str = field(repr=False)

    async def recrypt(self, issued: IssuedKey, header: bytes, encryption_public_key: str) -> bytes:
        """Recrypt the header from the issued compute key to the encryption key."""
        return await crypt4gh_recrypt_header_with_key_material(header,
                                                               issued.keypair.material,
                                                               encryption_public_key,
                                                               self.passphrase)


# The name of the compute keys in the lifespan state of each compute listener.
COMPUTE_KEYS_STATE = 'compute_keys'


def get_compute_keys(request: Request) -> ComputeKeys:
    """Request dependency: the compute keys that the listener's lifespan provides."""
    return getattr(request.state, COMPUTE_KEYS_STATE)


@public_router.get('/info')
async def info() -> InfoResponse:
    return service_info(ServerMode.COMPUTE)


@public_router.post('/get_compute_key_info')
async def get_compute_key_info(
    params: ComputeKeyInfoParams,
    keys: Annotated[ComputeKeys, Depends(get_compute_keys)],
    identity: Annotated[IntrospectionClaims, Depends(require_compute_token)],
) -> ComputeKeyInfoResponse:
    try:
        public_key = canonical_public_key(params.user_public_key)
    except ValueError:
        raise HTTPException(status_code=400, detail='Invalid Crypt4GH public key') from None
    try:
        issued = await keys.store.issue(public_key,
                                        Claimant(issuer=identity.iss, subject=identity.sub))
    except ClaimConflict:
        raise HTTPException(status_code=409, detail=ClaimConflictDetail().model_dump()) from None
    except ComputeStoreUnavailable:
        raise _store_unavailable() from None
    return ComputeKeyInfoResponse(
        crypt4gh_compute_public_key=issued.keypair.public_key,
        **_key_info_fields(keys.store, issued))


@internal_router.post('/recrypt_header_to_job_key')
async def recrypt_header_to_job_key(
    params: ComputeRecryptHeaderToJobKeyParams,
    keys: Annotated[ComputeKeys, Depends(get_compute_keys)],
) -> ComputeRecryptHeaderToJobKeyResponse:
    issued = await _resolve_or_raise(keys.store.resolve, params.compute_keypair_id)
    header = await keys.recrypt(issued, params.header, params.job_public_key)
    return ComputeRecryptHeaderToJobKeyResponse(
        crypt4gh_header=header,
        crypt4gh_compute_public_key=issued.keypair.public_key,
        **_key_info_fields(keys.store, issued))


@internal_router.post('/recrypt_header_to_user_key')
async def recrypt_header_to_user_key(
    params: ComputeRecryptHeaderToUserKeyParams,
    keys: Annotated[ComputeKeys, Depends(get_compute_keys)],
) -> ComputeRecryptHeaderToUserKeyResponse:
    # The job has already started, so its outputs are recrypted until the pair expires.
    issued = await _resolve_or_raise(keys.store.resolve_unexpired, params.compute_keypair_id)
    header = await keys.recrypt(issued, params.header, issued.user_public_key)
    return ComputeRecryptHeaderToUserKeyResponse(
        crypt4gh_header=header, **_key_info_fields(keys.store, issued))


def _key_info_fields(store: ComputeStore, issued: IssuedKey) -> dict[str, Any]:
    """The compute key pair fields that every compute response has."""
    return {
        'crypt4gh_compute_keypair_id': issued.key_id,
        'crypt4gh_compute_keypair_expiration_date': issued.keypair.expiration,
        'crypt4gh_compute_keypair_min_remaining_secs': int(store.minimum_remaining.total_seconds()),
    }


async def _resolve_or_raise(resolve: Callable[[str], Awaitable[IssuedKey]],
                            key_id: str) -> IssuedKey:
    try:
        return await resolve(key_id)
    except UnknownComputeKey:
        raise HTTPException(status_code=404, detail='Unknown crypt4gh_compute_keypair_id') from None
    except ExpiredComputeKey:
        raise HTTPException(status_code=410, detail='Expired crypt4gh_compute_keypair_id') from None
    except ComputeStoreUnavailable:
        raise _store_unavailable() from None


def _store_unavailable() -> HTTPException:
    return HTTPException(status_code=503, detail='Compute key store unavailable')
