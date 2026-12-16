from typing import Annotated

from crypt4gh_recryptor_service.app import get_private_key_passphrase, service_info
from crypt4gh_recryptor_service.config import ServerMode, UserSettings
from crypt4gh_recryptor_service.crypt import crypt4gh_recrypt_header
from crypt4gh_recryptor_service.exchange import fetch_compute_key_info
from crypt4gh_recryptor_service.models import InfoResponse, UserRecryptParams, UserRecryptResponse
from fastapi import APIRouter, Depends, HTTPException, Request

router = APIRouter()


def get_user_settings(request: Request) -> UserSettings:
    """Request dependency: the settings that startup kept in the application's state."""
    return request.app.state.settings


def require_user_sign_in(request: Request) -> str:
    """Request dependency: the access token of the startup sign-in; 401 until it completes."""
    token = request.app.state.sign_in.valid_token()
    if not token:
        raise HTTPException(status_code=401, detail='Sign-in required')
    return token


@router.get('/info')
async def info() -> InfoResponse:
    return service_info(ServerMode.USER)


@router.post('/recrypt_header')
async def recrypt_header(
    params: UserRecryptParams,
    settings: Annotated[UserSettings, Depends(get_user_settings)],
    request: Request,
    token: Annotated[str, Depends(require_user_sign_in)],
    passphrase: Annotated[str | None, Depends(get_private_key_passphrase)],
) -> UserRecryptResponse:
    key_info = await fetch_compute_key_info(request, settings, token)
    out_header = await crypt4gh_recrypt_header(params.header,
                                               settings.keys.private_key_path,
                                               key_info.compute_public_key,
                                               passphrase)

    return UserRecryptResponse(
        crypt4gh_header=out_header,
        crypt4gh_compute_keypair_id=key_info.compute_keypair_id,
        crypt4gh_compute_keypair_expiration_date=key_info.compute_keypair_expiration_date,
        crypt4gh_compute_keypair_min_remaining_secs=key_info.compute_keypair_min_remaining_secs)
