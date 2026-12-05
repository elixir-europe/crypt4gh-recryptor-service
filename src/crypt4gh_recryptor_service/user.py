from typing import Annotated

from crypt4gh_recryptor_service.app import app, common_info, configure_user_cors
from crypt4gh_recryptor_service.config import get_user_settings, UserSettings
from crypt4gh_recryptor_service.crypt import (crypt4gh_recrypt_header,
                                              decode_header_payload,
                                              encode_header_payload)
from crypt4gh_recryptor_service.exchange import fetch_compute_key_info
from crypt4gh_recryptor_service.models import UserRecryptParams, UserRecryptResponse
from crypt4gh_recryptor_service.passphrase import get_private_key_passphrase
from crypt4gh_recryptor_service.storage import HashedStrFile
from crypt4gh_recryptor_service.util import request_staging_dir
from fastapi import APIRouter, Depends, HTTPException, Request

configure_user_cors(app, get_user_settings().allowed_origins)
router = APIRouter()


def require_user_sign_in(request: Request) -> str:
    sign_in = getattr(request.app.state, 'sign_in', None)
    token = sign_in.valid_token() if sign_in else None
    if not token:
        raise HTTPException(status_code=401, detail='Sign-in required')
    return token


@router.get('/info')
async def info(settings: Annotated[UserSettings, Depends(get_user_settings)]) -> dict:
    return common_info(settings)


@router.post('/recrypt_header')
async def recrypt_header(
    params: UserRecryptParams,
    settings: Annotated[UserSettings, Depends(get_user_settings)],
    request: Request,
    token: Annotated[str, Depends(require_user_sign_in)],
    passphrase: Annotated[str | None, Depends(get_private_key_passphrase)],
) -> UserRecryptResponse:

    in_header = decode_header_payload(params.header)
    with request_staging_dir(settings.headers_dir) as directory:
        key_info = await fetch_compute_key_info(request, settings, token)
        compute_public_key_file = HashedStrFile(
            directory,
            key_info.compute_public_key,
            write_to_storage=True,
        )

        out_header = await crypt4gh_recrypt_header(
            in_header,
            settings.user_private_key_path,
            compute_public_key_file.path,
            decryption_passphrase=passphrase,
            verbose=settings.dev_mode)

    return UserRecryptResponse(
        header=encode_header_payload(out_header),  # type: ignore
        compute_keypair_id=key_info.compute_keypair_id,  # type: ignore
        compute_keypair_expiration_date=key_info.compute_keypair_expiration_date,  # type: ignore
    )


app.include_router(router)
