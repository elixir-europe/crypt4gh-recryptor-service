from crypt4gh_recryptor_service.config import UserSettings
from crypt4gh_recryptor_service.models import (ClaimConflictResponse,
                                               ComputeKeyInfoParams,
                                               ComputeKeyInfoResponse)
from fastapi import HTTPException, Request
import httpx
from pydantic import ValidationError


async def fetch_compute_key_info(request: Request, settings: UserSettings,
                                 token: str) -> ComputeKeyInfoResponse:
    payload = ComputeKeyInfoParams(
        crypt4gh_user_public_key=settings.keys.public_key_path.read_text())
    client = request.app.state.compute_client
    try:
        response = await client.post(
            f'{settings.compute.base_url}/get_compute_key_info',
            json=payload.model_dump(by_alias=True),
            headers={'Authorization': f'Bearer {token}'})
        if response.status_code == 409 and _is_claim_conflict(response):
            raise HTTPException(
                status_code=502,
                detail=('Another account, including an earlier account, may have '
                        'claimed this key, or an attempted exploit is possible. '
                        'Use a new keypair for new data. This does not recover '
                        'access to existing data.'))
        response.raise_for_status()
        return ComputeKeyInfoResponse.model_validate_json(response.content)
    except (httpx.HTTPError, ValidationError):
        raise HTTPException(status_code=502, detail='Compute service unavailable') from None


def _is_claim_conflict(response: httpx.Response) -> bool:
    try:
        ClaimConflictResponse.model_validate_json(response.content)
    except ValidationError:
        return False
    return True
