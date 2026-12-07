from crypt4gh_recryptor_service.config import UserSettings
from crypt4gh_recryptor_service.models import ComputeKeyInfoParams, ComputeKeyInfoResponse
from fastapi import HTTPException, Request
import httpx
from pydantic import TypeAdapter, ValidationError


async def fetch_compute_key_info(request: Request, settings: UserSettings,
                                 token: str) -> ComputeKeyInfoResponse:
    with open(settings.user_public_key_path, 'r') as user_public_key:
        client = request.app.state.compute_client

        url = f'https://{settings.compute.host}:{settings.compute.port}/get_compute_key_info'
        payload = ComputeKeyInfoParams(crypt4gh_user_public_key=user_public_key.read())

        try:
            response = await client.post(
                url,
                json=payload.model_dump(by_alias=True),
                headers={'Authorization': f'Bearer {token}'})
            if response.status_code == 409:
                try:
                    detail = response.json().get('detail')
                    if isinstance(detail, dict) and detail.get('code') == 'key_claim_conflict':
                        raise HTTPException(
                            status_code=502,
                            detail=('Another account, including an earlier account, may have '
                                    'claimed this key, or an attempted exploit is possible. '
                                    'Use a new keypair for new data. This does not recover '
                                    'access to existing data.'))
                except (ValueError, AttributeError):
                    pass
            response.raise_for_status()
            return TypeAdapter(ComputeKeyInfoResponse).validate_python(response.json())
        except (httpx.HTTPError, ValueError, ValidationError):
            raise HTTPException(status_code=502, detail='Compute service unavailable') from None
