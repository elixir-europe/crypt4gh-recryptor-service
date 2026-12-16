import base64
import binascii
from datetime import datetime
from typing import Annotated, Literal

from crypt4gh_recryptor_service.validators import parse_iso_datetime, to_iso
from pydantic import (BaseModel,
                      BeforeValidator,
                      ConfigDict,
                      Field,
                      NonNegativeInt,
                      PlainSerializer,
                      PlainValidator,
                      WithJsonSchema)
from pydantic_core import PydanticCustomError

# The 422 detail for a header that is not strict base64, or that the service cannot decrypt.
MALFORMED_HEADER_DETAIL = 'Malformed or undecryptable crypt4gh_header'
# The validation error type of a header that is not strict base64.
MALFORMED_HEADER_ERROR = 'malformed_crypt4gh_header'


def _strict_base64(value: object) -> bytes:
    """Decode standard base64 with padding and without white space; refuse an empty header.

    A route builds a response with the header as bytes. JSON input is never bytes.
    """
    if isinstance(value, bytes) and value:
        return value
    if isinstance(value, str) and value:
        try:
            return base64.b64decode(value.encode('ascii'), validate=True)
        except (ValueError, binascii.Error):
            pass
    raise PydanticCustomError(MALFORMED_HEADER_ERROR, MALFORMED_HEADER_DETAIL)


def _base64_text(header: bytes) -> str:
    return base64.b64encode(header).decode('ascii')


# A Crypt4GH header: base64 text in JSON, bytes in the service.
Crypt4ghHeader = Annotated[bytes,
                           PlainValidator(_strict_base64),
                           PlainSerializer(_base64_text, return_type=str),
                           WithJsonSchema({
                               'type': 'string', 'contentEncoding': 'base64', 'minLength': 1
                           })]

# A compute key pair ID as the HTTP API carries it.
KeypairId = Annotated[str, Field(min_length=1)]
# An expiration date: a datetime in the service, ISO 8601 text in seconds in JSON. A date without
# a time zone is UTC.
ExpirationDate = Annotated[datetime,
                           BeforeValidator(parse_iso_datetime),
                           PlainSerializer(to_iso, return_type=str)]


class ApiModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)


class InfoResponse(BaseModel):
    name: Literal['crypt4gh-recryptor-service'] = 'crypt4gh-recryptor-service'
    version: str
    mode: Literal['user', 'compute']


class ComputeKeyInfo(ApiModel):
    compute_keypair_id: KeypairId = Field(alias='crypt4gh_compute_keypair_id')
    compute_keypair_expiration_date: ExpirationDate = Field(
        alias='crypt4gh_compute_keypair_expiration_date')
    # The lifetime a key pair must have left to start a job. None: the compute part does not
    # report it (a release before this field).
    compute_keypair_min_remaining_secs: NonNegativeInt | None = Field(
        default=None, alias='crypt4gh_compute_keypair_min_remaining_secs')


class UserRecryptParams(ApiModel):
    header: Crypt4ghHeader = Field(alias='crypt4gh_header')


class UserRecryptResponse(ComputeKeyInfo):
    header: Crypt4ghHeader = Field(alias='crypt4gh_header')


class ComputeKeyInfoParams(ApiModel):
    user_public_key: str = Field(min_length=1, alias='crypt4gh_user_public_key')


class ComputeKeyInfoResponse(ComputeKeyInfo):
    compute_public_key: str = Field(min_length=1, alias='crypt4gh_compute_public_key')


class ComputeRecryptHeaderToJobKeyParams(ApiModel):
    header: Crypt4ghHeader = Field(alias='crypt4gh_header')
    compute_keypair_id: KeypairId = Field(alias='crypt4gh_compute_keypair_id')
    job_public_key: str = Field(min_length=1, alias='crypt4gh_job_public_key')


class ComputeRecryptHeaderToJobKeyResponse(ComputeKeyInfoResponse):
    header: Crypt4ghHeader = Field(alias='crypt4gh_header')


class ComputeRecryptHeaderToUserKeyParams(ApiModel):
    header: Crypt4ghHeader = Field(alias='crypt4gh_header')
    compute_keypair_id: KeypairId = Field(alias='crypt4gh_compute_keypair_id')


class ComputeRecryptHeaderToUserKeyResponse(ComputeKeyInfo):
    header: Crypt4ghHeader = Field(alias='crypt4gh_header')


class ClaimConflictDetail(BaseModel):
    """The 409 detail when another account has claimed the user public key."""
    code: Literal['key_claim_conflict'] = 'key_claim_conflict'


class ClaimConflictResponse(BaseModel):
    detail: ClaimConflictDetail
