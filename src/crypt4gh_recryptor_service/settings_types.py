"""Field types shared by the settings sections of both modes.

A path setting is absolute, or relative to the service's working directory. The settings loader
gives the working directory in the validation context. A path never depends on the current
directory.
"""

import ipaddress
from pathlib import Path
import re
from string import Formatter
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import (AfterValidator,
                      BaseModel,
                      BeforeValidator,
                      ConfigDict,
                      Field,
                      HttpUrl,
                      StringConstraints,
                      UrlConstraints,
                      ValidationError,
                      ValidationInfo)
from pydantic_core import InitErrorDetails

WORKING_DIR_CONTEXT = 'working_dir'


class StrictModel(BaseModel):
    """A settings section: unknown fields are refused, and values never appear in errors."""
    model_config = ConfigDict(
        extra='forbid', frozen=True, hide_input_in_errors=True, validate_default=True)


def _in_working_dir(path: Path, info: ValidationInfo) -> Path:
    if path.is_absolute():
        return path
    working_dir = (info.context or {}).get(WORKING_DIR_CONTEXT)
    if working_dir is None:
        raise ValueError('A relative path needs the working directory')
    return Path(working_dir) / path


def _existing_file(path: Path) -> Path:
    if not path.is_file():
        raise ValueError('The file does not exist')
    try:
        with path.open('rb'):
            pass
    except OSError:
        raise ValueError('The file cannot be read') from None
    return path


def _host_template(value: str) -> str:
    """A path that may hold the placeholder `{host}`, without a format, and no other."""
    invalid = ValueError('Use no placeholder other than {host}')
    try:
        fields = [(name, spec, conversion)
                  for _, name, spec, conversion in Formatter().parse(value)
                  if name is not None]
    except ValueError:
        raise invalid from None
    if any(field != ('host', '', None) for field in fields):
        raise invalid
    return value


_HOST_LABEL = r'[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
_HOST_NAME = re.compile(rf'(?=.{{1,253}}$){_HOST_LABEL}(\.{_HOST_LABEL})*\.?')


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _host(value: str) -> str:
    """A host name (RFC 1123) or an IP address. It is used in file names, commands and URLs."""
    if not (_is_ip_address(value) or _HOST_NAME.fullmatch(value)):
        raise ValueError('Use a host name or an IP address')
    return value


def url_host(host: str) -> str:
    """The host as a URL writes it: an IPv6 address is in brackets."""
    return f'[{host}]' if ':' in host else host


def _without_credentials(url: HttpUrl) -> HttpUrl:
    if url.username is not None or url.password is not None:
        raise ValueError('URL must not contain credentials')
    return url


def _https_url_text(value: str) -> str:
    """An HTTPS URL kept as text, without credentials, query or fragment."""
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError('Invalid HTTPS URL') from None
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or
            parsed.query or parsed.fragment or (port is not None and port == 0)):
        raise ValueError('Invalid HTTPS URL')
    return value


def _empty_as_none(value: object) -> object:
    return value or None


def field_error(model: str, field: str, value: object, error: ValueError) -> ValidationError:
    """A validation error of one field, for a model validator that checks that field."""
    return ValidationError.from_exception_data(
        model,
        [InitErrorDetails(type='value_error', loc=(field,), input=value, ctx={'error': error})])


WorkingPath = Annotated[Path, AfterValidator(_in_working_dir)]
ExistingFile = Annotated[Path, AfterValidator(_in_working_dir), AfterValidator(_existing_file)]
OptionalExistingFile = Annotated[ExistingFile | None, BeforeValidator(_empty_as_none)]
OptionalWorkingPath = Annotated[WorkingPath | None, BeforeValidator(_empty_as_none)]

HttpsUrlWithoutCredentials = Annotated[HttpUrl,
                                       UrlConstraints(allowed_schemes=['https']),
                                       AfterValidator(_without_credentials)]
HttpsUrlText = Annotated[str, AfterValidator(_https_url_text)]
HostPathTemplate = Annotated[str, AfterValidator(_host_template)]
NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]
StrippedNonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Host = Annotated[str, StringConstraints(strip_whitespace=True), AfterValidator(_host)]
Port = Annotated[int, Field(ge=1, le=65535)]
PathSegments = Annotated[str, StringConstraints(pattern=r'^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$')]
