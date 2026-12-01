from pathlib import Path
from typing import Annotated

import pytest

from tls_certificates import create_tls_material, TlsMaterial


@pytest.fixture
def expired_client() -> bool:
    """Parametrize to make the pinned Pulsar client certificate expired."""
    return False


@pytest.fixture
def tls(tmp_path: Annotated[Path, pytest.fixture],
        expired_client: Annotated[bool, pytest.fixture]) -> TlsMaterial:
    return create_tls_material(tmp_path, expired_client=expired_client)
