import pytest

from tls_certificates import create_tls_material, TlsMaterial


@pytest.fixture
def tls(tmp_path) -> TlsMaterial:
    return create_tls_material(tmp_path)
