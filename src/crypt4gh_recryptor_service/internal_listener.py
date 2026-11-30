"""Run the Pulsar listener with an exact client-certificate trust anchor."""

import ssl

import uvicorn

from crypt4gh_recryptor_service.config import get_compute_settings


def _pinned_client_context(_config, default_factory):
    context = default_factory()
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def main():
    settings = get_compute_settings()
    config = uvicorn.Config(
        'crypt4gh_recryptor_service.compute:internal_app',
        host=settings.pulsar_host,
        port=settings.pulsar_port,
        ssl_certfile=str(settings.certfile_path),
        ssl_keyfile=str(settings.keyfile_path),
        ssl_cert_reqs=ssl.CERT_REQUIRED,
        ssl_ca_certs=settings.pulsar_client_certificate,
        ssl_context_factory=_pinned_client_context,
    )
    uvicorn.Server(config).run()


if __name__ == '__main__':
    main()
