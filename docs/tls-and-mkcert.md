# TLS and mkcert

This note records the current TLS setup, its risks and possible future alternatives. It is not an approved replacement design. Replacing `mkcert` or redesigning certificate issuance and browser trust is outside the current user-side secret-storage specification.

## Current behavior

Both modes always use HTTPS. At each start, after its passphrase, key and OpenBao checks, the service runs `mkcert -install`. It creates a leaf certificate and private key at the `tls.cert_path` and `tls.key_path` settings if either file is missing, then sets both file modes to `0600`. The Uvicorn listeners receive their paths. The leaf certificate is normally public; its private key is secret. Automatic trust installation and the behavior when one file is missing have not been redesigned.

The [mkcert documentation](https://github.com/FiloSottile/mkcert) says its local CA files normally live in the user's application-data directory. `mkcert -CAROOT` reports the location, and the `CAROOT` environment variable selects another location. The CA may be shared with other tools: do not silently move, delete or replace it. Upstream describes mkcert as a development tool and warns that its CA signing key is highly sensitive.

The [upstream source inspected](https://github.com/FiloSottile/mkcert/blob/master/cert.go) writes an unencrypted PEM CA key with requested creation mode `0400` and an unencrypted leaf key with requested creation mode `0600`. It loads the CA key from a file; no direct Keychain-backed signing interface was found in that source. This was source inspection, not verification of a particular installed version or the user's Mac. The user clarified that the mkcert item they saw in Keychain was the certificate, not the private key. A trusted CA certificate in Keychain is distinct from its private key.

## Security considerations

The mkcert CA key can sign certificates for hosts beyond localhost. If it is compromised, an attacker can issue certificates accepted by clients that trust the CA. Impersonating an endpoint also requires a way to redirect, intercept or otherwise reach the client. Installing the CA can affect trust outside this service.

Restrictive file modes do not by themselves protect against a same-user or privileged attacker, or exposure through an unencrypted backup. Full-disk encryption can reduce some offline risks but does not protect a key while the account is unlocked. A stolen leaf key has a narrower identity scope, but can also enable impersonation when combined with client redirection. The severity depends on the actual trust stores, access controls and threat model; the user's machine was not inspected.

## Possible future approaches

Individual users without an organization-managed CA may use the service for development or demos. Sensitive-data deployments are likely, but not guaranteed, to use managed desktops. A localhost certificate is relevant to individual local use; a managed deployment need not use localhost. The certificate name must match the address clients actually use.

- An operator-provided certificate could use existing organizational PKI and avoid this application creating a CA. Provisioning, renewal, browser trust, hostname and private-key access still need resolution.
- A publicly trusted certificate for a controlled domain could avoid installing a private CA, but it needs domain control and validation; it is not a certificate for `localhost`.
- A dedicated local CA still requires trust installation and protection of its signing key. A local TLS proxy also needs a certificate and introduces another boundary.
- A self-signed localhost certificate with a non-exportable Keychain key might reduce exposure of an exportable CA key. It still needs suitable browser trust. Verify whether the TLS stack can use the key without exporting it, how trust is scoped in each supported browser, and whether another process can invoke the key. Exporting a key to a plaintext file weakens the storage benefit. Linux and headless environments need their own solutions.
- `mkcert -csr` can sign a request whose leaf key is managed separately, but does not eliminate mkcert's need for its CA signing key. Storing an exportable CA key in Keychain and retrieving it to a file still exposes it while available to mkcert. A different CA integration might support non-exportable signing; this has not been verified.

These are options for future investigation, not decisions. The user does not want to remove mkcert now. Retaining it does not approve any future replacement or change to trust-store behavior.
