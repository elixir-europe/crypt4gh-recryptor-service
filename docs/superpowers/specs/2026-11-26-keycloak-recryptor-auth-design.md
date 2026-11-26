# Keycloak authentication for the compute recryptor

## Status

Draft for review. This specification records the agreed proof-of-concept design and the open decisions. It does not authorize implementation until the user approves it.

## Goal

Protect the compute-side recryptor from unauthenticated requests. Let a user authorize a dataset from their local recryptor without sending their Keycloak token to Pulsar.

The design has two caller paths:

1. A user-side recryptor requests compute key information with a Keycloak access token.
2. Trusted Galaxy code on the Pulsar side requests header recryption with a client certificate.

## Scope and boundaries

- Any eligible user of the configured Keycloak realm can request compute key information. The proof of concept does not require a separate Keycloak role.
- The user-side recryptor signs in through a browser using the authorization-code flow and PKCE. It keeps the access token and sign-in state in memory only. It does not persist a refresh token or another sign-in credential.
- The user signs in again when the token expires or the local service restarts.
- The compute recryptor asks Keycloak to check each token. It refuses a request if the token is inactive, invalid, expired, or not intended for this service. It also refuses the request if Keycloak cannot be reached.
- Trusted Pulsar-side code uses a client certificate for the two header-recryption routes. It does not receive the user's Keycloak token.
- The public user path continues through the existing nginx proxy. The public path must not expose the header-recryption routes without their required certificate check.
- The Pulsar path is an internal HTTPS entry point on a separate port. It must require a verified certificate from an authorized client. The deployment must prevent access that bypasses the check.
- Both entry points use the same compute-key state. The recorded demo does not rely on concurrent requests succeeding. It does not claim that current file-based key storage is safe for concurrent requests. Failed requests may be retried after checking the service state.
- The existing Crypt4GH public-key association is not Keycloak identity-to-keypair authorization. This proof of concept does not claim to bind a Keycloak user to a public key or a compute keypair. Possession and protection of the compute header remain part of the security model.
- Command-line operations must use a unique temporary directory for each request and clean it up after use.
- A separate Keycloak role, per-job authorization, OpenBao integration, and changes to Galaxy grants are outside this specification. A later OpenBao design will cover persistent compute keys and headers that need to be stored, including their concurrent access.

## User-side sign-in

The user starts sign-in from the local recryptor's command line. The local recryptor opens the user's browser. Keycloak authenticates the user and returns the sign-in response to the local recryptor. The local recryptor checks that the response belongs to a pending sign-in and completes the code exchange with PKCE.

The exact callback address and how the command-line process communicates with the running local service require verification. The callback must not expose authorization codes or tokens through logs. The existing local HTTPS certificate is for the browser-to-local-service connection; it is not reused as a Pulsar client certificate.

The local service currently starts four worker processes. A token held in one worker is not automatically available to another. The preferred proof-of-concept approach is one local-service worker. The design must verify that sign-in, callback, and later requests use the same in-memory state.

## Browser-origin dependency

[Recryptor PR #3](https://github.com/elixir-europe/crypt4gh-recryptor-service/pull/3) is an open dependency. It restricts the browser origins that can call user mode. The sign-in design must preserve that boundary and work with a configured Galaxy origin.

CORS is not authentication. New sign-in routes must resist unsolicited browser actions and reject responses that do not match a pending sign-in. Browser private-network permission and preflight behavior must be tested for the supported browsers. The exact browser behavior depends on the browser and version.

## Compute-side entry points

The preferred design uses two HTTPS entry points:

| Entry point | Caller | Allowed operation | Required check |
|---|---|---|---|
| Public user path, through nginx | User-side recryptor | `POST /get_compute_key_info` | Keycloak access token |
| Internal Pulsar path | Trusted Pulsar-side code | `POST /recrypt_header_to_job_key` and `POST /recrypt_header_to_user_key` | Trusted client certificate |

The user entry point must not offer an unchecked recryption route. The Pulsar entry point must not offer an unchecked key-information route. The treatment of `GET /info` and other non-sensitive routes remains an operator-facing decision; they must not provide an authentication bypass.

The HTTPS server must verify the client certificate against a narrowly defined trust policy. The certificate and its private key are separate from the Pulsar server certificate. The private key must not be available to tool containers.

Uvicorn can require client certificates for a connection. Inspection of the locked version's HTTP implementations did not establish a safe way for the application to check a verified client certificate per route on a shared entry point. Two entry points avoid relying on that unverified behavior. If two entry points cannot be made safe or practical, stop and discuss a proxy-based alternative. A proxy must not be bypassable.

## Keycloak and deployment

Keycloak provides a public client registration for the user-side recryptor and a confidential client registration for the compute recryptor's token checks. The local client must not contain the compute recryptor's client credential. Keycloak must issue an access token with an audience the compute recryptor can check.

Ansible is expected to configure the demo's Keycloak registrations and provision the compute-side client credential. It must also provision the Pulsar client certificate and private key, configure the trust relationship, and protect secret material from tool containers. The existing internal CA creates server-use host certificates; client-certificate issuance needs explicit configuration.

The OpenStack deployment may need a network rule for the internal Pulsar entry point. External traffic continues through nginx. Confirm the available port and the public proxy's routes and certificate checks with the deployment operators.

Production use of the recryptor must not require Docker. A local development setup may use a temporary Keycloak container for full sign-in tests. Most automated tests must not require a running Keycloak instance.

## Galaxy and Pulsar dependency

Galaxy currently puts compute headers in a protection plan under the job's `configs` directory. The default tool-container configuration mounts that directory. The Galaxy developer must resolve the exposure of compute headers to tools before the end-to-end security claim is made.

Galaxy sends encrypted data and the compute header to Pulsar over a protected connection. Trusted code on the Pulsar side handles recryption and decryption. The compute deployment is responsible for protecting onward transfers, job files, credentials, and plaintext from other users' jobs. Jobs of the same user need not be isolated from each other for this design's authorization goal.

This specification does not establish that the current demo deployment meets those conditions. Its documentation reports that Apptainer tools are not cut off from the network. A deployment test must verify the actual mounts, network access, and private-key protection.

## Security and failure behavior

- Compute mode must not silently fall back to unauthenticated access when required configuration is absent or an authentication service fails. Existing unauthenticated compute deployments must update their configuration.
- User-side access tokens, authorization codes, PKCE state, client credentials, compute headers, and client private keys must not appear in logs or error messages.
- An invalid or missing user token must not cause key creation or other protected work. A Keycloak outage must not be treated as successful authentication.
- A missing, untrusted, expired, or otherwise rejected client certificate must not reach the Pulsar recryption operations. Trust must not extend to unrelated server certificates merely because they share an issuer.
- A client certificate identifies a holder of its private key, not a particular program. The deployment must restrict use of the private key and prevent a tool from using trusted code as an unrestricted recryption proxy.
- The compute header is sensitive authority. A trusted certificate alone does not establish that a request belongs to a particular Keycloak user.
- Temporary files used by command-line operations must be isolated in a unique directory for each request. Cleanup must not remove files belonging to another request. Failures must not silently leave sensitive temporary files without reporting the failure.
- TLS verification must remain enabled. The production service must not require Docker.

## Behavioral acceptance tests

1. A user signs in through Keycloak and requests compute key information. An eligible user in the configured realm succeeds without a separate role.
2. Missing, altered, inactive, expired, wrong-issuer, or wrong-audience tokens are rejected without creating a compute key. If Keycloak is unavailable, the request fails without performing protected work.
3. The local service reuses a valid in-memory token, requires sign-in after expiry or restart, and does not persist a refresh token. The callback rejects unmatched or replayed sign-in responses.
4. The allowed Galaxy browser origin can use the existing user flow. An unrelated origin cannot use the protected browser flow. Test applicable private-network browser behavior separately.
5. A client with the authorized certificate can use both recryption routes. A client with no certificate, an untrusted certificate, or an expired certificate cannot use them.
6. Attempts to reach each protected route through the wrong entry point fail. Public nginx access cannot bypass certificate enforcement for the Pulsar routes.
7. Both entry points use the same compute-key state for the recorded demo. Command-line requests use distinct temporary directories, and cleanup does not remove another request's files. The demo does not claim general concurrent key-storage safety.
8. A real browser and local Keycloak integration test exercises sign-in and token checking. Other token-validation tests use controlled test responses and do not require Docker.
9. In the supported Pulsar deployment, trusted steps can access the plan and certificate. Tool containers cannot read the client private key, other users' protected job files, or compute headers that they do not need. The test also checks network restrictions.
10. Review the specification and deployment instructions for clear ownership of nginx, Keycloak, certificates, OpenStack rules, and the Galaxy plan fix. Do not claim these controls exist until verified.

## Open questions and User Check-in

- Confirm the two-entry-point design, the port allocation, and how both entry points access the same compute-key state. The current compute service starts multiple workers and uses an in-process lock; this is not evidence of cross-process synchronization. Address persistent key and header storage and its concurrency in the separate OpenBao design.
- Confirm the local callback address, browser trust, and communication between the command-line sign-in and the running one-worker service.
- Confirm Keycloak introspection response claims, audience configuration, and the policy for eligible human users versus other realm identities.
- Confirm who owns changes to the existing public nginx configuration and how the deployment prevents direct access to protected routes.
- Confirm the Galaxy change and the supported Pulsar container isolation test with the Galaxy developer.

**User Check-in:** Review the committed specification and resolve material open questions before implementation planning or implementation. If the preferred direct certificate design is not feasible, return to the user before selecting a proxy.
