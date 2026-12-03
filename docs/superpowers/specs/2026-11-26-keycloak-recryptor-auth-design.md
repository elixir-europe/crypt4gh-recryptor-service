# Keycloak authentication for the compute recryptor

## Status

This revision records the agreed pre-OpenBao first-claim binding and its file-loss limitation. Review it with the implementation plan before further implementation dispatch. Deployment facts still need verification.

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
- The proof of concept trusts Keycloak's authentication of the user. It does not establish the identity or integrity of the user-side software or device.
- Trusted Pulsar-side code uses a client certificate for the two header-recryption routes. It does not receive the user's Keycloak token.
- The public user path continues through the existing nginx proxy. The public path must not expose the header-recryption routes without their required certificate check.
- Bind the Pulsar HTTPS listener to the existing private network on a separate port. Use mutual TLS: Pulsar verifies the recryptor's server certificate and hostname, and the recryptor requires a verified certificate from an authorized Pulsar client. No route may bypass that check.
- Both entry points use the same compute-key state. The first-claim registry must enforce its binding across all processes that share it, including concurrent requests. This requirement does not establish general concurrent safety for the existing compute-key files and index. The implementation plan must define safe failure and retry procedures for those files.
- Bind each validated user public key to the first authenticated Keycloak identity that claims it, as specified below. This binding controls compute-key information requests; it does not authorize individual Pulsar recryption requests. Possession and protection of the compute header remain part of the security model.
- Command-line operations must use an atomically created, access-restricted temporary directory for each request and clean it up after use.
- A separate Keycloak role, per-job authorization, OpenBao integration, and changes to Galaxy grants are outside this specification. A later OpenBao design will cover persistent compute keys and headers that need to be stored, including their concurrent access.

## User-side sign-in

The user starts the local service with the existing `user` command. The service starts its local HTTPS listener, then opens the browser for sign-in. Keycloak authenticates the user and redirects the browser to the local callback. The service checks that the response matches a pending sign-in and completes the code exchange with PKCE. It refuses recryption requests until sign-in succeeds and after the token expires. To sign in again, the user restarts the service. There is no separate sign-in command or local control socket.

When the service cannot open a browser, it prints the sign-in URL once to standard output, so that the user can open it by hand. The URL contains the PKCE state. The service must not write it through logging, in error messages or in any other output. If standard output goes to a file, the file keeps the URL. The URL stays useful only while that sign-in is pending.

This is the only approved exception to the logging rule in [Security and failure behavior](#security-and-failure-behavior). The README must carry a matching note about it.

The proposed default callback is `https://localhost:61357/auth/callback`. Confirm the exact registered callback URI and browser trust in the demo setup. The callback must not expose authorization codes or tokens through logs. The existing local HTTPS certificate is for the browser-to-local-service connection; it is not reused as a Pulsar client certificate.

The local service currently starts four worker processes during normal non-development startup. A token held in one worker is not automatically available to another. The proof of concept uses one local-service worker. Verify that startup, callback, and later requests use the same in-memory state.

## Browser-origin dependency

[Recryptor PR #3](https://github.com/elixir-europe/crypt4gh-recryptor-service/pull/3) is an open dependency. It restricts the browser origins that can call user mode. The sign-in design must preserve that boundary and work with a configured Galaxy origin.

CORS is not authentication. Only service startup initiates sign-in. The callback must reject responses that do not match a pending sign-in. Test sign-in, the Galaxy flow, and applicable private-network permission and preflight behavior in Chrome and Safari on macOS. Record the browser versions.

## Compute-side entry points

The preferred design uses two HTTPS entry points:

| Entry point | Caller | Allowed operation | Required check |
|---|---|---|---|
| Public user path, through nginx | User-side recryptor | `POST /get_compute_key_info` | Keycloak access token |
| Internal Pulsar path | Trusted Pulsar-side code | `POST /recrypt_header_to_job_key` and `POST /recrypt_header_to_user_key` | Trusted client certificate |

The user entry point must not offer an unchecked recryption route. The Pulsar entry point must not offer an unchecked key-information route. Keep `GET /info` on the user-facing compute listener without expanding its existing nginx exposure. Do not add it to the Pulsar listener for the demo. Non-sensitive routes must not provide an authentication bypass.

The HTTPS server must verify the client certificate against a narrowly defined trust policy. The certificate and its private key are separate from the Pulsar server certificate. The private key must not be available to tool containers.

Uvicorn can require client certificates for a connection. Inspection of the locked version's HTTP implementations did not establish a safe way for the application to check a verified client certificate per route on a shared entry point. Two entry points avoid relying on that unverified behavior. If two entry points cannot be made safe or practical, stop and discuss a proxy-based alternative. A proxy must not be bypassable.

## First-claim user-key binding

For each authenticated `POST /get_compute_key_info`, validate the Keycloak token and require its validated issuer and stable `sub`. A missing or unusable identity fails closed before a claim or compute-key creation. Identify the caller by the pair `(issuer, sub)`, not by a display name.

Parse and validate the submitted Crypt4GH user public key before using it as a registry key. Use a canonical representation of the validated key material, so accepted differences in formatting, whitespace or line endings cannot create separate claims for the same key. Reject invalid keys without creating a claim or compute key.

The first successful claim atomically binds that canonical public key to the caller's identity. All processes sharing the registry must observe one winner even when different identities claim the same key concurrently. A request from the bound identity may obtain or renew compute-key information under the existing validity rules. A different identity must be rejected without receiving compute-key information or changing the binding. Registry errors and uncertain claim outcomes fail closed; a failed or interrupted operation must not permit a later claimant to replace an established binding on intact storage.

For the pre-OpenBao solution, keep the registry in the existing compute-key directory, separate from the compute-key index and expiring key directories. Use the existing directory creation path; no separate provisioning or registry recovery workflow is required. If the registry file is absent, treat it as empty and create it automatically on the next valid claim. An existing unreadable or malformed registry, including an empty file, must fail closed and must not be overwritten.

Keep bindings beyond compute-key expiration and replacement, across process restarts and all processes sharing the registry, on intact persistent storage. The registry must use cross-process synchronization and durable writes. This solution cannot distinguish a new installation from deletion or loss of the registry file. In either case the next valid claim creates a new registry, and another identity could claim a previously bound key. It does not protect against deletion, storage loss or rollback. If registry loss is known, the demo operator must stop rather than retry to trigger initialization. The separate OpenBao work covers persistent compute keys and headers, and any future binding metadata. Existing records can be ignored because this system is not yet in production; no ownership migration is required.

First claim does not prove possession of the private key or establish the rightful owner. A different user who learns a public key can claim it first and deny its intended user access. A rejected user should be told that another account may have claimed the key, including an earlier account, or that an attempted exploit is possible; rejection alone proves neither cause. Recommend generating a new keypair for new data. This does not restore access to existing data, and first claim does not by itself establish separation of users' jobs.

## Keycloak and deployment

Keycloak provides a public client registration for the user-side recryptor and a confidential client registration for the compute recryptor's token checks. The local client must not contain the compute recryptor's client credential. The compute recryptor must verify through Keycloak that the token is active, unexpired, issued by the configured realm, and intended for the compute service. The demo does not check which client registration obtained the token. A token from another client registration can therefore work if it meets all the required checks.

A separate developer is responsible for providing a bare-bones Keycloak instance through Ansible. The recryptor configuration changes are to be proposed through reviewed pull requests. Ansible is expected to configure the demo's Keycloak registrations and provision the compute-side client credential. It must also provision the Pulsar client certificate and private key, configure the trust relationship, and protect secret material from tool containers. The existing internal CA creates server-use host certificates; client-certificate issuance needs explicit configuration. Administrative access to Keycloak is a deployment responsibility and must not be granted to the compute recryptor for token checks.

The login-node nginx proxy and the compute service run on separate hosts. The existing deployment requires external traffic to go through nginx; external clients cannot reach either compute listener directly. Internal hosts can connect to the listeners directly. The user-facing listener must require a valid Keycloak token for compute-key requests even when they do not pass through nginx. The Pulsar listener must require mutual TLS. New restrictions on which internal hosts can connect are optional hardening, not a demo requirement.

Nginx must verify the upstream HTTPS certificate. BSC manages the proxy. Prepare the nginx routing or TLS changes needed for the demo and send them to the BSC developer for manual application. A later Ansible-managed internal proxy is outside this proof of concept. Confirm the available internal port, nginx routes, and existing external access controls with the operators.

Production use of the recryptor must not require Docker. The opt-in browser integration test requires Docker to run a temporary Keycloak instance. The ordinary test suite requires neither Docker nor a running Keycloak instance.

## Galaxy and Pulsar dependency

Galaxy currently puts compute headers in a protection plan under the job's `configs` directory. The default tool-container configuration mounts that directory. The Galaxy developer owns the change that protects compute headers from tools. The supported deployment must verify that protection before making the end-to-end security claim.

Galaxy sends encrypted data and the compute header to Pulsar over a protected connection. Trusted code on the Pulsar side handles recryption and decryption. The compute deployment is responsible for protecting onward transfers, job files, credentials, and plaintext from other users' jobs. Jobs of the same user need not be isolated from each other for this design's authorization goal.

This specification does not establish that the current demo deployment meets those conditions. Its documentation reports that Apptainer tools are not cut off from the network. A deployment test must verify the actual mounts, network access, and private-key protection.

## Security and failure behavior

- Compute mode must not silently fall back to unauthenticated access when required configuration is absent or an authentication service fails. Existing unauthenticated compute deployments must update their configuration.
- User-side access tokens, authorization codes, PKCE state, client credentials, compute headers, client private keys, and the compute private-key passphrase must not appear in logs or error messages. This includes development output and subprocess failures. The one exception is the single standard-output sign-in URL described in [User-side sign-in](#user-side-sign-in), which contains the PKCE state.
- For key generation and header recryption, start a short-lived Python runner without a shell. Send the compute private-key passphrase through a private pipe to the runner's standard input. Do not pass the secret in command arguments or the runner's environment, or write it to a temporary file. The runner calls the pinned Crypt4GH Python functions; the key-generation code must not change state in the web worker.
- An invalid or missing user token must not cause key creation or other protected work. A Keycloak outage must not be treated as successful authentication.
- Missing identity claims, invalid public keys, binding conflicts and unreadable, malformed or uncertain registry state must not disclose compute-key information or allow a different identity to take over a binding. An absent registry is initialized as described above, with the stated file-loss limitation.
- A missing, untrusted, expired, or otherwise rejected client certificate must not reach the Pulsar recryption operations. Trust must not extend to unrelated server certificates merely because they share an issuer.
- A client certificate identifies a holder of its private key, not a particular program. The deployment must restrict use of the private key and prevent a tool from using trusted code as an unrestricted recryption proxy.
- The compute header is sensitive authority. A trusted certificate alone does not establish that a request belongs to a particular Keycloak user.
- Temporary files used by command-line operations must be isolated in a unique, atomically created directory with restricted access for each request. Cleanup must not remove files belonging to another request. Failures must not silently leave sensitive temporary files without reporting the failure.
- TLS verification must remain enabled. The production service must not require Docker.

## Behavioral acceptance tests

1. A user signs in through Keycloak and requests compute key information. An eligible user in the configured realm succeeds without a separate role.
2. Missing, altered, inactive, expired, wrong-issuer, or wrong-audience tokens are rejected without creating a compute key. A token that meets the required checks succeeds even if the introspection response does not identify the client registration. If Keycloak is unavailable, the request fails without performing protected work.
3. The local service starts browser sign-in after its HTTPS listener is ready and refuses recryption before sign-in succeeds. It reuses a valid in-memory token, requires a service restart to sign in again after expiry, and does not persist a refresh token. The callback rejects unmatched or replayed sign-in responses. When no browser can be opened, the service prints the sign-in URL once to standard output and does not write it to logs, error messages or other output.
4. The allowed Galaxy browser origin can use the existing user flow. An unrelated origin cannot use the protected browser flow. Test applicable private-network browser behavior separately.
5. A client with the authorized certificate can use both recryption routes. A client with no certificate, an untrusted certificate, or an expired certificate cannot use them.
6. External clients cannot reach either compute listener directly and cannot use the Pulsar routes through nginx. Direct connections from the internal network still require a valid Keycloak token for compute-key requests and mutual TLS for recryption. Attempts to reach a protected route on the wrong listener fail.
7. Both entry points use the same compute-key state for the recorded demo. Command-line requests use distinct temporary directories, and cleanup does not remove another request's files. The demo does not claim general concurrent key-storage safety.
8. The opt-in integration test uses a real browser and a temporary Keycloak instance running in Docker to exercise sign-in and token checking. Other token-validation tests use controlled test responses and do not require Docker.
9. In the supported Pulsar deployment, trusted steps can access the compute header and client credentials. Tool containers cannot read the client private key, other users' protected job files, or compute headers that they do not need. Record what tool containers can reach over the network. Do not assume new restrictions on internal traffic.
10. Generate an encrypted compute key and use it to recrypt a synthetic header with a non-secret test passphrase. Verify that the value is absent from the runner's process arguments, environment, and temporary files. With development output enabled, verify that successful and failed calls do not disclose it in logs or errors.
11. A valid first claim binds the canonical public key to the validated issuer and subject. The same identity can request it again; a different subject or issuer cannot obtain its compute-key information or change the binding. Missing identity and malformed keys fail without creating a claim or compute key. Accepted formatting variations of the same key resolve to the same binding.
12. Concurrent claims by different identities through separate processes sharing the registry produce at most one winning identity. After restart and compute-key expiry or replacement on intact storage, the other identity remains denied. Simulate registry failures and interrupted claims: uncertain outcomes fail closed and an established binding on intact storage cannot be replaced. A missing registry is created on the first valid claim; an existing empty, malformed or unreadable registry fails closed without being overwritten. Check and document that loss of the registry permits a new first claim.
13. A binding-conflict response explains plausible causes without asserting an attack occurred and recommends a new keypair for new data. It does not imply that existing data can be recovered with that keypair.

## Documentation verification

Review the specification and deployment instructions for clear ownership of nginx, Keycloak, certificates, network controls used by the demo, and the Galaxy plan fix. Do not claim these controls exist until verified.

## Future work and guidance for broader deployments

- Review access rules before adding service accounts or other clients. No recryptor service account is required for the recorded demo, and the proof of concept does not claim a general service-account rejection policy.
- Consider a recryptor-specific role if not every eligible user in the realm should have access.
- Review the issue, protection, rotation, and revocation of client credentials and certificates. A public client ID alone does not prove software or device identity.
- **Internal Pulsar recryption boundary:** If Galaxy/Pulsar can securely convey a verifiable user identity to internal recryption calls, add compute-side authorization checks using that identity. To support separation between different users' jobs, the checks must authorize the requested header, compute key, job and recipient key for that user. The deployment must also protect credentials, headers, job data and trusted recryption code from other users' jobs. Identity checks alone do not establish that separation. The trusted identity mechanism remains to be confirmed. This work is not part of the proof of concept.
- Design persistent compute-key and required header storage in OpenBao, including concurrent access. Keep request-specific command-line temporary files separate from persistent storage.
- Define a consistent network policy across internal services. Send all proposed internal network restrictions, including any firewall or OpenStack rules for the two compute listeners, to BSC together as one hardening package.

## Open questions and User Check-in

- Confirm the listener bindings, the internal port, and how both entry points access the same compute-key state. Verify the pre-OpenBao registry's filesystem durability and cross-process atomicity on the intended mount. An in-process lock is not evidence of cross-process synchronization. Address persistent compute-key and header storage and its concurrency in the separate OpenBao design.
- Confirm the exact registered local callback URI and browser trust in Chrome and Safari. Sign-in starts in the one-worker service at startup.
- Confirm the Keycloak introspection response and audience configuration for the required token checks. The demo does not check the originating client registration. Service-account handling beyond the demo is future work.
- Confirm the nginx changes to send to the BSC developer and how the existing deployment prevents direct access from outside the network. Verify that direct internal access does not bypass either listener's authentication.
- Confirm the header protection and supported Pulsar isolation test with the Galaxy developer. The Galaxy developer chooses how to protect the header.
- Confirm how the compute operator will verify the private-pipe runner in the supported deployment. Use a non-secret marker until that verification is complete.

**User Check-in:** Review the committed specification and plan before implementation dispatch. Confirm material deployment details without treating unverified controls as established. If the direct certificate design is not feasible, return to the user before selecting a proxy.
