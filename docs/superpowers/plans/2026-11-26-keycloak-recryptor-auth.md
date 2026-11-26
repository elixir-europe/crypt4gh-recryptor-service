# Keycloak Authentication for the Compute Recryptor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Maestro dispatches implementation after approval; follow the assigned implementer's role rules.

**Goal:** Require Keycloak authentication for compute-key requests and a trusted client certificate for Pulsar header recryption without passing the user's token to Pulsar.

**Architecture:** Keep the existing header-only API and use separate compute HTTPS entry points with one shared source of compute-key state. A one-worker local recryptor owns the browser sign-in and its in-memory token. The recorded demo exercises the entry points in sequence; durable key storage and concurrent access are separate OpenBao work.

**Tech Stack:** Python 3.10+, FastAPI, Uvicorn, HTTPX, Typer, pytest, Crypt4GH, Keycloak, nginx, Ansible, OpenStack, Galaxy and Pulsar.

**Spec:** [Keycloak authentication for the compute recryptor](../specs/2026-11-26-keycloak-recryptor-auth-design.md), revision `2d0b582`.

**Status:** Draft for user review. This plan does not authorize implementation.

## Global Constraints

- TLS verification must remain enabled. The production service must not require Docker.
- The proof of concept does not require a separate Keycloak role.
- The user signs in again when the token expires or the local service restarts.
- Compute mode must not silently fall back to unauthenticated access when required configuration is absent or an authentication service fails.
- User-side access tokens, authorization codes, PKCE state, client credentials, compute headers, and client private keys must not appear in logs or error messages.
- Command-line operations must use a unique temporary directory for each request and clean it up after use.
- A separate Keycloak role, per-job authorization, OpenBao integration, and changes to Galaxy grants are outside this specification.

## Before Implementation

**User Check-in:** Approve this plan and review the interface-defining test scenarios below before Maestro dispatches implementation. Confirm the spec's open decisions with the relevant owners. The revised spec records the demo scope and operator responsibilities; it does not record a port, callback address, verified introspection claims, or a deployment isolation result. Do not treat an unconfirmed value or control as a decision.

| Confirm with | Evidence or decision needed |
|---|---|
| Recryptor developer and deployment operators | Two listener bindings, the available internal port, and how both services will use the same compute-key directory, index and settings. Agree which entry points, if any, expose `GET /info` or other non-sensitive routes. An in-process lock is not a cross-process guard. |
| Recryptor and Galaxy developers | Exact registered callback URI, browser trust, supported browsers, PR #3 or its reviewed equivalent, and the CLI-to-service boundary for starting sign-in in the worker that receives the callback and serves later requests. |
| Keycloak/Ansible developer | Public and confidential client registrations, HTTPS introspection contract and authoritative issuer, expiry and audience claims. Confirm whether the expected user-side client registration can be checked reliably. If not, record that limitation for user review; do not guess a claim or silently weaken the issuer or audience checks. No broad service-account policy is implied. |
| BSC nginx owner and deployment operators | Public route and upstream scope, verified upstream TLS, trust for the authorized Pulsar client certificate, whether an OpenStack rule is needed, and how direct backend access is prevented. BSC applies the nginx change manually. |
| Galaxy/Pulsar developer | The plan-location fix, where trusted code gets the certificate and key, and the actual supported container and network isolation checks. Deployment evidence is required before making the end-to-end security claim. |

**User Check-in:** If the two-entry-point design cannot enforce these boundaries with the available TLS server and deployment, stop. Discuss a non-bypassable proxy with the user before selecting it. Do not substitute an internal proxy in this plan.

## Task 1: Split and Protect the Compute Entry Points

**Files:** Modify `src/crypt4gh_recryptor_service/{app,compute,config,main,cert}.py` and `tests/test_compute_routes.py`. Add `src/crypt4gh_recryptor_service/compute_auth.py` for the Keycloak boundary and `tests/test_compute_auth.py` for token and listener behavior. Keep request and response models in `src/crypt4gh_recryptor_service/models.py` unchanged unless the user approves a contract change.

**Interfaces:** The public compute app accepts `POST /get_compute_key_info` with `Authorization: Bearer <access token>`. The internal compute app accepts `POST /recrypt_header_to_job_key` and `POST /recrypt_header_to_user_key` only after verified client TLS. Both use the same compute-key files and index. Existing JSON request and response fields, including `crypt4gh_compute_keypair_id`, remain the contract. Tasks 2 and 4 consume these interfaces.

- [ ] **Write the first end-to-end failing test.** Start both loopback HTTPS listeners with disposable test credentials and one temporary compute state directory. Use a controlled Keycloak HTTP response for an eligible realm user with no extra role. Request a compute key on the public listener. Use the returned key ID and a synthetic header with the authorized client certificate on the internal listener. Verify the returned key ID and a header usable by the intended recipient. Use the job-key route first, then add the user-key route. Keep the TLS handshake real; an ASGI-only test cannot prove certificate enforcement.
- [ ] **Write the denial and configuration tests.** For the key-information route, cover missing, altered, inactive, expired, wrong-issuer, and wrong-audience tokens; an invalid or incomplete introspection response; and an unavailable Keycloak. Cover a wrong registration if the agreed claims make it verifiable. Send a valid key-information payload and assert that each denial leaves the test key store and index unchanged. Cover absent required auth or trust configuration at startup. For TLS, cover no certificate, untrusted and expired certificates, and an unrelated server certificate; none may reach recryption. Send otherwise authorized requests to the wrong listeners and verify that the protected operations are not exposed there. Check with synthetic values that authentication and recryption errors do not disclose tokens, confidential client credentials, compute headers, or private keys in responses or logs.
- [ ] **Verify red**, then implement the minimum split and authentication checks. Keep Keycloak checks outside Crypt4GH and run them before protected work on every key request. Use the confidential client only for introspection, not Keycloak administration. Enforce client TLS at the internal listener against the approved narrow trust policy; do not use a caller-supplied header as evidence of a verified certificate. Keep secrets out of generated configuration and error output. Keep existing key and index behavior covered through the appropriate authorized app.
- [ ] **Verify green and refactor.** Run `uv run --locked pytest tests/test_compute_routes.py tests/test_compute_auth.py`. Keep most tests independent of a live Keycloak instance. Retest after the refactor checkpoint and record the difference between listener-level proof and the deployment proof in Task 4.

## Task 2: Sign In from the Local CLI and Use the Token in User Mode

**Files:** Modify `src/crypt4gh_recryptor_service/{app,config,exchange,main,user}.py`; add `src/crypt4gh_recryptor_service/user_auth.py`, `tests/test_user_auth.py`, and the opt-in `tests/integration/test_keycloak_browser.py`. Update `README.md` for the sign-in workflow. Build on [PR #3](https://github.com/elixir-europe/crypt4gh-recryptor-service/pull/3) or its reviewed equivalent instead of duplicating its CORS rules.

**Interfaces:** The CLI starts browser authorization-code sign-in with PKCE for the public client. The verified local callback completes one pending sign-in in the running worker. The existing `POST /recrypt_header` behavior uses that worker's valid token only for the HTTPS compute-key request from Task 1. Neither the user-facing response nor Pulsar receives the token.

- [ ] **Write failing local flow tests.** Drive CLI initiation, callback, and the existing user route against one running user service. Use controlled Keycloak exchanges for the fast suite. Assert that a successful sign-in serves later key requests without another sign-in; a restarted worker or an expired token requires sign-in. Verify the token and refresh credentials are not written to disk. Reject unsolicited browser initiation and unmatched or replayed callbacks. Check that failures and access logs omit synthetic token, code, PKCE state and verifier values. Verify the configured Galaxy origin can use the existing flow and an unrelated origin cannot.
- [ ] **Verify red**, then implement the approved callback and CLI-to-service design with one user worker. Keep tokens and pending state in memory, and discard refresh credentials. Do not reuse the local browser-service TLS key for Pulsar. Preserve the configured Galaxy origin boundary; CORS alone does not authorize starting or completing sign-in. Keep TLS verification on for Keycloak and compute requests.
- [ ] **Verify green and refactor.** Run `uv run --locked pytest tests/test_user_auth.py`. Keep the browser test skipped unless `RUN_KEYCLOAK_BROWSER_TEST=1` is set. With the fixtures and demo registrations in place, run `RUN_KEYCLOAK_BROWSER_TEST=1 uv run --locked pytest tests/integration/test_keycloak_browser.py` against real local Keycloak and the Task 1 listener. Document the required fixture configuration alongside the command. Use the CLI to open the browser, sign in, and observe a successful authorized compute-key request. Record browser names and versions and the applicable private-network permission and preflight results separately. A temporary Keycloak container is optional for local testing, not a production dependency.

## Task 3: Isolate and Clean Up Crypt4GH Command Files

**Files:** Modify the command and file handling in `src/crypt4gh_recryptor_service/{crypt,storage,compute,user,util}.py` as needed. Add `tests/test_command_tempfiles.py`.

**Interfaces:** Requests keep the same response payloads. Each request owns its command staging files; it never owns another request's files or the shared compute-key store. Persistent key and index data are not temporary artifacts.

- [ ] **Write failing isolation and lifecycle tests.** Exercise two overlapping command requests with identical input in a temporary test root. Observe distinct private staging directories. When one finishes, verify that its files disappear and the second still has its files. Test successful responses, command failure, cancellation, and cleanup failure. Assert cleanup failures are reported without printing sensitive content or raw command output. Keep the real file lifecycle in the tests; use a controlled command runner only when the test needs to force overlap or a failure. Confirm that persistent key files and the index remain accessible to both entry points.
- [ ] **Verify red**, then stage command inputs and outputs in per-request private directories. Read the required result before cleanup, also clean up when the operation fails, and use the existing persistent paths only for data that must outlive the request. Report cleanup failures without disclosing secrets. Do not treat this isolation as a fix for concurrent compute-key storage.
- [ ] **Verify green and refactor.** Run `uv run --locked pytest tests/test_command_tempfiles.py tests/test_compute_routes.py tests/test_user_auth.py`. Confirm that the recryption payloads remain compatible.

## Task 4: Verify and Record the Supported Deployment

**Files:** Update `README.md` and add `docs/keycloak-demo-deployment.md`. The Keycloak/Ansible and Galaxy/Pulsar owners make changes in their own repositories through reviewed PRs. Prepare an nginx proposal for manual application by BSC; this plan does not assign the recryptor developer access to BSC or OpenStack.

**Interfaces:** Public requests follow the existing login-node nginx path. Trusted Pulsar code uses the internal HTTPS entry point with a separate client certificate and key. Only trusted steps can use those credentials and the protected job plan. Both paths use the same verified compute-key state.

- [ ] **Review the operator handoff before changes.** The Keycloak/Ansible developer supplies the demo instance, client registrations, scoped introspection credential, narrowly trusted client certificate, and protected secret provisioning. BSC applies the reviewed nginx proposal. The deployment operator confirms or applies any necessary OpenStack restriction and checks that the compute backend cannot be reached through an unintended path. The Galaxy/Pulsar developer fixes plan exposure and limits use of the client key to trusted steps; the client certificate is not the Pulsar server certificate.
- [ ] **Verify with synthetic jobs on the supported deployment.** Start with a sequential sign-in, key request through nginx, and a successful call to each recryption route with the same compute key ID. Confirm that the public path does not serve recryption and the internal path does not serve key information. Verify the actual trusted and tool-container mounts, permissions and network restrictions. Trusted steps can use the plan and certificate. Tools cannot read the client private key, other users' protected job files and plaintext, or compute headers they do not need. Verify protected Galaxy-to-Pulsar and onward transfers, and that tools cannot use trusted code as an unrestricted recryption proxy. Record the deployment and test results without recording secret values. Do not infer network isolation from configuration alone.
- [ ] **Verify the recorded-demo retry runbook.** Do not retry automatically. The demo operator stops further demo requests and coordinates with the compute operator after a failure that might leave key state inconsistent. The compute operator confirms that both listeners are healthy, use the same state directory and settings, and have no demo requests in flight. For a referenced key, check that its ID and index agree with the expected user-key association and that the complete, readable keypair is within the configured validity window. For a failed initial key request without a returned ID, check for a partial keypair or inconsistent index for the intended public key. Use protected operator access and record only a redacted result. If state is missing for a referenced key, inconsistent, expired, or uncertain, stop the retry and investigate; any new key and dataset authorization are a new attempt, not a recryption retry. If the operator clears the retry, the original authorized caller retries once in sequence with valid credentials. Authentication or input errors require correction, not repetition. Exercise the proceed and stop decisions in the demo runbook; do not claim general concurrency safety.
- [ ] **Review documentation and evidence.** Document configuration migration without leaving an unauthenticated fallback or requiring Docker. Name the owners for Keycloak, nginx, certificates, network rules and the Galaxy plan fix. Distinguish the recorded demo from a general deployment; do not claim device identity, Keycloak-to-keypair binding, or inter-job isolation for jobs of the same user. Record OpenBao, credential lifecycle, role and service-account policy as follow-up work, not part of this release.

**User Check-in:** Offer the user first review and a manual demo. Review the recryptor and deployment evidence separately. If proxy, network, certificate or container-isolation evidence is missing, keep the end-to-end security claim open.

## Verification and Handoff

- [ ] For each executable slice: show the expected failing behavior, make the smallest change that passes, record the standalone refactor checkpoint, and rerun the relevant tests. Keep ordinary automated tests Docker-free and the live browser test opt-in. Run `uv run --locked pytest` for the final ordinary suite.
- [ ] Check spec acceptance coverage: Task 1 covers tests 2, 5 and the listener portion of 6 and 7; Task 2 covers tests 1, 3, 4 and 8; Task 3 covers temporary files in test 7; Task 4 covers tests 6, 7 and 9 in the supported deployment and the separate documentation verification.
- [ ] Review changed behavior with the user and run the applicable pragmatic-programmer and clean-code checks before marking the feature done. Record the commands, results, manual observations, and any checks that the deployment owners still need to run.
