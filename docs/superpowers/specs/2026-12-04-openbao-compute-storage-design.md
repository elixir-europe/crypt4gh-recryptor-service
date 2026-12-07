# OpenBao compute storage design

## Status and scope

This proposed design is for review. It replaces compute-side persistent key and claim files with OpenBao. The first release supports multiple service processes on one host using one OpenBao instance. It assesses, but does not claim support for, multiple service hosts. OpenBao is the only new service dependency; Keycloak and the existing network services remain required.

User-side private-key storage and removal of temporary header files are separate work. User public keys received by compute are in scope because compute needs them for claims and recryption. This design does not require migration of existing file-backed state. Existing file-backed compute IDs will not resolve after cutover; operators must start with a fresh namespace and treat previous IDs as invalid. Future migration between OpenBao deployments is an assessment, not a promised feature.

## Current behavior and goals

The compute service binds a canonical user public key to the first authenticated `(issuer, subject)` in a local registry. It stores compute keypairs and their lookup index in files. A process-local asyncio lock protects key creation only within one process. The registry uses a separate filesystem lock. A missing registry can be mistaken for a new installation. The current runner requires key and header paths. The existing authentication and Pulsar boundaries remain in force; OpenBao does not prove user-key possession or isolate jobs.

Use OpenBao KV v2 as the authority for claims, compute keys and their metadata. Concurrent requests must not change an established claim, expose incomplete keypairs, or lose issued keys. Do not introduce a separate database service. Preserve the existing API's valid, unknown and expired key behavior, except that IDs change format and old file-backed IDs are unsupported.

## Options assessment

| Option | Benefits | Costs and decision |
| --- | --- | --- |
| OpenBao KV v2 authoritative per-user records | One service dependency; version-checked writes coordinate processes; key and claim changes share a record. | Records grow and version history contains secrets. Chosen for the first release. |
| OpenBao secrets plus a separate transactional database | Database transactions can coordinate related records and indexes. | Adds a service and recovery boundary. Rejected for this scope. |
| Files with Python locks and rollback | Fewer external services. | A Python asyncio lock is process-local; filesystem locks and crash recovery need explicit guarantees. It does not meet the OpenBao direction. |

KV v2 check-and-set (CAS) applies to a record version, not an arbitrary group of records. A Python lock may reduce duplicate work but cannot provide the cross-process correctness guarantee. A Python rollback cannot undo an uncertain remote write safely without rereading the authority. See [OpenBao KV v2](https://openbao.org/docs/secrets/kv/kv-v2/). Validate the selected OpenBao version and its CAS behavior in integration tests.

## Authoritative record and lookup

Canonicalize and validate the submitted user public key as today. Use a cryptographic digest of the canonical key as the record locator. Each record contains a schema version, the canonical public key, the first claimant's issuer and subject, all issued compute keypairs and their expiration times, and the current pair's ID. A pair includes matching public and private key material. Verify the stored canonical key matches the submitted key before accepting an existing record; fail closed on corruption or a digest collision.

New compute IDs encode the record locator and a cryptographically random pair identifier, in a validated, bounded format. The ID is an opaque API value, not a credential. The locator can correlate requests for the same public key and can be guessed from a known public key; it must not contain the identity or secret key material. Lookup reads that one record and checks the exact pair ID. Unknown IDs return the existing unknown-key response; expired IDs return the existing expiration response. Do not trust client-provided path fragments without strict validation.

The record is the sole authority. No separately updated index or local file may decide ownership or key identity. A malformed, unreadable, deleted, or otherwise uncertain existing record fails closed. KV v2 soft deletion and metadata must not be treated as a fresh record. The application identity must not have delete, destroy, metadata-delete, or policy administration privileges. Operators must protect those operations and monitor them. An administrator can still destroy a record or restore an old snapshot; OpenBao alone cannot detect all such loss or rollback. Known loss or rollback requires the operator to stop service and recover or explicitly reset the namespace, with its security consequences documented. Do not claim protection against an undetected administrator deletion or stale restore.

## Atomic operations and failure behavior

1. **First claim:** Create a complete record with CAS zero. A competing creator rereads the winner and verifies its identity. The same identity may continue; another receives a conflict. A timeout is an uncertain outcome: reread before retry and fail closed if the result cannot be established. A fresh namespace is provisioned deliberately; absence of an individual record is not proof against prior administrative deletion.
2. **Create or reuse:** Read the record and its version. If its current pair meets the existing minimum-expiry rule, return it. Otherwise generate a candidate pair privately and submit a complete updated record with CAS on the observed version. Only return an ID after confirming that exact pair is committed. On a conflict, discard the candidate and reread. On an uncertain write, reread and check the candidate ID before deciding whether to retry. Bound retries and return an unavailable error when consistency cannot be established.
3. **Rotation:** Publish the new pair and current pointer in one CAS update. Retain previously issued pairs and their original expiration until they are no longer usable. Competing rotations use the same conflict and uncertain-outcome rules. A pair must never be returned before its private material and metadata are committed together.
4. **Recryption lookup:** Read one complete version and resolve the requested pair, its expiration and the user public key from it. A concurrent rotation cannot change the meaning of an issued ID. A key that was valid when accepted may finish that operation; expiration blocks new operations under the existing minimum-expiry rule.
5. **Retirement:** Do not implement automatic destruction in the first release. Retain expired pairs and document the growth and exposure cost. Any future pruning must account for in-flight requests, KV history, backups, and the difference between soft deletion and destruction.
6. **Outages:** Denied access, sealed or unavailable OpenBao, malformed records, and unresolved timeouts fail closed. Never fall back to local key or claim files. Do not log secret material, tokens, headers, raw OpenBao responses, or passphrases.

## Secrets, operations and deployment

Compute private key material and the Keycloak introspection client secret are stored in OpenBao. Provision the client secret separately from user records; startup or requests fail closed if it is unavailable. TLS private keys, OpenBao's own storage and unseal material, and the bootstrap credential remain deployment inputs; OpenBao cannot protect its own bootstrap secret without an independent trust source. Document their protection, TLS verification, least-privilege policies, token renewal and revocation, and restricted service identity. Never embed credentials in URLs, logs, or command arguments.

The Crypt4GH runner currently consumes paths. Retrieving a private key from OpenBao does not make the cryptographic operation non-exportable. Assess the actual library interface and prefer passing secret bytes through a private channel. If a path is required, use a restricted per-operation staging location, report cleanup failures, and document crash residue, memory, swap and same-identity access risks. Do not claim secure deletion. The separate header work controls header staging; this specification does not require retaining headers in OpenBao.

Use one explicitly provisioned KV v2 mount and namespace per deployment. Require TLS with verified server identity, an appropriate OpenBao authentication method, and a least-privilege service policy. The operator owns availability, initialization, unseal, backup, recovery, upgrades, and access audit configuration. Audit output and OpenBao path names may disclose metadata. Confirm OpenBao audit and storage settings for the selected deployment before use. Do not claim multi-host safety until testing covers shared OpenBao consistency, authentication, failover, timeouts and cross-host operation.

KV v2 retains prior versions. Set and document an operator-reviewed retention policy; limiting versions may destroy recovery material while retaining versions increases secret exposure. Protect backups and account for retained copies when discussing deletion. A restore can roll back first claims or remove issued pairs. Before resuming after a restore, the operator must assess the restored snapshot against independently protected recovery evidence. If that evidence is unavailable, do not assert that ownership or issued-key continuity is preserved. Backup and restore procedures must be tested in the actual deployment; cross-instance migration is deferred if those guarantees cannot be established.

## Behavioral acceptance and verification

- Test canonical key variants, valid first claim, repeat claim by the same identity, and rejection of a different issuer or subject. Invalid keys and identities make no protected changes.
- Race independent processes claiming one key as different identities against real OpenBao: at most one identity wins, including after restart. Test same-identity simultaneous creation and rotation: all successful responses resolve to complete committed pairs, and old unexpired IDs continue working.
- Inject CAS conflicts, timeouts before and after commit, lost responses, corrupted records, deleted versions, permission denials and OpenBao outages. No ambiguous result may return a false success or authorize a different claimant. Test bounded retry behavior.
- Exercise both recryption routes with issued keys, mismatched IDs, unknown IDs and expired IDs. Check the existing listener authentication and error contracts remain intact. Test an operation overlapping rotation and the expiration boundary.
- Verify that access controls deny the service deletion and administrative operations; test provisioning, secret retrieval and fail-closed startup. Use synthetic values to check subprocess arguments, environment, logs, errors and temporary files for secret leaks. Verify cleanup and crash-residue limitations separately.
- Run a real OpenBao integration suite in an authorized environment, with concurrent separate processes and restart. Do not treat mocks as proof of OpenBao CAS, storage durability, TLS, authentication or recovery. Run applicable repository tests and record unavailable deployment checks.
- Review documentation for namespace initialization, invalidated old IDs, bootstrap ownership, version retention, loss and rollback risks, backup and restore, single-host scope, and the deferred cross-instance migration assessment.

## Revision after the rebase onto main (2026-12-07)

On 2026-12-07 this branch was rebased onto `main` at `9ffa8ca`. That `main` contains the header-memory-only work, the runner refactor and the user key storage work. The user made these decisions on 2026-12-07:

- **Headers stay in memory.** Compute recryption gives the header, the compute key material and the encryption public key to the runner through its stdin pipe, and gets the recrypted header from stdout. Compute recryption writes no request file.
- **Passphrase source.** Compute uses the passphrase that `main` selects at startup (the environment variable or the protected file; never empty). It is no longer a setting.
- **No `compute_keys` directory.** Neither mode creates `compute_keys`. An existing directory is left as it is. This replaces Task 4 of the user key storage plan on `main`.
- **Compute passphrase check.** The user key storage design on `main` leaves this check to this design. See the next section.

## Compute passphrase check

A wrong compute passphrase must stop compute startup. Without this check, it fails only when a stored key is used, as a server error, and new keys would be made with the wrong passphrase.

The service identity has no `list` capability, so it cannot find existing claim records at startup. Compute therefore keeps one check record at `<prefix>/passphrase-check`. The record contains a schema version and a Crypt4GH key pair whose private key is encrypted with the compute passphrase.

1. At startup, after it reads the Keycloak client secret and before a listener accepts requests, compute reads the check record.
2. If the record exists, the runner confirms that the passphrase unlocks its private key and that the key pair matches. If not, startup stops with a message that contains no secret.
3. If OpenBao confirms that the record does not exist, compute makes a key pair with the passphrase and writes the record with CAS zero. After a conflict or an uncertain write, compute reads the record again and checks it as in step 2.
4. A malformed record, a deleted or destroyed version, or an unavailable OpenBao stops startup. Compute never replaces an existing check record.

The service policy gains `create` and `read` on the data path of this one record, and `read` on its metadata path, so that compute can tell absence from deletion.

Limits: the check does not cover claim records that were written with another passphrase before the check record existed. Changing the passphrase is not supported; keys in existing records stay encrypted with the old passphrase. To change it, start with a fresh namespace, as in the cutover. If an operator deletes the check record, the next startup creates a new one with the passphrase it has.

## User Check-in

The user will review the specification and plan after their reviews. Do not start implementation or deployment before that approval. Resolve material review findings and explicitly record any remaining limitations.
