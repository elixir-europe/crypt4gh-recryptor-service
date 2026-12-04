# User-side secret storage design

**Status:** Approved by the user on 2026-12-04. Revised on 2026-12-04 to apply the user's decisions on review findings. The proposed validation design is based on source inspection; its behavior must be verified by the acceptance tests below.

## Goal and scope

Cover all user-side secrets, including Crypt4GH and TLS private keys, without disrupting export of data already encrypted for a user's key. In the EGA and Federated EGA use case, a key pair may already exist and its public key may already be uploaded. Generating a different pair does not recover data encrypted for the original key.

The design goal is to minimize persistent plaintext secrets, with documented fallbacks where a component needs a file. This does not promise protection from an attacker who controls the running user account. Existing unencrypted Crypt4GH keys remain a compatibility case. Target Linux desktop, headless Linux and macOS in the first PR; Windows is outside this PR and may need a separate one.

This work belongs in its own worktree and eventual PR. Compute-side secret storage is separate, but the current passphrase setting is shared: align the overlapping passphrase behavior in both modes and coordinate with the compute-side design. See the [preliminary discussion](2026-12-04-user-key-storage-discussion.md) for the earlier recommendations and current-code observations.

The service will not integrate with OS key stores or password managers. It will support manual passphrase entry and separate unattended secret sources, rather than build an application-managed encrypted vault. An application vault would add recovery, migration and security responsibilities.

## User-side inventory

- The Crypt4GH private key and its passphrase are secret. Public-key integrity matters even though a public key is not secret.
- The TLS leaf private key is secret; the certificate is normally public. The first PR retains the existing file workflow, which leaves the leaf key unencrypted on disk. Document and verify its existing protections; stronger storage remains future work.
- The user-side `compute_public_key_path` names a public key, not a compute private key. The inspected request flow stages a fetched compute public key for recryption; its integrity matters. Remove the unused `UserSettings.compute_public_key_path` property and stop creating the user-mode `compute_keys` directory. Preserve compute mode's `compute_keys` directory and do not automatically delete existing user directories or their contents. Coordinate temporary public-key staging with the separate header-memory-only work. This inspection did not establish that every possible user-side secret has been inventoried.
- The inspected sign-in flow keeps its token, PKCE verifier and state in process memory. Check other components and logging before concluding that they are never persisted. The README notes that a fallback sign-in URL can appear in standard output and be retained if output is redirected.
- A separate worktree is removing header files. Coordinate with that work instead of duplicating it; do not assume its changes are already present here.

## TLS trust boundary

Replacing `mkcert` or redesigning certificate issuance and browser trust is outside this specification. The [TLS and mkcert discussion](../../tls-and-mkcert.md) records the current behavior, risks and possible future approaches. Do not silently move, delete or replace an existing mkcert CA; other tools may rely on it.

## Key lifecycle

- Support existing key pairs in the Crypt4GH and OpenSSH formats that the locked Crypt4GH library can load, including unencrypted keys. Do not require users to replace an existing pair. Unsupported or malformed formats fail with guidance, without replacement. When a supported unencrypted key is detected, warn and start without a passphrase prompt. If a passphrase source was configured, report that it is not needed; do not claim it was validated.
- Keep existing private keys as files; do not automatically import, move or delete them. Store newly generated private keys as files too.
- If both user key files are missing, prompt before generating a pair. Warn that a replacement cannot recover data encrypted for the original key. If no prompt is possible, fail with guidance instead of generating a pair.
- If only one file is missing, fail with guidance and do not overwrite the remaining file.
- If generation fails, remove any key file that the failed generation created. Do not remove a file that existed before generation started.
- If both files exist but the public and private keys do not match, fail with guidance without overwriting them. Compare the canonical Crypt4GH public key bytes derived from the loaded private key with the loaded public key bytes, rather than comparing file text. Apply this to every supported private/public format combination.
- For a new pair, recommend a non-empty, user-chosen passphrase and ask the user to enter it twice for confirmation. Advise the user to save it in a password manager for later manual entry or paste. Allow the user to explicitly choose an unencrypted key, with a warning. Verify how the library represents this choice.

## Passphrase access and migration

- In user mode, prompt securely by default when a passphrase is needed. Compute mode does not prompt; see the compute-mode section below. Do not use a known default when a passphrase is unavailable; fail with guidance if a prompt is needed but unavailable.
- Support an environment variable and an operator-provided protected file as unattended passphrase sources. The existing passphrase environment setting is `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE`. Configure the secret file's path through the normal `private_key_passphrase_file` setting or `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE_FILE` environment override, following the existing configuration pattern. The path is configuration; the file contents are secret. Decode the file as UTF-8, reject invalid encoding, and remove at most one final LF or CRLF while preserving all other characters. Do not put passphrase values in command arguments or logs. Environment variables can be inherited or exposed through diagnostics. Document the operator's responsibility to restrict file access without imposing a fixed ownership or permission-mode check.
- Select the first configured source in this order: environment variable, protected file, then, in user mode only, secure prompt. Report the selected source without revealing the passphrase. If the selected source is unavailable or unreadable, fail with guidance rather than trying a lower-priority source.
- Stop supporting YAML passphrases immediately in both modes. If the mode's existing YAML configuration contains the passphrase field, fail startup with manual removal and migration guidance, even if another source is configured. Do not use, print or silently delete the value. Do not write new passphrases to YAML. Current setup can write the known default there, so existing installations may need manual cleanup even when the operator did not choose a passphrase.
- Retain the passphrase in service memory for the service lifetime. An attacker who can inspect the running process may access it. Allow three interactive passphrase attempts, then fail with a non-secret error. For an incorrect non-interactive passphrase, fail without trying a lower-priority source. Load and validate the existing key before starting the service; do not start if it cannot be unlocked or its key pair is invalid.
- Distinguish an unreadable or malformed key from an incorrect passphrase when the library allows it. If the cause cannot be distinguished reliably, report that the key could not be unlocked without claiming a specific cause. Do not log private key material, including when debug logging is enabled; inspected Crypt4GH source contains debug logs of key material and requires particular care.
- A passphrase protects a copied key only when the attacker cannot also obtain the passphrase. Unattended secret delivery requires access controls on its source and execution environment.

## Validation design and evidence

The repository locks Crypt4GH 1.7 and a specific recryptor revision. The inspected [Crypt4GH 1.7 key loader](https://github.com/EGA-archive/crypt4gh/blob/v1.7/crypt4gh/keys/__init__.py) dispatches Crypt4GH and OpenSSH private keys, and loads Crypt4GH and supported OpenSSH public keys. The [Crypt4GH parser](https://github.com/EGA-archive/crypt4gh/blob/v1.7/crypt4gh/keys/c4gh.py) and [OpenSSH parser](https://github.com/EGA-archive/crypt4gh/blob/v1.7/crypt4gh/keys/ssh.py) call the supplied passphrase callback for encrypted keys and not for unencrypted keys. Empty passphrases in Crypt4GH key generation produce unencrypted keys. This inspection establishes a candidate validation path, not tested behavior for every format, error or dependency version.

Future work: the `crypt4gh-1-8-6` branch has a separate specification for direct Crypt4GH 1.8.6 support. This design does not cover that version. If that upgrade proceeds, recheck the key loading, passphrase callback, generation and debug-logging behavior described here against Crypt4GH 1.8.6.

Use the library's loader and passphrase callback to identify whether a successfully loaded supported key requires a passphrase. An unencrypted key does not validate a configured passphrase. Load encrypted keys using the selected passphrase before service startup, derive the canonical public key from the loaded private key, and compare it with the library-loaded public key. Handle library exceptions and process exits without exposing secrets. Do not classify malformed input or an unavailable loader as unencrypted. If a key cannot be loaded or compared reliably, fail closed with non-secret guidance; do not silently skip the pair check. The existing private subprocess boundary may be used to contain library exits and sensitive diagnostics.

The inspected Crypt4GH 1.7 source logs sensitive key material at debug level. The solution must prevent those logs from reaching diagnostics or other output, including in development mode. The existing runner sends passphrases through a private stdin pipe and suppresses child output; retain equivalent protections. Verify the behavior with real supported keys and synthetic secrets before reporting it as working.

## Shared compute-mode behavior and migration

The current `private_key_passphrase` setting is shared by user and compute modes. Apply the shared passphrase rules to both: reject YAML passphrase values before rewriting, remove the known default, report the selected source without its value, and do not silently fall back on failure. Keep the selected passphrase in service memory and protect it from arguments, YAML and logs.

Compute mode does not support a passphrase prompt. It uses the environment variable, then the protected file. If neither is configured, compute startup fails with guidance, also when an interactive terminal is available; this is an intentional migration change. The reason is that compute mode has no single key to validate a typed passphrase against at startup, and stored compute keys stay in use for up to their expiry period. Validating an unattended compute passphrase against existing compute keys belongs to the compute-side design. Coordinate this shared behavior with the separate compute-side secret-storage work so the designs and eventual PRs do not conflict.

For each mode, inspect its existing YAML for the passphrase field **before** any startup rewrite, even if an environment variable overrides it. If present, stop without using, logging or deleting the value; instruct the operator to remove the field and provide the original passphrase through a supported source. Existing keys created with the old default still need that original passphrase. Once removed, startup must not write it back. The file-path setting may be persisted because its value is a path, not the passphrase.

The user key lifecycle rules above, including prompting before creating a missing user pair and comparing that pair at user-service startup, do not by themselves specify compute key lifecycle or OpenBao behavior. Compute keys are created and looked up separately; the compute-side design owns their generation, storage and recovery. Do not silently apply the user-pair generation prompt to compute requests.

### User Check-in

The user approved this specification on 2026-12-04. Review later revisions and the source-inspection limits before starting an implementation plan. If testing shows the proposed loader or pair comparison cannot satisfy these requirements, stop and return to the user rather than silently weaken them.

## Behavioral verification to define

The eventual plan must test real supported Crypt4GH and OpenSSH keys, protected and unencrypted, including correct and incorrect passphrases, malformed and unsupported files, and matching and mismatched public keys. It must cover generation consent and refusal; missing and incomplete pairs; the explicit unencrypted choice; password-manager guidance; three interactive attempts; unattended sources, source priority, file decoding and failures; and rejection and manual removal of user YAML values before rewriting. Check that unencrypted keys do not claim passphrase validation, that no failure overwrites key files, and that a failed generation removes only the files it created.

For both modes, test removal of the known default, source priority and failure without silent fallback, protected-file decoding, rejection of legacy YAML before any rewrite, no passphrase persistence, and non-interactive startup with and without an unattended source. Verify that compute mode never prompts and fails with guidance without an unattended source, also when a terminal is available. Verify user-mode setup does not create `compute_keys`, preserves existing user directories, and still supports recryption; verify compute-mode setup still creates and uses its `compute_keys` directory. Test that secrets and private key material do not appear in arguments, logs, including debug logs, or newly written YAML. Verify unrelated compute settings and key-generation and recryption behavior remain intact, and coordinate the compute-side storage integration. Check TLS leaf-key protections without changing the existing workflow. Run platform-dependent checks in their authorized environments and report any limits. These tests are future acceptance work; they were not run during this design discussion.
