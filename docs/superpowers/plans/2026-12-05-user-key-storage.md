# User-side Secret Storage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Follow the assigned implementer's role rules.

**Goal:** Remove the known default passphrase and passphrases stored in YAML or `.env`, validate the user key pair before the user service starts, and make key generation safe for existing EGA key pairs.

**Architecture:** One passphrase-source module selects the environment variable, the protected file or, in user mode only, a secure prompt. A legacy-secret check reads the mode's YAML and `.env` before `setup_files` rewrites anything. A new key-pair inspection operation in the existing private subprocess runner loads keys with the locked Crypt4GH library, detects encryption through the passphrase callback and compares public keys. User startup uses these parts before it starts the HTTPS service. Compute mode uses only the unattended sources and keeps its own key lifecycle.

**Tech Stack:** Python 3.10+, Typer, pydantic-settings, PyYAML, Crypt4GH 1.7, the locked `crypt4gh-recryptor` revision and pytest.

**Spec:** [User-side secret storage design](../specs/2026-12-04-user-key-storage-design.md), revision `8324a37`.

**Status:** The user approved this plan on 2026-12-05. It was revised the same day to apply review fixes; the revision is for user review. On 2026-12-06, after Task 3, this branch was rebased onto `main` with the header-memory-only work; the coordination table and Task 5 reflect it. On 2026-12-07, it was rebased onto `main` at `82111e3`, which refactors the runner and compute recryption; the coordination table reflects it.

## Global constraints

- Passphrases and private key material must not appear in command arguments, logs (including debug logs and development mode), error messages, YAML or other output. Tests use synthetic, non-secret values.
- No failure may overwrite or delete an existing key file. A failed generation removes only the files that it created.
- If a selected passphrase source fails, startup fails with guidance. It does not try a lower-priority source.
- The TLS file workflow and mkcert behavior do not change.
- Keep the existing test command: `uv run --locked pytest`. Tests that need a terminal use a real pseudo-terminal. Tests that start the service use real Crypt4GH and OpenSSH keys.
- This plan does not cover Windows, OS key stores, compute key storage or OpenBao.

## Before implementation

**User Check-in:** Review this plan and the interface-defining tests in Tasks 1 and 2 before implementation continues past them. Confirm the coordination items below.

| Coordinate with | Item |
|---|---|
| `header-memory-only` (merged into `main` at `b721998`; this branch was rebased onto it on 2026-12-06) | Headers pass through runner pipes and are not written to files. User recryption stages the fetched compute public key in a temporary per-request directory under `headers/`. Keep the signature of `crypt._run_crypt_runner(operation, arguments, passphrase, **secrets)`, which tests replace. |
| Runner refactor (on `main` at `42a5fb7` and `82111e3`; this branch was rebased onto it on 2026-12-07) | The runner sends operations through a table in which each operation returns its output or raises `OperationFailed`. Key-pair inspection gives its result only as a nonzero exit status, so it stays a separate check before the table. Compute recryption takes the passphrase from the request dependency as an argument, because `settings.private_key_passphrase` is removed. |
| `secure-storage-design` worktree (compute-side design) | The shared passphrase rules in compute mode, the removal of the compute prompt and the future check of an unattended compute passphrase against existing compute keys. Agree on which PR lands first. On 2026-12-07 that branch creates `compute_keys` only in user mode, because compute keys move to OpenBao; this is the opposite of Task 4. The user decided on 2026-12-07 to keep Task 4 as planned and to resolve the difference when the branches meet. |
| `crypt4gh-1-8-6` branch | Future work only. If that upgrade proceeds, rerun Task 1's tests against Crypt4GH 1.8.6. |

## File structure

| File | Responsibility |
|---|---|
| `src/crypt4gh_recryptor_service/crypt_runner.py` | Add an `inspect-keypair` operation. Keep the private stdin pipe. |
| `src/crypt4gh_recryptor_service/crypt.py` | Call the new operation and map its exit statuses to non-secret results. Remove inherited logging configuration from the child environment. |
| `src/crypt4gh_recryptor_service/passphrase.py` (new) | Select and read the passphrase source for a mode. Report the source without its value. |
| `src/crypt4gh_recryptor_service/legacy_secrets.py` (new) | Detect a passphrase in the mode's YAML or `.env` before any rewrite. |
| `src/crypt4gh_recryptor_service/user_keys.py` (new) | User key pair startup: validation, generation consent, generation and cleanup. |
| `src/crypt4gh_recryptor_service/config.py` | Remove the known default and the `private_key_passphrase` field from the settings model. Add `private_key_passphrase_file`. Remove `UserSettings.compute_public_key_path`. Create `compute_keys` only in compute mode. |
| `src/crypt4gh_recryptor_service/main.py` | Call the legacy check before settings are loaded for the first time, then select the passphrase, then run user key startup before the service starts. Make the selected passphrase available to the services. |
| `src/crypt4gh_recryptor_service/{user,compute}.py` | Use the selected passphrase instead of `settings.private_key_passphrase` for user recryption and for compute key generation and recryption. |
| `README.md` | Passphrase sources, migration from YAML and `.env`, the unencrypted-key warning and the TLS leaf-key protections. |
| `tests/test_key_inspection.py`, `tests/test_passphrase_sources.py`, `tests/test_user_key_startup.py` (new); `tests/test_config_persistence.py`, `tests/test_user_recryption.py`, `tests/test_command_diagnostics.py`, `tests/test_compute_routes.py` | Behavior tests listed in each task. |
| `tests/test_user_auth.py`, `tests/test_compute_listeners.py`, `tests/integration/test_keycloak_browser.py` | Move these tests from the `private_key_passphrase` setting to the new passphrase sources. Keep what each test covers. |

## Task 1: Inspect a key pair through the private runner (tracer bullet)

This task tests the spec's source-inspection claims first. If the result does not satisfy the spec, stop at the User Check-in below.

**Interface:** An `inspect-keypair` runner operation takes the private and public key paths as arguments and the passphrase on the private stdin pipe. It reports one of these results through its exit status, with no output: unencrypted and matching; encrypted, unlocked and matching; not matching; could not unlock; unreadable, malformed or unsupported. `crypt.py` exposes one function that returns the result. If the library cannot tell a wrong passphrase from a damaged key, the result is "could not unlock" with no specific cause.

- [ ] **Write failing tests** with real keys. Cover Crypt4GH and OpenSSH private keys, encrypted and unencrypted, with Crypt4GH and OpenSSH public keys in every supported combination. Cover correct and incorrect passphrases, matching and mismatched public keys, and malformed, unsupported and unreadable files. Check that an unencrypted key never calls the passphrase callback, so a configured passphrase is not reported as validated. Check that malformed input is never reported as unencrypted.
- [ ] **Write failing secrecy tests.** Run the operation with debug logging forced on in the child and with `C4GH_LOG` set to a logging configuration that writes to a file. The locked library reads `C4GH_LOG` and logs private key material at debug level. Check that no synthetic passphrase or private key bytes appear in parent output, logs, the log file or the exception text. Extend the existing generation test in `tests/test_command_diagnostics.py` with the same `C4GH_LOG` case.
- [ ] **Verify red**, then implement the operation and remove inherited logging configuration from the child environment. Keep the existing pipe and output suppression.
- [ ] **Verify green, then refactor.** Record the refactor checkpoint result. Rerun `uv run --locked pytest tests/test_key_inspection.py tests/test_command_diagnostics.py tests/test_crypt_exit_codes.py`.

**User Check-in:** If the loader or the public-key comparison cannot satisfy the spec, stop and return to the user. Do not weaken the requirements.

## Task 2: Passphrase sources and legacy secrets (both modes)

**Interface:** `passphrase.py` returns the selected passphrase and a source label (`environment`, `file` or `prompt`) for a mode. Order: environment variable `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE`, then the file named by `private_key_passphrase_file` or `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE_FILE`, then the prompt in user mode only. Read the passphrase variable from the process environment only, not through the `.env` loader. A set but empty variable is a configured source with an empty passphrase. After reading the variable, remove it from `os.environ`. `legacy_secrets.py` fails startup with removal and migration guidance when the mode's YAML has the passphrase field or the `.env` file that the mode reads has the passphrase variable. It reads these files directly and runs before settings are loaded for the first time, including loads at module import such as `user.py:12`. Reason: after the field is removed from the settings model, loading settings from a file that still contains it raises a pydantic `ValidationError` whose text includes the value. A source-level check with a synthetic value confirmed this.

The selected passphrase reaches user recryption and compute key generation and recryption without a settings field. Keep it in memory only.

- [ ] **Write failing tests** for both modes:
  - Source order, and failure without fallback when the selected source is missing or unreadable.
  - An empty environment variable is a configured source. After it is read, the variable is no longer in the process environment, also when its value is empty and through the compute entry point.
  - File decoding: UTF-8 only, invalid encoding rejected, at most one final LF or CRLF removed, all other characters kept.
  - A YAML passphrase field fails startup before any rewrite, also when the environment variable is set. The YAML file is unchanged afterwards and the value is not printed. This includes the known default value.
  - A `.env` passphrase variable fails startup the same way. Other `.env` settings still load.
  - Start the real `user` and `compute` commands with a synthetic passphrase in YAML and, separately, in `.env`. The value appears in no output, traceback or log.
  - No passphrase is written to YAML. The file-path setting may be written. The known default no longer exists.
  - The startup message names the source and never the value.
  - Compute mode never prompts. Without an unattended source, compute startup fails with guidance, also when a pseudo-terminal is attached.
  - Compute regression in `tests/test_compute_routes.py`: with the passphrase from the environment variable and, separately, from the file, compute key generation and both recryption routes still work.
  - Replace the existing `tests/test_config_persistence.py` cases that depend on the old passphrase behavior. Keep the `keycloak_client_secret` cases unchanged.
  - Move `tests/test_user_auth.py`, `tests/test_compute_listeners.py` and `tests/integration/test_keycloak_browser.py` to the new passphrase sources. Each test keeps its coverage.
- [ ] **Verify red**, then implement both modules, the `config.py` changes and the passphrase connection in `main.py`, `user.py` and `compute.py`. Call the legacy check before settings are loaded for the first time.
- [ ] **Verify green, then refactor.** Record the checkpoint. Rerun `uv run --locked pytest tests/test_passphrase_sources.py tests/test_config_persistence.py tests/test_compute_routes.py tests/test_compute_listeners.py tests/test_user_auth.py`.

## Task 3: User key pair startup

**Interface:** `user_keys.py` runs before the user HTTPS service starts. It either returns a validated state (key path, passphrase or none) or ends startup with non-secret guidance. A secure terminal prompt means: the service first checks that a real terminal is attached, then reads input without echo. If no terminal is attached, the service does not prompt; it never uses the `getpass` fallback that reads standard input with a warning. This applies to the consent prompt and the passphrase prompts. The function that reads input can be replaced in fast tests. At least one end-to-end test drives the real `user` command through a pseudo-terminal.

- [ ] **Write failing tests for existing keys:**
  - A matching encrypted pair starts the service. A wrong passphrase from the prompt allows three attempts, then fails with a non-secret error. A wrong passphrase from an unattended source fails at once.
  - An unencrypted key starts with a warning and no prompt. If a source is configured, the output says it is not needed and does not say it was validated.
  - A mismatched pair, a single missing file and a malformed or unsupported key fail with guidance. Key files are unchanged afterwards.
- [ ] **Write failing tests for generation** (both key files missing):
  - Without a terminal, startup fails with guidance and creates no file. This includes the case where standard input is a pipe that contains text: the service does not read it.
  - The user refuses at the consent prompt: no file is created. The consent prompt warns that a new pair cannot recover data encrypted for the old key.
  - Configured source: the new key uses that passphrase, the user is not asked to type it, and the output names the source. A following start with the same source unlocks the key.
  - Empty configured value: startup fails with guidance and creates no file.
  - No source: the user types the passphrase twice and gets password-manager advice. A mismatch between the two entries creates no file. An explicit unencrypted choice warns and creates an unencrypted key.
  - A failure during generation removes only the files that generation created.
- [ ] **Write a regression test** in `tests/test_user_recryption.py`: after validated startup, recryption uses the retained passphrase and still produces a usable header.
- [ ] **Verify red**, then implement `user_keys.py` and connect it in `main.py`.
- [ ] **Verify green, then refactor.** Record the checkpoint. Rerun `uv run --locked pytest tests/test_user_key_startup.py tests/test_user_recryption.py`.

## Task 4: Mode-specific directories

- [ ] **Write failing tests:** user-mode setup does not create `compute_keys`, and keeps an existing user `compute_keys` directory and its contents. Compute-mode setup still creates and uses `compute_keys`. Update the fixture in `tests/test_user_recryption.py` that creates a user-mode `compute_keys` directory.
- [ ] **Verify red**, then change `setup_files` and remove `UserSettings.compute_public_key_path`.
- [ ] **Verify green, then refactor.** Record the checkpoint. Run the full suite.

## Task 5: Documentation and TLS leaf-key check

- [ ] Add a test that `setup_ssl_cert` leaves the leaf certificate and key at mode `0600` without changing the mkcert workflow. Use a substitute for the mkcert command and justify the substitute in the test header.
- [ ] Update `README.md`: passphrase sources and their order, what a set but empty environment variable does (an unencrypted key loads, an encrypted key fails, generation fails), that the service removes the variable from its environment after it reads it, compute mode without a prompt, migration from YAML and `.env` (including keys created with the old default passphrase), the operator's duty to restrict access to the protected file, the unencrypted-key warning and the existing TLS leaf-key protections. Remove the advice to put the passphrase in `.env`.
- [ ] Check the README links and commands.
- [ ] Check the spec's inventory limits: confirm that existing tests show the sign-in token, PKCE verifier and state are not written to disk or logs. Look for other user-side secrets in the changed code paths. Include `headers/`: after the header-memory-only work it holds only temporary per-request public-key files. Report what was checked and what remains unverified.

## Final verification

- [ ] Run `uv run --locked pytest` and `uv run pre-commit run --all-files`. Report the results.
- [ ] Platform limits: this environment runs Linux. Ask the user to run the end-to-end startup tests on macOS and on headless Linux if those checks cannot run here. Report every check that did not run.
- [ ] Run the pragmatic-programmer diagnostic and the clean-code review. Report the results with the handoff.
- [ ] Offer the user first review and manual testing before automated review.
