# Main refactoring plan

**Source:** the open items of the
[code review findings](../reviews/2026-12-07-code-review-findings.md). The user decided to take
all findings. The settings items are done and are not in this plan.

**Branch and worktree:** `main-refactoring` in
`repos/crypt4gh-recryptor-service/work/main-refactoring`, based on `main` at `7cc2007`.

## Goal

Make the code easier to read and to change, without a change to the HTTP API, the stored record
format or the settings. Each boundary that reads data from outside the process uses a pydantic
model. Each concept has one definition and one name. The tests use the production wiring.

## Constraints

- The HTTP paths, field names and status codes stay. The 422 body
  `{"detail": "Malformed or undecryptable crypt4gh_header"}` stays.
- The stored OpenBao records stay readable: the claim record and the passphrase check record keep
  their JSON format and `schema_version` 1. A test reads a record in the current format.
- No secret, passphrase or key material appears in a message, a log line or a model `repr`.
- Tests never run the real `mkcert`. A test that starts the real service fences TLS setup.
- Each slice ends with a full suite run, flake8, mypy (no new errors) and a commit.

## Testing approach

Most items change structure only. For these, the existing tests are the safety net: run them
green before and after, and record a refactor checkpoint in the slice notes.

These items change behaviour and get a failing test first (red, then green):

- `crypt4gh_header` is decoded strictly (slice 4). An input that the lenient decoder accepted but
  strict base64 refuses now gets the 422 response.
- User-mode recryption writes no file and creates no `headers` directory (slice 3).
- The compute routes get the passphrase from the store, not from `app.state` (slice 5). The test:
  an app without a passphrase in its state still recrypts.

These items add tests for code that has none now:

- OpenBao is unavailable during the first write of the passphrase check record.
- Key material inspection returns an unexpected exit status.

## Slices

### 1. Layering and names

- Move `KeyValueStore` and `VersionedData` to `openbao.py`.
- Add `key_text.py` with the key types and the Crypt4GH PEM framing. The store, the private key
  check and the runner use it. The test copies of the framing stay as independent test oracles.
- Use one spelling for new and changed names (see open question 1).
- Renames from the findings: `get_compute_store`, `_committed`, `MAX_ISSUE_ATTEMPTS`,
  `_check_record`. `InvalidRecord` gets a docstring.

Verification: structure only. The suite is green before and after.

### 2. Stored records and the OpenBao client

- The claim record becomes a frozen pydantic model that is also the store's domain type. It
  replaces `ClaimRecord`, `ComputeKeypair` and `Claimant`.
- `PassphraseCheckRecord` becomes a model.
- OpenBao KV requests and responses use models. A response that does not match maps to
  `OpenBaoUnavailable` or `OpenBaoUncertainWrite`, as now.
- One `create_or_read` helper replaces the two copies of "create with CAS 0, then read again".

Verification: the existing corruption and OpenBao client tests stay green. A new test reads a
claim record and a check record in today's stored JSON. The OpenBao failure test for the first
check record write is added.

### 3. Runner boundary and user-mode recryption

- One frozen dataclass for each runner message, shared by the parent and the runner. The user
  decided (2026-12-07) that pydantic models are for HTTP APIs only; the runner pipe is an
  internal interface, and pydantic would add about 55 ms to each runner start. File paths stay
  on the command line. `KeypairMaterial` stays a dataclass and is the key generation result on
  both sides.
- The runner has one recryption core.
- User-mode recryption sends the compute public key on stdin, as compute mode does. This removes
  `storage.py`, `request_staging_dir`, `HEADERS_DIR`, `headers_dir` and the creation of the
  `headers` directory (see open question 2).
- `UnusableComputeKey` replaces the bare `RuntimeError`. One `_key_pair_status` maps exit codes.
  The unused `verbose` and `decryption_passphrase` parameters go. The runner decodes both key
  kinds with `validate=True`.

Verification: test first for "no file is written and no `headers` directory is made". The test
for an unexpected inspection exit status is added. The rest is structure only.

### 4. HTTP API models

- A shared `Crypt4ghHeader` type with strict base64 decoding (see open question 3). An exception
  handler keeps today's 422 body.
- Shared field types for the key ID and the expiration date. The expiration date is held as a
  `datetime` and written with `to_iso`.
- `ClaimConflictDetail` is shared by `compute.py` and `exchange.py`.
- `TokenResponse` and a callback query model in `user_server.py`.
- A `_key_info_fields(issued)` helper removes the 13 unused `type: ignore` comments.
- `UserService` becomes a dataclass. `require_user_sign_in` reads `app.state` directly.

Verification: test first for strict decoding. The API tests stay green and pin the responses.

### 5. Compute wiring

- The store holds the passphrase (or a small `ComputeKeys` service does). The compute routes no
  longer use `get_private_key_passphrase`. The passphrase type is `str`.
- `compute_server.py` shares the code of its public and internal listeners.
- `prepare_tls` is a required argument.
- The key generator is built in `compute_server.py`, not in the routes module.

Verification: test first for the passphrase source. The listener and real-OpenBao tests stay
green.

### 6. Tests

- Shared constants come from production: the Keycloak secret path, `CAS_MISMATCH` and a new
  `claim_record_path`. One independent test pins the stored locator format.
- Tests build the compute app, store and key policy with the production factories or one fixture
  in `compute_harness`. `serving_compute` uses `compute_server`.
- One definition each of `_observe_exec`, `Clock`, `_state_files` and the environment clean-up.
- One mechanism fences TLS setup when a test starts the real service (see open question 4).
- `anyio_backend` moves to `conftest.py`. Tests that wrap coroutines in `asyncio.run` become async
  tests.
- The test clean-code findings: no test branches on its parameter, each case id is next to its
  case, and no dispatch by string.

Verification: the number of tests may change only where duplicates merge or a branching test
splits. The slice notes list each such change.

### 7. Type checking

- Add mypy to the development dependencies and to the checks in `tests/README.md` or the
  project's check list (see open question 5).

Verification: mypy runs from the project environment with no errors other than missing library
stubs, or with stubs added.

## Decisions

The user approved this plan and the recommendations of all five open questions on 2026-12-07.

## Open questions

1. **Spelling of "keypair".** The HTTP API uses `keypair` (`crypt4gh_compute_keypair_id`), and
   most code names do too. Recommendation: `keypair` in code names (`KeyPairStatus` becomes
   `KeypairStatus`) and "key pair" in prose. The API field names do not change.
2. **Existing `headers` directories.** Recommendation: stop making the directory and leave an
   existing one as it is. The README says that it can be removed.
3. **Strict base64.** Recommendation: the standard alphabet, padding required, no white space.
   Clients that send `base64.b64encode` output are not affected. Inputs with line breaks or
   without padding get the 422 response.
4. **TLS fence for real service tests.** `SERVICE_LAUNCHER` replaces `setup_ssl_cert` in the
   child process; `fenced_service` puts a failing `mkcert` first on `PATH`. Choose in slice 6
   after an inventory of their users. Criteria: the real `mkcert` never runs, and the test runs
   as much of `main.py` as possible.
5. **mypy as a dependency.** This needs a lock file update, which may need network access. If it
   is not possible, the slice records how to run mypy with `uv run --with mypy`.

## Risks

- Slices 2 and 3 change the code that reads stored records and that handles key material. The
  real-OpenBao suite runs after slices 2, 3 and 5.
- Slice 6 touches many test files. Run it last, so that earlier slices do not conflict with it.
- The Keycloak browser test cannot run here (no Docker and no local Keycloak). It is reported as
  not run.

## User Check-in

- Before implementation: approval of this plan and answers to the open questions.
- After slice 7: review of the branch before a merge to `main`.

## Slice notes

### Slice 1

- `key_text.py` holds the PEM framing (`begin_line`, `end_line`, `to_pem`, `pem_lines`,
  `is_framed`), `canonical_public_key` and `KeypairMaterial`. The store and the runner use it.
- `crypt4gh_recrypt_header_with_key_material` takes `KeypairMaterial`, not the store's
  `ComputeKeypair`. `ComputeKeypair.material` gives it. `crypt.py` and `passphrase_check.py` no
  longer import `compute_store`.
- `KeyValueStore` is in `openbao.py`, next to `VersionedData`.
- Renames: `KeyPairStatus` to `KeypairStatus`, `compute_store` (dependency) to
  `get_compute_store`, `_try_write` to `_committed`, `MAX_ATTEMPTS` to `MAX_ISSUE_ATTEMPTS`,
  `_record` to `_check_record`, and the test fixture `user_key_pairs` to `user_keypairs`.
  Historical plans and reviews keep the earlier names.
- **Deviation:** the stored private key check now uses `is_framed`, which ignores white space
  around each line and empty lines, as the runner does when it reads the key. Before, a line with
  surrounding white space or an empty line made the record invalid. No test covered that case.
- Refactor checkpoint: the suite was green before (680 passed, 17 skipped) and after (the same).
  flake8 has no findings; mypy has no new errors.

### Slice 2

- `ClaimRecord`, `Claimant` and `ComputeKeypair` are frozen pydantic models that forbid other
  fields. They are both the store's domain types and the stored form: `to_data` is
  `model_dump(mode='json')`. The locator check uses the validation context. A new record comes
  from `ClaimRecord.first_claim`.
- A stored pair has no ID field: its ID is its key in `pairs`. `IssuedKey` now holds the
  `pair_id`, so tests read `issued.pair_id`. `Claimant` takes keyword arguments.
- `PassphraseCheckRecord` is a model. The private key is not in the `repr` of either record.
- OpenBao KV responses are read with `KvReadResponse` and `KvWriteResponse`; the request body is
  a `KvWriteRequest`. `committed_write` in `openbao.py` replaces the two copies of "write, and on
  a conflict or an uncertain write, read again".
- New tests: the stored JSON format of both records is read (they passed before the change); an
  OpenBao failure during the first check record write stops startup; five more invalid claim
  records (schema version as text, missing `current_pair_id`, a current pair without pairs, an
  upper-case pair ID, an expiration as a number). A check against the code of `453cd05` showed
  that the earlier code refused these five records too.
- Refactor checkpoint: the suite was green before (680 passed) and after (688 passed: 8 new
  tests). The real-OpenBao suite passed (15 tests). The `assert` in `ComputeStore.issue` was
  replaced by a read of the current pair through its ID.

### Slice 3

- The runner input is one frozen dataclass for each operation (`RunnerInput` and its six
  subclasses in `crypt_runner.py`). Each has its operation name; the service sends its JSON form
  on stdin, and the runner rebuilds it with the class for the operation. Paths of user key files
  stay on the command line. Key generation returns `KeypairMaterial` on both sides.
- The runner has one recryption core, `_recrypt`, and one header decoder. Both key kinds are
  decoded with `validate=True`.
- User-mode recryption sends the compute public key text on stdin. `storage.py`, `util.py`
  (`request_staging_dir`), `HEADERS_DIR`, `headers_dir` and the creation of `headers/` are gone.
  `str_as_list` moved to `compute_auth.py`, its only user. The README says that an existing
  `headers/` directory can be removed.
- `UnusableComputeKey` and `InvalidRunnerOutput` (both `RuntimeError`) replace the bare
  `RuntimeError`s. `_keypair_status` maps an inspection's exit status. The unused `verbose`
  parameters and the `decryption_passphrase` default are gone; the parameter is `passphrase`.
- Tests first: "user recryption writes no file and needs no `headers` directory" and "setup
  creates no `headers` directory" failed before the change. The earlier test that the staged
  file was removed is replaced. New: an unexpected runner exit status for key material
  inspection.
- **Deviation from the review:** the runner messages are dataclasses, not pydantic models (user
  decision, see the slice 3 text above). The possibilities for reading keys less often are in the
  findings record, for the crypt4gh library update.
- Refactor checkpoint: the suite was green before (688 passed) and after (691 passed). The
  real-OpenBao suite passed (15 tests).

### Slice 4

- `Crypt4ghHeader` in `models.py` decodes `crypt4gh_header` strictly during request validation
  (standard alphabet, padding required, no white space) and writes bytes as base64. Request and
  response models hold the header as `bytes`; `decode_header_payload` is gone.
  `report_malformed_headers` in `app.py` gives a header validation error the 422 body
  `{"detail": "Malformed or undecryptable crypt4gh_header"}`, without the header. The user app
  and the internal compute app use it. `MALFORMED_HEADER_DETAIL` moved to `models.py`.
- `KeypairId` and `ExpirationDate` are shared field types. The expiration date is a `datetime`
  in the models and is written with `to_iso`.
- `ClaimConflictDetail` (and `ClaimConflictResponse`) are shared by `compute.py` and
  `exchange.py`. `exchange.py` reads the compute response with `model_validate_json`, and reads
  the user public key before the request.
- `TokenResponse` and `CallbackQuery` in `user_server.py` replace the hand-written checks. A
  check showed that the model refuses the same token responses as before (a boolean, text, zero,
  an infinite or too large lifetime, an empty or non-text token, a missing or other token type).
- The responses are built with the alias names, and `_key_info_fields(issued)` gives the shared
  compute fields, so the 15 `type: ignore` comments are gone. mypy now has 5 errors, all missing
  library stubs. `UserService` is a frozen dataclass. `require_user_sign_in` reads
  `app.state.sign_in` directly.
- Tests first: a header with a line break, a space, a character outside the alphabet, or an
  empty header got a result other than the 422 body before the change (12 failures on the two
  compute routes and the user route). Missing padding was already refused; its test passed
  before.
- **Deviation:** an empty `crypt4gh_header` now gets the 422 body above. Before, it got FastAPI's
  validation body, also with status 422.
- `test_compute_routes.py` builds its own apps, so it calls `report_malformed_headers`. Slice 6
  moves it to the production factories.
- Refactor checkpoint: the suite was green after the strict decoding (706 passed) and after the
  structural changes (706 passed).

### Slice 5

- `ComputeKeys` in `compute.py` holds the store and the passphrase (`repr=False`), and recrypts
  with an issued key. The listener lifespans give it to requests; the routes use one dependency,
  `get_compute_keys`. `get_compute_store` is gone, and the compute apps no longer put the
  passphrase in `app.state`. The compute passphrase type is `str`, also in
  `crypt4gh_recrypt_header_with_key_material`.
- `compute_server.py` has one `_lifespan` (the public listener adds a token introspector) and
  one `_server` builder for both listeners. It builds the key generator with
  `crypt4gh_generate_keypair_material`; `generate_compute_keypair` in `compute.py` is gone.
  `prepare_tls` is a required argument; the test harness and the real-OpenBao tests pass a
  function that does nothing, because their settings name existing TLS files.
- Test first: "the internal app recrypts without a passphrase in its state" builds the app with
  the production factory. It failed before the change, because `ComputeKeys` did not exist (the
  old internal app took the passphrase from its state).
- `test_failed_compute_generation_does_not_release_a_confirmed_claim` patched a name in
  `compute.py`. The generator is now bound at startup, so the test makes the runner call fail.
- Refactor checkpoint: the suite was green before (706 passed) and after (707 passed). The
  listener tests and the real-OpenBao suite (15 tests) passed.

### Slice 6

- Part 1, shared constants: `claim_record_path` in `compute_store.py` is used by the store and
  the tests; the integration `_locator` is gone. `test_compute_store._path` stays an independent
  copy of the locator format, and a new test pins `claim_record_path` to it. `openbao_double`
  takes `KEYCLOAK_SECRET_PATH` and `CAS_MISMATCH` from production. Suite: 708 passed;
  real-OpenBao suite: 15 passed.
- Part 2, production wiring: `compute_server.public_app(keys, connect_introspector=None)` and
  `internal_app(keys)` are the app factories. `compute_harness.in_process_apps` builds both for
  in-process tests and sets the identity; `KEY_POLICY` and one `Clock` are in the harness.
  `in_process_transport` gives the lifespan state to requests through `httpx.ASGITransport`,
  which does not run the lifespan. `test_compute_store.py` keeps its own 2-hour policy, because
  its expected dates and rotations depend on it. `serving_compute` already used
  `compute_servers` and `serve_until_either_stops`; it stays. Suite: 708 passed.
- Part 3, duplicates: `tests/observation.py` has `observe_exec` and `file_contents`. They
  replace three `_observe_exec`, two `_state_files`, and `_files` and `_local_files`. The
  observer records `env` as given, because two tests check that the service passes an explicit
  environment. `test_compute_key_handoff` keeps a small wrapper that also sets the passphrase
  variables. `service_settings.remove_variables` replaces the three `clean_environment` loops;
  the user key startup tests also remove the library's `C4GH_` variables, as before.
  `conftest.py` uses `is_settings_variable`. `crypt4gh_test_data.public_key_text` gives the PEM
  text for raw key bytes, and `key_material` uses it. Suite: 708 passed; real-OpenBao suite: 15
  passed.
- Part 4, TLS fence (open question 4): the PATH stand-in in `fenced_service.py` is the one
  mechanism. It records each call, accepts `-install` without an action and fails every other
  call. `start_service_command` and `TerminalSession` start the real `main.py` command with it,
  so a service with the test certificates runs its full TLS setup; `SERVICE_LAUNCHER`, which
  replaced `setup_ssl_cert`, is gone. Tests that must stop before TLS setup now check that no
  mkcert call was made (`mkcert_calls`), not that the stand-in's message is absent.
  `test_tls_leaf_key.py` keeps its own stand-in: it calls `setup_ssl_cert` in the test process
  and needs the files that mkcert makes. `/usr/bin/mkcert` exists here; after the runs,
  `~/.local/share/mkcert` still does not exist. Suite: 708 passed; real-OpenBao suite: 15 passed.
- Part 5, clean code: in `test_passphrase_check.py`, the corruptions are one dict of functions
  (each name once), `_record_made_with` comes before its first use, and the tests that branched
  on their parameter are split: deleted record and unavailable OpenBao (one test became two),
  committed and not committed uncertain write, matching and other competing record.
  `test_openbao_failure_stops_compute_before_tls_setup` takes a setup function with each case.
  `test_openbao_client.py` passes calls as functions (`_read`, `_write` and lambdas), not as
  method names for `getattr`, and each case id is next to its case. Suite: 709 passed (one test
  more, from the split).
- Part 6: `MockOpenBao` builds its read and write replies with `KvReadResponse` and
  `KvWriteResponse`, and reads write requests with `KvWriteRequest`. For this, `KvRecord` and
  `KvVersion` in `openbao.py` are public. `test_openbao_client.py` keeps literal JSON as the
  independent check. Suite: 709 passed.
- Part 7: `anyio_backend` is in `conftest.py`. In the six files that only run coroutines
  (`test_command_diagnostics`, `test_compute_key_handoff`, `test_crypt_exit_codes`,
  `test_key_inspection`, `test_openbao_client`, `test_passphrase_check`), the tests are async
  tests marked `anyio`, and their helpers `_recrypt`, `_inspect`, `_run`, `_check`, `_failure`
  and `_record_made_with` are async. Sync fixtures keep `asyncio.run`, because they run before
  the test's event loop.
- **Deviation:** the other files that use `asyncio.run` stay sync. Their tests also use a
  `TestClient`, a server thread or a service subprocess, which are sync interfaces; an async
  test would block its own event loop while it waits for them.
- Test count: 709, the same as after part 5. No test changed its count except the split in part
  5 (one test became two). With `-W error::RuntimeWarning`, no coroutine was left unawaited.

### Slice 7

- `mypy` and `types-PyYAML` are in the `dev` dependency group. `uv add --dev` updated the lock
  file with additions only (no other package version changed); `uv lock --check` passes.
- A mypy override skips missing type information for the untyped `crypt4gh` and
  `crypt4gh_recryptor` libraries only.
- A local pre-commit hook runs `uv run --locked mypy src`. The CI pre-commit workflow runs all
  hooks, so CI now checks types too. The hook passed with `pre-commit run mypy --all-files`.
- `uv run --locked mypy src`: no issues in 24 source files. mypy prints a note that the
  `tests.*` override section is unused, because the hook checks `src` only. Type checking the
  tests is not in this plan; `test_openbao_client.py` has one known error (a `str` for an
  `HttpUrl` setting).
- Suite: 709 passed, flake8 has no findings.

### Review fixes

A review of the branch found eight items. Commits `3e570bd` to `836651c` fix them. The
[findings record](../reviews/2026-12-07-code-review-findings.md), section "Review of the main
refactoring branch", lists each item. The full suite (712 passed, 17 skipped) and the real-OpenBao
suite (15 passed) pass after the fixes.

## Progress

- [x] 1. Layering and names
- [x] 2. Stored records and the OpenBao client
- [x] 3. Runner boundary and user-mode recryption
- [x] 4. HTTP API models
- [x] 5. Compute wiring
- [x] 6. Tests
- [x] 7. Type checking
