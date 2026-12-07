# Code review findings (2026-12-07)

**Status:** Review record for later work. These are findings, not approved changes. The user
decided to do the [settings harmonisation](../specs/2026-12-07-settings-harmonisation-design.md)
first and to return to the other findings after it. Items marked **(settings)** are part of that
design. Do not do them again in the later refactoring.

**Settings harmonisation result:** the items marked **(settings)** are done on the
`code-quality-review` branch, in commits `b403781` to the commit that marks them done here. Each
item below says if a part of it remains.

**Main refactoring result:** the other findings are done on the `main-refactoring` branch. The
[main refactoring plan](../plans/2026-12-07-main-refactoring.md) has the notes for each slice.
These items are done in a different way:

- The runner input and the runner output (`KeypairMaterial`) are frozen dataclasses, not pydantic
  models. The user decided that pydantic models are for HTTP APIs only.
- `ComputeKeys` holds the store and the passphrase. The compute routes use `get_compute_keys`, so
  `get_compute_store` was renamed first and then removed.
- `committed_write` in `openbao.py` is the shared "write, then read again" helper that the
  findings call `create_or_read`.
- Strict header decoding also gives an empty header the 422 body above. Before, it got FastAPI's
  validation body.

**Scope:** All code on `main` at `75d6d22`, including tests. The review focused on refactoring,
DRY, clean code, descriptive names, test coverage, Python types and pydantic models at API
boundaries. Line numbers refer to `75d6d22`.

**Decisions already made by the user (2026-12-07):**

- Take all findings.
- The stored claim record model also becomes the store's domain type. It replaces the
  `ClaimRecord`, `ComputeKeypair` and `Claimant` dataclasses.
- `crypt4gh_header` becomes a model type with strict base64 decoding. The current 422 response
  `{"detail": "Malformed or undecryptable crypt4gh_header"}` stays.
- `/info` returns `name`, `version` and `mode`, where `mode` is `user` or `compute`, through an
  `InfoResponse` model. **(settings) Done.**

## 1. Pydantic models at boundaries

| Boundary | Now | Proposal |
| --- | --- | --- |
| Stored claim record (`compute_store.py:130-210`) | Hand-written field sets, `_non_blank`, `_keypair`, `to_data` and `from_data` that catch `KeyError`, `TypeError`, `ValueError` and `AttributeError`. | Frozen models that forbid extra fields: `schema_version: Literal[1]`, `AwareDatetime` serialized with `to_iso`, annotated `CanonicalPublicKey` and `PairId` types, a model validator for `current_pair_id`, the locator check through validation context. `to_data` becomes `model_dump(mode='json')`. |
| Passphrase check record (`passphrase_check.py:20, 55-75`) | Same pattern with `_FIELDS` and `isinstance`. | `PassphraseCheckRecord` model with `schema_version: Literal[1]`. |
| OpenBao KV responses and requests (`openbao.py:86-104, 153-161`) | Nested dict indexing and `isinstance` checks. | `KvReadResponse` and `KvWriteResponse` with `StrictInt`, read with `model_validate_json`. `ValidationError` maps to `OpenBaoUnavailable` or `OpenBaoUncertainWrite`. A `KvWriteRequest` model builds the body. |
| Runner output (`crypt.py`, `crypt4gh_generate_keypair_material`) | `json.loads` and `KeyError`. | `KeypairMaterial` becomes a model, shared by both sides of the pipe: `model_validate_json` in the parent and `model_dump_json` in the runner. |
| Runner payloads (`crypt_runner.py`) | `payload['header']` on `dict[str, Any]`. | One payload model for each operation, shared by parent and child. |
| Keycloak token response (`user_server.py:116-124`) | Manual checks of `access_token`, `expires_in` and `token_type`, and a broad `except`. | `TokenResponse` model: non-empty `access_token`, finite positive `expires_in`, `token_type` that is `bearer` without regard to case. |
| Sign-in callback query (`user_server.py:92-99`) | Three `query_params.get` calls with manual checks. | A small query model. |
| Compute key conflict response (`exchange.py:21-32`, `compute.py:219`) | The literal `'key_claim_conflict'` in two modules, and nested `try` blocks that parse `detail`. | A shared `ClaimConflictDetail` model and constant. Parse the error body with the model. |
| API header field (`models.py`) | `header: str` with `min_length=1` in five models. The routes decode base64 leniently (`crypt.py:34-38`). | A shared `Crypt4ghHeader` annotated type with strict base64 decoding. An exception handler keeps today's 422 body for this field. |
| Shared API fields (`models.py`) | `crypt4gh_compute_keypair_id` repeated three times. `ComputeKeyInfo` uses `Union[datetime, str]` and a validator that converts to `str`. | Annotated field types used once each. Hold `datetime` and serialize it with `to_iso`. |
| `/info` (`app.py:48-49`) | Returns a dict with `'mode': settings.dev_mode`. | **(settings) Done.** `InfoResponse` with `name`, `version` and `mode` (`user` or `compute`). |
| Settings and component configs (`config.py`, `compute_server.py:31-35, 137-165`, the `*Config` models) | Raw `str` settings with `''` defaults, and component models with aliases. | **(settings) Done:** nested section models replace the settings classes and the `*Config` models. |

## 2. Module structure and layering

- `crypt.py` imports `ComputeKeypair` and `KeypairMaterial` from `compute_store`. The low-level
  crypto module depends on the storage module. `passphrase_check` takes `KeyValueStore` and
  `KeypairMaterial` from `compute_store`. Move `KeyValueStore` and `VersionedData` to
  `openbao.py`. Move the key types and key-text helpers to a new `key_text.py`.
- Crypt4GH PEM framing is coded in four places in production: the store constants and
  `canonical_public_key`, the private key check in `_keypair`, and `_pem`, `_pem_lines` and
  `_public_key` in the runner. Use one module. Keep the test copies in `crypt4gh_test_data.py`
  and `key_material.py`: they are independent test oracles.
- `generate_compute_keypair(settings, passphrase)` (`compute.py:36`) is wiring code in the routes
  module and takes all settings for one field. Replace it with
  `partial(crypt4gh_generate_keypair_material, passphrase, settings.private_key_comment)` in
  `compute_server`.
- The passphrase reaches the compute routes in two ways: `app.state` (`compute_server.py:95, 103`)
  and the store's generator. Let the store, or a small `ComputeKeys` service, hold it. Then the
  compute routes do not need `get_private_key_passphrase`.
- `compute_server.py` has three near-duplicate pairs: `_public_lifespan` and `_internal_lifespan`,
  `_public_app` and `_internal_app`, `_public_server` and `_internal_server`. Extract the shared
  parts.
- `_no_tls_setup` (`compute_server.py:168`) exists only as a default for tests. Make
  `prepare_tls` required.
- "Create with CAS 0, then on conflict or an uncertain write, read again" is in
  `ComputeStore._try_write` and in `check_compute_passphrase`. Extract a shared
  `create_or_read(kv, path, data)`.
- User-mode recryption (`user.py:41-55`) writes the compute public key to a file in a staging
  directory only to pass a path to the runner. Pass the key text through the runner's stdin, as
  compute mode does. This removes `storage.py`, `request_staging_dir`, `HEADERS_DIR` and the
  `headers` directory. The test for "no file is left" becomes "no file is written".
- `crypt_runner.recrypt_header` and `recrypt_with_key_material` duplicate the recryption core
  (`do_recrypt_stream` and `serialize`). Extract it.
- `main.py`: `_serve_compute` and `_serve_user` repeat "echo, then exit 1" instead of `_fail`.
  `_setup_and_run` uses `get_settings` and two `cast` calls. Separate `_run_user()` and
  `_run_compute()` functions remove the `Union` and the casts. **(settings) Done:** the `user` and
  `compute` commands load their own settings; all failures go through `_fail`.
- `user.py:15` and `:64` change the global `app` from `app.py` at import time, and line 15 loads
  the user settings at import time. `user_server` builds its own app. Remove the import-time side
  effects. **Done in settings slice 2:** `user.py` has no module-level app, and `app.py` has no
  global `app`.
- `user_server.UserAuthConfig.https_url` duplicates `compute_auth.HttpsUrlWithoutCredentials`.
  `optional_ca` duplicates `OptionalFilePath`. `_tls_context` (`user_server.py:129`) duplicates
  `KeycloakConfig.tls_context` and `OpenBaoConfig.tls_context`. Share one type and one helper.
  **(settings) Done:** `settings_types.py` holds the shared types, and the sections share one TLS
  context helper.
- `util.run_in_subprocess` uses `shell=True` with paths and the host in an f-string
  (`cert.py:41-50`). Use argument lists. **Done (branch review):** TLS setup runs mkcert with an
  argument list, and the helper is removed.

## 3. Dead code

- `util.async_run_in_subprocess` has no caller. **Done (branch review):** removed, with `ensure_dirs`.
- `storage.HashedBytesFile` has no caller. All of `storage.py` goes away with the user-mode stdin
  change.
- `app.py:14-29`: the module-level `app` and its `lifespan` (a `truststore` client in
  `state.client`) are not used by the services. Nothing reads `state.client`. Check whether the
  `truststore` dependency is still needed. Settings slice 2 removed the `app` and its
  `lifespan`. **Decided and done (2026-12-07):** the user chose to keep `truststore`. The clients
  use the operating system's trust store when no `ca_path` is set.
- The `verbose` parameters of `crypt4gh_recrypt_header` and `crypt4gh_generate_keypair` are never
  used.
- `dev_mode`: **(settings) Done:** removed.
- `decryption_passphrase=None` default in `crypt4gh_recrypt_header_with_key_material` is never
  used.

## 4. Names, types and errors

- `compute.py:62-95`: mypy reports 11 unused `type: ignore` comments on field lines. `user.py:59-60`
  has two more. The three compute responses repeat the key-info fields. Use a
  `_key_info_fields(issued)` helper. mypy is not in the project environment. Consider adding it
  to the dev dependencies and to the checks.
- mypy also reports `config.py:125`: the return type of `settings_customise_sources` does not
  match the supertype. **(settings) Done:** the method is gone.
- `passphrase: str | None` in the compute routes (`compute.py:72, 88, 113`). Compute refuses an
  empty passphrase, so the type is `str`.
- `crypt4gh_recrypt_header_with_key_material` and `crypt4gh_generate_keypair_material` raise bare
  `RuntimeError`. Add an `UnusableComputeKey` exception.
- `crypt4gh_inspect_key_material` copies the exit code to `KeyPairStatus` mapping from
  `crypt4gh_inspect_keypair`. Extract `_key_pair_status(operation, exit_code)`.
- Spelling of "keypair" and "key pair" is mixed in new names (`KeypairMaterial`, `ComputeKeypair`,
  `KeyPairStatus`, `inspect_key_material`). Choose one.
- Renames: `compute_store` dependency to `get_compute_store`; `_try_write` to `_committed`;
  `MAX_ATTEMPTS` to `MAX_ISSUE_ATTEMPTS`; `_record` in `passphrase_check` to `_check_record`.
  `stored` holds a dict in `passphrase_check` but `VersionedData` in `compute_store`. The two
  `SCHEMA_VERSION` constants go away with `Literal[1]`. `InvalidRecord` has only `pass`: give it a
  docstring.
- `crypt_runner._public_key` decodes Crypt4GH base64 without `validate=True`, but `_private_key`
  validates. Make them consistent.
- `UserService` (`user_server.py:133`) is a plain class that holds two values. Use a dataclass.
- `require_user_sign_in` (`user.py:19-24`) uses `getattr` on `app.state` with a default.

## 5. Tests

### Shared constants and wiring between tests and production

- `openbao_double.KEYCLOAK_SECRET_PATH` repeats `compute_server.KEYCLOAK_SECRET_PATH`. The
  double's CAS error text repeats `openbao.CAS_MISMATCH`. `'keycloak'` is a literal in
  `openbao_server.py` and the integration tests.
- `f'claims/{record_locator(...)}'` is built in three test files and twice in production. Add a
  production `claim_record_path(user_public_key)`. Keep one independent test that pins the stored
  locator format. The integration `_locator` reimplements `record_locator`.
- `KeyPolicy('cnk:', ...)` is built in three files. `ComputeStore` and the FastAPI app setup are
  built in `test_compute_routes.py:85-108, 501` and `test_header_memory_only.py:230-236`. The test
  apps differ from production: bare `FastAPI()` with dependency overrides against `create_app`
  and lifespan state. Use production app factories that accept a store, or one fixture in
  `compute_harness`.
- `serving_compute` (`compute_harness.py:232`) repeats `compute_server.serve` only to collect the
  servers.
- `service_settings.SETTINGS_ENV_PREFIX` repeats `config.ENV_PREFIX`. **(settings) Done:** the
  helpers build names from the models.
- `MockOpenBao` can build replies from the new KV response models. `test_openbao_client.py` keeps
  literal JSON as an independent check.

### Duplicates inside the tests

- `_observe_exec` is defined three times (`test_compute_key_handoff.py:33`,
  `test_key_inspection.py:234`, `test_command_diagnostics.py:22`).
- The environment is cleaned in four ways with two prefixes: `clean_environment` in
  `test_passphrase_sources.py:35` (`C4GH_RECRYPTOR_`) and `test_user_key_startup.py:45`
  (`C4GH_`), `service_settings.environment_without_settings` and
  `fenced_service.service_environment`. **(settings)** for the prefix; use one helper. The
  prefix part is done: the test session removes `C4GH_RECRYPTOR_*` variables at start, and
  `service_settings.is_settings_variable` uses `config.ENV_PREFIX`. Remaining: the
  `clean_environment` fixtures in `test_passphrase_sources.py`, `test_settings.py` and
  `test_user_key_startup.py` still spell a prefix, and there is no single helper.
- Two mechanisms start the real service with TLS setup fenced: `local_services.SERVICE_LAUNCHER`
  (replaces `setup_ssl_cert`) and `fenced_service` (a failing `mkcert` on `PATH`). Choose one.
- `Clock` is defined in `test_compute_routes.py:55` and `test_compute_store.py:41`.
- `anyio_backend` is defined in two files. The `anyio` pytest plugin is available. Fifteen files
  wrap coroutines in `asyncio.run`. Move `anyio_backend` to `conftest.py` and write async tests.
- `_state_files` is defined in `test_compute_listeners.py:262` and the integration tests.
- `key_material.write_raw_crypt4gh_public_key` writes the PEM text inline, although
  `crypt4gh_test_data` has the constants.

### Clean code in tests

- Tests that branch on their parameter: `test_passphrase_check.py:120-131, 140-156` and
  `test_openbao_failure_stops_compute_before_tls_setup`. Split them, or use `pytest.param` with a
  setup callable. `test_deleted_record_or_unavailable_openbao_...` checks two cases.
- `test_passphrase_check.py:62-95` lists the corruption names twice. Parametrize over the dict.
  `_record_made_with` is used before it is defined.
- `test_openbao_client.py` dispatches calls by string with `getattr`, which mypy cannot check.
  Use lambdas. Keep each case id next to its case with `pytest.param(..., id=...)`.

### Coverage gaps (in-process measurement)

- `passphrase_check.py:39-40`: OpenBao unavailable during the first write. No test.
- `crypt.py:117-118`: unexpected exit status from material inspection. No test.
- `compute_server.py:139, 191-192`: probably covered only by subprocess tests.
- Four `test_passphrase_sources` tests fail only under `coverage run`, with `PermissionError` on
  the deliberately unreadable `.env`. The normal suite passes them. Not a code fault.

## Branch review of the settings harmonisation (2026-12-07)

A review of `code-quality-review` against `main` found these items. All are done on the branch.

- A TLS path template with a placeholder other than `{host}` passed validation and then stopped
  TLS setup with a `KeyError`. `tls.cert_path` and `tls.key_path` now accept only `{host}`.
- mkcert received the certificate paths in one shell string, so a path with a space was split.
  mkcert now gets an argument list without a shell.
- A file that a setting names, but that the service cannot read, gave a traceback. Such a file now
  fails validation with the setting's name.
- Each start wrote `c4gh_config.yml` again and removed the operator's comments, and the write was
  not atomic. The file is now written only to add settings, through a temporary file that replaces
  it in one step. PyYAML cannot keep comments, so a write that adds settings still removes them.
- `keys.min_remaining_secs` could be equal to or more than `keys.lifetime_secs`. Then each new
  compute key was too old to use. Such settings now fail validation.
- `setup_files` and `load_settings` repeated the same source checks, and startup ran both.
  `configure(mode)` now reads and checks the sources once.
- `PulsarSettings` read the pinned certificate twice. It is now read once, and an error still
  names `pulsar.client_certificate_path`.
- `main.py` used a type variable with an `assert`, and a wrapper that only discarded a return
  value. Both are removed.
- Without a working directory in the validation context, `ServiceSettings` raised a `KeyError`. It
  now gives a validation error.
- The request dependency `get_private_key_passphrase` moved from `secret_sources.py` to `app.py`,
  so that `secret_sources.py` does not import FastAPI.
- The trust test helper had the return type `Any`; it now has a protocol type.

- A problem with a whole section, such as `keys: 5` in the YAML file, was reported with an
  environment name for the section (`C4GH_RECRYPTOR_COMPUTE_KEYS`) that does not exist. Such a
  problem now names only the section.

## Second branch review (2026-12-07)

All items are done on the branch.

- The atomic YAML write replaced a symbolic link with a normal file. It now replaces the file that
  the link points to.
- A failed replace left the temporary file. It is now removed.
- `host`, `compute.host` and `pulsar.host` accepted any text. The value is used in file names, in
  the mkcert command and in the compute URL. They now accept only a host name or an IP address,
  and the compute URL puts an IPv6 address in brackets.
- `tls.cert_path` and `tls.key_path` accepted `{host}` with a conversion or a format. Only the
  plain `{host}` is accepted now.
- `main.py` repeated the settings error handling for each mode; one helper now handles both.
- The `setup_files` docstring says that startup uses `configure` and that tests use `setup_files`.

## Review of the main refactoring branch (2026-12-07)

A review of `main-refactoring` against `main` found these items. All are done on the branch.

- `StoredDatetime` used pydantic's datetime parsing, which reads a number as text, such as
  `'1700000000'`, as a Unix time. A stored expiration of that form was accepted. Stored dates are
  now parsed with `datetime.fromisoformat`, as before the refactoring, and a corruption test has
  the case.
- For a missing field, FastAPI's default 422 body repeats the whole request body, which can hold
  the header. This was also true on `main`. The validation error handler, now
  `handle_validation_errors`, removes the input from each error, and a test checks both compute
  recryption routes.
- The branch added six isort failures, and `main` had one isort failure and one yapf failure.
  isort and yapf now pass on `src` and `tests`.
- `public_app` let production code build an app without token introspection. The introspector
  is now required; the in-process test apps pass a null one.
- The lifespan state name `'compute_keys'` was written in three places. `COMPUTE_KEYS_STATE` now
  names it.
- `ComputeStore.resolve` built a claim record path itself. One helper now builds the path from a
  locator.
- `test_unusable_stored_keypair_fails_closed_as_server_error` branched on its parameter. It now
  takes setup functions and expects `UnusableComputeKey`.
- This record did not say which findings the branch had done. The status at the top now says it.

The clean-code review also suggested to split two long functions. `ComputeStore.issue` now gets
the usable current pair from `_usable_current_pair_id`. `crypt_runner._run` stays as it is: it
is a `match` with one short case for each runner operation, and a split would add indirection
without making it clearer.

## Key reading in the runner (for the crypt4gh library update)

**Status:** The user decided (2026-12-07) to keep the current behaviour in the main refactoring.
These possibilities belong to the planned update of the crypt4gh library, on its own branch.

Each recryption starts a new runner process, which reads the private key again and unlocks it
again: the user private key file in user mode, and the key pair from OpenBao in compute mode.
Measured on 2026-12-07: about 88 ms per recryption. About 45 ms is the process start; most of the
rest is the scrypt key derivation that unlocks the private key.

Observations:

- The unlocked private key exists only in a process that ends at once. The server keeps the
  passphrase in memory for its whole run, so this gives little more secrecy. The process boundary
  mainly isolates the server from the library's `sys.exit` calls and its logging (`C4GH_LOG`).
- If the user key file is replaced while the service runs, the next recryption uses the new
  file, which the startup check did not see.
- Compute mode reads OpenBao for each request so that several service processes share the
  records. That is by design and stays.

Possibilities:

1. A long-lived runner process that unlocks the key once. Much faster; the unlocked key stays in
   that process's memory.
2. Unlock the key once in the server process. Simplest and fastest; the server is no longer
   isolated from the library's `sys.exit` and logging, unless the library update removes them.
3. Keep the current design. About 88 ms per recryption.
4. Send the user key text on stdin instead of file paths, so that every operation except key
   generation uses key text. This needs OpenSSH private key support in the runner's key text
   code (now only `crypt4gh.keys.get_private_key(path)` reads OpenSSH keys).

The choice depends on the expected request load, which is not known.
