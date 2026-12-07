# Settings harmonisation plan

**Design:** [settings harmonisation design](../specs/2026-12-07-settings-harmonisation-design.md),
approved by the user on 2026-12-07.

**Branch and worktree:** `code-quality-review` in
`repos/crypt4gh-recryptor-service/work/code-quality-review`, based on `main` at `75d6d22`.

## Goal

Implement the approved design. Each setting is defined once, with its type and presence, in
nested sections of one settings class for each mode. Every undeclared name is refused. YAML is
written from the field definitions. Secrets come from one module. `/info` reports the mode.

## Name table

This is the complete list of names after the change. The user approved it on 2026-12-07. An environment name
is the mode prefix followed by the field path in capital letters, with `_` between the section
and the field: for example, `keycloak.client_id` in user mode is
`C4GH_RECRYPTOR_USER_KEYCLOAK_CLIENT_ID`.

### User mode (`C4GH_RECRYPTOR_USER_`)

| Earlier name | New field | Notes |
| --- | --- | --- |
| `host` | `host` | |
| `port` | `port` | |
| `allowed_origins` | `allowed_origins` | |
| `user_private_key` | `keys.private_key_path` | Now has an effect. Default `user_keys/user_key.priv`. |
| `user_public_key` | `keys.public_key_path` | Now has an effect. Default `user_keys/user_key.pub`. |
| `private_key_comment` | `keys.comment` | |
| `private_key_passphrase_file` | `keys.passphrase_path` | |
| `keycloak_issuer` | `keycloak.issuer` | Required. |
| `keycloak_client_id` | `keycloak.client_id` | Required. |
| `keycloak_callback_url` | `keycloak.callback_url` | |
| `keycloak_ca` | `keycloak.ca_path` | |
| `compute_host` | `compute.host` | |
| `compute_port` | `compute.port` | |
| `compute_ca` | `compute.ca_path` | |
| `ssl_certfile` | `tls.cert_path` | Default `certs/{host}.pem`. |
| `ssl_keyfile` | `tls.key_path` | Default `certs/{host}-key.pem`. |
| `server_mode`, `use_https`, `dev_mode` | — | Removed. |

### Compute mode (`C4GH_RECRYPTOR_COMPUTE_`)

| Earlier name | New field | Notes |
| --- | --- | --- |
| `host` | `host` | |
| `port` | `port` | Must differ from `pulsar.port`. |
| `private_key_comment` | `keys.comment` | |
| `private_key_passphrase_file` | `keys.passphrase_path` | |
| `compute_key_id_prefix` | `keys.id_prefix` | |
| `compute_key_expiration_delta_secs` | `keys.lifetime_secs` | |
| `compute_key_min_expiration_delta_req` | `keys.min_remaining_secs` | |
| `keycloak_introspection_url` | `keycloak.introspection_url` | Required. |
| `keycloak_ca` | `keycloak.ca_path` | |
| `keycloak_issuer` | `keycloak.issuer` | Required. |
| `keycloak_audience` | `keycloak.audience` | Required. |
| `keycloak_client_id` | `keycloak.client_id` | Required. |
| `pulsar_host` | `pulsar.host` | |
| `pulsar_port` | `pulsar.port` | Required. |
| `pulsar_client_certificate` | `pulsar.client_certificate_path` | Required. |
| `openbao_address` | `openbao.address` | Required. |
| `openbao_ca` | `openbao.ca_path` | |
| `openbao_token_file` | `openbao.token_path` | Required. |
| `openbao_mount` | `openbao.mount` | Required. |
| `openbao_path_prefix` | `openbao.path_prefix` | Required. |
| `ssl_certfile` | `tls.cert_path` | Default `certs/{host}.pem`. |
| `ssl_keyfile` | `tls.key_path` | Default `certs/{host}-key.pem`. |
| `keycloak_client_secret` | — | Removed. OpenBao holds it. |
| `server_mode`, `use_https`, `dev_mode` | — | Removed. |

### Variables that are not settings

| Earlier name | New name |
| --- | --- |
| `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE` | `C4GH_RECRYPTOR_USER_SECRETS_PRIVATE_KEY_PASSPHRASE` and `C4GH_RECRYPTOR_COMPUTE_SECRETS_PRIVATE_KEY_PASSPHRASE` |
| `DEFAULT_WORKING_DIR_USER` (`.env` only) | `C4GH_RECRYPTOR_USER_WORKING_DIR` (environment or `.env`) |
| `DEFAULT_WORKING_DIR_COMPUTE` (`.env` only) | `C4GH_RECRYPTOR_COMPUTE_WORKING_DIR` (environment or `.env`) |

Every path setting is either absolute or relative to the working directory. Every secret
variable is in the reserved `SECRETS_` group.

The user decided these on 2026-12-07: the key settings of both modes are in a `keys` section;
settings that name a file end in `_path` and stay one level deep; all paths are absolute or
relative to the working directory; secret variables use the `SECRETS_` group.

## Constraints

- Follow TDD for each slice: red, verify red, green, verify green, refactor checkpoint, verify
  green. Record the refactor checkpoint result in the commit message or in this plan.
- Each commit must pass the default suite and flake8.
- The service commands in tests run only through the fenced launcher, so that `mkcert -install`
  cannot run. Keep the order: passphrase, key and OpenBao checks before TLS setup.
- Test helpers build setting names from the production settings models. No test spells an
  environment name by hand, except tests that pin a name on purpose.
- Messages never contain a setting value or a secret.
- Do not do the other review findings here, except where a file must change anyway and the
  change is small. Record any such change in this plan.

## Slices

Each slice is one or more commits. The tests listed are the primary deliverables. The order makes
each commit pass on its own: required fields, strict names and the removed settings take effect
together, so the settings slice also contains the YAML writer, the new variable names and the
removal of the earlier checks. The README changes in the last slice; until then it describes the
earlier names.

### 1. `/info`

Return `InfoResponse` with `name`, `version` and `mode`. After this slice, nothing reads
`dev_mode`.

Tests:

- Each mode reports its `name`, `version` and `mode` (`user` or `compute`).

### 2. Settings models, sources, strict names and the YAML file

Replace `Settings`, `UserSettings` and `ComputeSettings` with the nested models, the YAML source,
the bootstrap working directory and the strict name check. Move the component types and
validators into the sections. Rewrite `setup_files` so that it works on the YAML mapping, not on
a settings object. Rename the passphrase variable to the per-mode `SECRETS_` names. Remove
`legacy_secrets`, the other-spellings check in `passphrase.py`, `_reject_local_client_secret` and
the client-secret special case in `setup_files`: strict names cover them. Change all consumers and
tests to the new names and sections in the same slice, because the old names stop working at once.

Tests:

- The four naming rules hold for both modes (unit test over the models).
- Nested environment names reach their fields in both modes.
- Strict names: an undeclared key in YAML; an undeclared or wrongly spelled `C4GH_RECRYPTOR_*`
  variable; an undeclared `.env` entry with or without the prefix; a secret variable in `.env`;
  each stops the settings load and names the key or variable, without its value. The other
  mode's names are accepted and have no effect.
- Representative earlier names stop startup with their name, including the earlier passphrase
  variable and `private_key_passphrase` in YAML.
- A missing required setting and an invalid value are reported by field, together, before TLS
  setup, through the fenced service command.
- The bootstrap variable moves the working directory, from the environment and from `.env`;
  `working_dir` in YAML is refused.
- Relative paths in the path settings are resolved against the working directory, also when the
  service starts from another current directory. Absolute paths are used as they are. (The user
  key paths follow in slice 4.)
- Setup writes every field, with `null` for required fields without a default. It keeps values
  already in the file, refuses undeclared keys, and never writes an environment value, a `.env`
  value or a secret. It creates the parent directories of the certificate paths with mode
  `0700`.
- A `null` required field fails at load with a per-field message.
- Each mode reads only its own passphrase variable, and removes it after reading.
- Existing component, listener, route, startup and passphrase source tests pass with sections
  and the new names instead of the `*Config` models and the earlier names.

### 3. Secrets module

Move the secret sources into one module with environment, file, terminal and OpenBao sources and
the fixed chains. The behavior does not change in this slice: the tests from slice 2 protect it.

Tests:

- The passphrase source tests and the compute startup tests pass unchanged.
- The Keycloak client secret still comes only from OpenBao.
- The OpenBao token file is still read again for each request.

### 4. User key files

Honour `keys.private_key_path` and `keys.public_key_path`. Setup creates their parent directories
with mode `0700`.

Tests:

- The settings change which files the service validates, generates and uses for recryption.
- A relative path is relative to the working directory. An absolute path is used as it is.

### 5. Documentation

Update the README: one section with the complete name table for each mode, the YAML layout, the
environment and `.env` rules, the working directory, and the secret sources. Remove the
migration section about earlier passphrase storage. Update the OpenBao operating guide and test
instructions to the new names. Mark the **(settings)** items in the
[findings record](../reviews/2026-12-07-code-review-findings.md) as done.

Verification: semantic review of the changed prose; check that every name in the README exists in
the settings models.

## Verification and reporting

- After each commit: the default suite and flake8.
- At the end: the opt-in real-OpenBao suite with the local binary. Report the Keycloak browser
  test as not run if neither Docker nor a local Keycloak is available.
- Report deviations from this plan, refactor checkpoint results and verification limits.

## User Check-in

Done: the user approved the design and this plan on 2026-12-07. That approval authorizes the
implementation.

## Slice notes

### Slice 2

Deviations from this plan:

- TDD order: the production code came before the tests, so the new settings tests never failed
  first. As compensating evidence, five deliberate faults were put in one at a time, and each one
  made tests in `test_settings.py` fail: no name check (26 failures), no YAML key check (8), the
  working directory variable ignored (5), relative paths not resolved (2), and `""` written for
  required settings (2).
- TLS setup (`setup_ssl_cert`), not `setup_files`, creates the parent directories of the
  certificate paths with mode `0700`. The certificate paths depend on `host`, which can come from
  the environment, and TLS setup is the step that writes the files. `setup_files` works on the
  YAML mapping only.
- An empty `keycloak.callback_url` was the default in the earlier settings. It is now an invalid
  value. The YAML file gets the default URL.
- A missing section is reported field by field: the loader starts each section as an empty
  mapping.

Small changes outside the settings, because the files changed anyway:

- `generate_compute_keypair` takes the key comment, not the whole settings object.
- `UserService` gives its `app`. Tests use `create_service(...).app`, not the module-level user
  app. `user.py` no longer builds an app and loads settings when it is imported. The route reads
  the settings from the application state. `app.py` lost its unused module-level `app` and
  `lifespan` (findings record, section 3).
- An invalid allowed origin is reported by its position, not by its value.
- The test session removes `C4GH_RECRYPTOR_*` variables at start, because strict names would
  make a developer's own variables break the tests.

Removed tests: the Keycloak client secret settings tests (the secret is no longer a setting), the
other-case spellings of the earlier passphrase variable (strict names cover them), and the
listener test for a missing certificate setting (now a startup test for TLS files that are
missing after TLS setup).

Refactor checkpoint: the test helpers take flat settings keyed by the dotted field path and build
environment names from the models. Formatter output that flake8 refused became named constants
and type aliases. The default suite and flake8 pass after the checkpoint.

### Slice 3

`secret_sources.py` replaces `passphrase.py`. The module is not named `secrets`, because that
name hides the standard library module. It holds the environment, file, terminal and OpenBao
sources and the three chains. `Passphrase`, `PassphraseSource` and `PassphraseSourceError` became
`Secret`, `SecretSource` and `SecretSourceError`. The terminal source gives one typed secret; the
retry loop that checks each attempt against the key stays in `user_keys`. The OpenBao source takes
any object with `read_secret`, so that the module and `openbao.py` do not import each other.

The tests changed only in names, except one new check: a passphrase typed at the terminal is
reported as coming from the terminal. That check failed when the source named another origin.

### Slice 4

TDD: four of the five new tests in `test_user_key_paths.py` failed before the change, because the
service used the default paths. The test of path resolution passed at once, because slice 2
already resolves the paths.

Deviation: key generation, not `setup_files`, creates the directories of the user key paths with
mode `0700`, for the same reason as the certificate directories in slice 2. `setup_files` no
longer creates the default `user_keys` directory. Tests that place a key pair themselves create
the directories with the `make_key_directories` helper.

Refactor checkpoint: the default key path constants had one use each and are now the field
defaults. The default suite and flake8 pass.

### Slice 5

The README has a new "Configuration" section: the working directory, the sources and their
priority, the environment names, the strict names, the YAML file with an example, the complete
setting tables of both modes, and the secret sources. The passphrase, user mode, compute mode and
OpenBao sections use the new names. The migration section about earlier passphrase storage is
removed. `docs/tls-and-mkcert.md` no longer says that HTTPS can be off.

Verification: a script checked that every `C4GH_RECRYPTOR_` name and every `section.field` name
in the README and the TLS note is declared, that each mode's table lists exactly the fields of its
model, and that the YAML example equals the file that setup writes for compute mode.

### Final verification (2026-12-07)

- Default suite: 618 passed, 17 skipped (the opt-in tests). flake8: no findings. mypy: only the
  kinds of errors that `main` also has (missing library stubs and unused ignores).
- Real OpenBao suite with the local OpenBao 2.7.3 binary: 15 passed.
- Keycloak browser test: not run. Neither Docker nor a local Keycloak is available.
- No mkcert CA was created: `~/.local/share/mkcert` does not exist.

## Progress

- [x] 1. `/info`
- [x] 2. Settings models, sources, strict names and the YAML file
- [x] 3. Secrets module
- [x] 4. User key files
- [x] 5. Documentation
