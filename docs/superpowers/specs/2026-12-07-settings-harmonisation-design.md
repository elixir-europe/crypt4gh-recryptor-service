# Settings harmonisation design

## Status and scope

The user approved this design on 2026-12-07. It changes how both service modes read, check and write their
configuration, and how they get secrets. Earlier deployments were proofs of concept, so this
design keeps no compatibility with earlier setting names, file layouts or environment variables.
Instead, the service refuses every name that it does not declare, so that an old configuration
fails at startup with a clear message.

The other findings of the [code review of 2026-12-07](../reviews/2026-12-07-code-review-findings.md)
are not in scope. The user decided to do them after this work. The findings marked
**(settings)** in that record are in scope here.

## Current behavior and problems

- **Raw settings and duplicated names.** The settings classes hold raw `str` fields with `''`
  defaults. The real types and presence checks are in separate component models
  (`KeycloakConfig`, `OpenBaoConfig`, `ComputeListenersConfig`, `UserAuthConfig`). These read the
  settings through `from_attributes` and alias strings, so most setting names are written twice.
  Errors appear only when each component starts.
- **Why the settings are raw.** `setup_files` creates a settings object and dumps it to write the
  YAML file. That object must be valid before the operator has filled in the file, so no field
  can be required or strictly typed.
- **Environment values in YAML.** The original design (`9f519ce`, 2023) writes every setting to
  YAML, but never a value from the environment. The settings sources hand the environment values
  to `__init__` through a class attribute (`_pending_environ_vars`), and `model_dump` is
  overridden to put the file values back. This is state that all instances share.
- **Strictness differs by input** (measured on `75d6d22`):

  | Input | Result |
  | --- | --- |
  | Unknown key in YAML | Refused cleanly (`extra_forbidden`). |
  | Unknown `C4GH_RECRYPTOR_*` environment variable | Accepted silently. |
  | Unknown entry in `.env`, with or without the prefix | Crash with `AttributeError`. |
  | Other letter case of a setting's environment name | Accepted. |

- **Working directory override is broken.** `DEFAULT_WORKING_DIR_USER` or
  `DEFAULT_WORKING_DIR_COMPUTE` in `.env` crashes the settings load (see the row above). No test
  or document covers it.
- **Shared names between modes.** Both modes read the prefix `C4GH_RECRYPTOR_` and the same
  `.env` file. For example, `C4GH_RECRYPTOR_PORT` applies to both modes.
- **Secrets have no shared concept.** The passphrase (`passphrase.py`), the Keycloak client
  secret (`compute_server.py`) and the OpenBao token (`openbao.py`) each have their own code path.
  Three separate checks refuse stored secrets: `legacy_secrets`, `_reject_local_client_secret`
  and a client-secret special case in `setup_files`. `passphrase.py` has a fourth check for other
  spellings of its variable.
- **Settings without effect.**
  - `dev_mode` has had no effect since uvicorn runs in-process. `/info` reports it as `mode`.
  - `user_private_key` and `user_public_key` have never had an effect. The paths use the
    constants since `ef426ba` (2023).
  - `use_https` must be `true` in both modes.
  - `server_mode` repeats what the command already decides.
  - `keycloak_client_secret` exists only so that compute can refuse it.

## Goals

1. Each setting is defined once, with its real type and whether it is required.
2. Components receive their own pydantic model, not the whole settings object.
3. All format and presence checks run when the settings load, and one error lists all problems.
   Errors name the setting and its source, never its value.
4. Every name in YAML, `.env` or the environment that the service does not declare is refused.
5. The YAML file holds every setting, but never a value from the environment, as in the 2023
   design.
6. Secrets are never setting values. Each secret comes from a declared chain of sources.
7. No setting exists without an effect.

## Decisions

The user made these decisions on 2026-12-07.

| Topic | Decision |
| --- | --- |
| Settings structure | Option C: nested sections. Each component model is a section of the settings. |
| Environment names | One prefix for each mode: `C4GH_RECRYPTOR_USER_` and `C4GH_RECRYPTOR_COMPUTE_`. |
| Nested environment names | A single underscore as the delimiter, with one split only (`env_nested_max_split=1`). |
| Unknown names | Refuse every undeclared name. No compatibility with earlier names. |
| `.env` | Strict for every entry, with or without the prefix. |
| `dev_mode` | Remove it. `/info` reports `mode` as `user` or `compute`. |
| User key files | Honour the settings. |
| Working directory | A bootstrap setting, not a YAML setting. |

### Options considered for the settings structure

| Option | Summary | Decision |
| --- | --- | --- |
| A. Today | Flat raw settings and component models with alias strings. | Rejected: duplicated names and late checks. |
| B. Typed flat settings only | Components take the whole settings object. | Rejected: components depend on all settings, against the use of a pydantic model for each component interface. |
| C. Nested sections | `settings.openbao` is the `OpenBaoSettings` model that `OpenBaoKv` takes. | **Chosen.** One definition per field, no aliases. Standard pydantic-settings pattern. Changes the YAML layout. |
| D. Flat mixins | Component models are mixin classes with prefixed field names. | Rejected: names repeat the prefix inside the component, and the component receives the whole settings object. |

### Options considered for environment names

| Option | Summary | Decision |
| --- | --- | --- |
| (a) One environment per mode | Names stay close to today's names. | Rejected: one shell or `.env` cannot serve both modes when names are strict. |
| (b) One prefix per mode | `C4GH_RECRYPTOR_USER_*` and `C4GH_RECRYPTOR_COMPUTE_*`. | **Chosen.** Both modes can share a shell and a `.env` file. Each passphrase has its own variable. |

The standard nested delimiter is `__`. A single `_` works with `env_nested_max_split=1`. This was
verified with pydantic-settings 2.14.2, with earlier field names: `C4GH_X_OPENBAO_TOKEN_FILE`
becomes `openbao.token_file`, and a flat `PRIVATE_KEY_PASSPHRASE_FILE` still works. This needs four naming rules in each mode:

1. Only one nesting level: sections hold fields, not other sections.
2. Section names have no underscore.
3. No top-level field name starts with a section name followed by `_`.
4. `secrets` is a reserved group name, and no section may use it. Every secret variable is
   named `<prefix>SECRETS_<NAME>`. The settings sources ignore this group, because it is not a
   field; the secrets module reads it. The working directory variable does not start with a
   section name followed by `_`.

A unit test over the settings models enforces these rules.

## Design

### Settings model

Each mode has one settings class. Its sections are strict pydantic models (`extra='forbid'`,
frozen). The settings class has its real types and required fields.

**User mode** (`C4GH_RECRYPTOR_USER_`):

| Name | Section | Type and presence |
| --- | --- | --- |
| `host`, `port` | top level | host text, port 1–65535; defaults as today |
| `allowed_origins` | top level | list of exact origins; default empty |
| `private_key_path`, `public_key_path` | `keys` | paths; defaults `user_keys/user_key.priv` and `user_keys/user_key.pub` |
| `comment` | `keys` | text; default as today |
| `passphrase_path` | `keys` | optional path to a secret file (see [Secrets](#secrets)) |
| `issuer`, `client_id`, `callback_url`, `ca_path` | `keycloak` | HTTPS URL without credentials (required); non-empty text (required); HTTPS callback URL with the supported path (default as today); optional existing file |
| `host`, `port`, `ca_path` | `compute` | the compute service address; optional existing file |
| `cert_path`, `key_path` | `tls` | path templates with `{host}`; defaults `certs/{host}.pem` and `certs/{host}-key.pem` |

**Compute mode** (`C4GH_RECRYPTOR_COMPUTE_`):

| Name | Section | Type and presence |
| --- | --- | --- |
| `host`, `port` | top level | as in user mode; the ports of the two listeners must differ |
| `comment`, `passphrase_path` | `keys` | as in user mode |
| `introspection_url`, `ca_path`, `issuer`, `audience`, `client_id` | `keycloak` | HTTPS URL without credentials; optional existing file; non-empty text (all others required) |
| `host`, `port`, `client_certificate_path` | `pulsar` | host text; required port; required pinned client certificate file |
| `address`, `ca_path`, `token_path`, `mount`, `path_prefix` | `openbao` | HTTPS URL without credentials; optional existing file; existing file; path segments (all required except `ca_path`) |
| `id_prefix`, `lifetime_secs`, `min_remaining_secs` | `keys` | compute key ID prefix and lifetimes; defaults as today |
| `cert_path`, `key_path` | `tls` | as in user mode |

The user decided these on 2026-12-07:

- The key settings of both modes are in a `keys` section.
- A setting that names a file ends in `_path`, and stays one level deep (no `keys.paths`
  sub-section), so that the single underscore delimiter works.
- Every path setting is absolute, or relative to the working directory. Relative paths do not
  depend on the current directory. Setup creates the parent directories of the paths that the
  service writes itself (the user key files and the certificates) with mode `0700`.

The settings no longer contain `dev_mode`, `use_https`, `server_mode`, `keycloak_client_secret`,
`ssl_certfile`, `ssl_keyfile`, `user_private_key`, `user_public_key`, `compute_host`,
`compute_port`, `compute_ca`, `pulsar_*`, `openbao_*`, `keycloak_*` or `compute_key_*`. Those names
are now refused like any other undeclared name.

The plan can adjust names inside a section, if the naming rules or clarity need it. The plan must
then show the full name table.

Values that the service derives, such as the certificate path from `tls.cert_path` and `host`, are
properties of the settings. Facts at run time are not settings. For example, the check that the
certificate files exist after TLS setup stays a startup check, because the service creates those
files itself.

Components receive their section and, where they need one, a secret as a separate argument. For
example, `KeycloakIntrospector.connect(settings.keycloak, client_secret)`. The models
`KeycloakConfig`, `OpenBaoConfig`, `ComputeListenersConfig` and `UserAuthConfig` go away. Their
types and validators move to the sections. Shared annotated types, such as an HTTPS URL without
credentials and an optional existing file, are defined once.

### Sources and priority

The priority is unchanged: the environment, then `.env`, then YAML, then the defaults. The
settings use the standard pydantic-settings sources and a YAML source. The class-level handover
and the `model_dump` override go away.

### Strict names

The service declares a set of names. The set comes from the settings models of both modes, the
secret variables and the bootstrap variables. The settings models are the only source of field
names.

1. **YAML:** Each mode's file can hold only that mode's fields and sections. Other keys are
   refused.
2. **Environment:** A variable whose name starts with `C4GH_RECRYPTOR_`, in any letter case, must
   be a declared name of either mode, spelled exactly. Each mode reads only its own prefix.
   Otherwise startup stops.
3. **`.env`:** Every entry must be a declared name of either mode, spelled exactly. A secret
   variable is refused in `.env`.

An error names the variable or key and the file, and says where the declared names are
documented. It never shows a value. A YAML file that cannot be parsed is reported without its
content, because a parse error can quote a secret. This replaces `legacy_secrets`,
`_reject_local_client_secret`, the client-secret special case in `setup_files`, and the check
for other spellings in `passphrase.py`.

### YAML file

`setup_files` writes the YAML file from the field definitions. It does not create a settings
object:

1. Read the existing file as a plain mapping, and refuse undeclared keys.
2. Add each missing field with its default, section by section. A required field without a
   default is written as `null`, so that the operator sees it.
3. Write the file back with mode `0600`, as today.

The file then holds every setting and never a value from the environment. A `null` in a required
field fails when the settings load, with a per-field message.

### Working directory

Each mode has a bootstrap variable, `C4GH_RECRYPTOR_USER_WORKING_DIR` or
`C4GH_RECRYPTOR_COMPUTE_WORKING_DIR`. It can be in the environment or in `.env`, which the service
looks for in the current directory as today. The default stays `c4gh_recryptor_user` or
`c4gh_recryptor_compute` in the current directory. A relative value of the variable is relative
to the current directory; this is the only setting value that is. A small bootstrap model reads it before the
settings, because it decides where the YAML file is. It is not a YAML setting, so a
`working_dir` key in YAML is refused.

### Secrets

A secret is never a setting value. Settings can only point to a secret, for example
`keys.passphrase_path` or `openbao.token_path`. One module defines the secret sources:

| Source | Behavior |
| --- | --- |
| Environment | Reads the variable and then removes it from the process environment. |
| File | UTF-8 text; at most one final line break is removed. |
| Terminal | User mode only. Asks at the controlling terminal. |
| OpenBao | Reads one field of one record. |

Each secret has a fixed chain of sources:

| Secret | Chain |
| --- | --- |
| Private key passphrase | `C4GH_RECRYPTOR_<MODE>_SECRETS_PRIVATE_KEY_PASSPHRASE`, then the file that `keys.passphrase_path` names, then (user mode only) the terminal |
| Keycloak client secret (compute) | OpenBao record `keycloak`, field `client_secret` |
| OpenBao service token (compute) | The file that `openbao.token_path` names, read again for each request |

The existing rules stay: compute refuses an empty passphrase and never asks at a terminal; user
mode asks only when no source is configured; messages never contain a secret.

### `/info`

`/info` returns an `InfoResponse` model with `name`, `version` and `mode`. `mode` is `user` or
`compute`. Today `mode` holds the removed `dev_mode` value.

## Risks

- **Every operator configuration changes.** All environment names and the YAML layout change.
  Strict names make each old name fail at startup with its name. The README gets one complete
  table of the new names.
- **Strict `.env`.** A `.env` file that other tools share with the service is refused. This is
  intended.
- **Tests and helpers depend on the names.** Many tests build environment names by hand. The test
  helpers must build names from the production settings models, so that names exist in one place.
- **Checks move earlier.** Missing settings now fail when the settings load, also for settings
  that the failed run would not have used yet. This is intended.
- **mkcert order.** The OpenBao checks must still run before TLS setup in compute mode, and the
  passphrase and key checks before TLS setup in both modes.

## Behavioral acceptance and verification

Tests are the primary deliverables. Use the service command through the fenced launcher where
startup behavior matters.

1. **Strict names, both modes:**
   - An undeclared key in YAML stops startup and names the key and file.
   - An undeclared `C4GH_RECRYPTOR_*` variable, or a declared name in other letter case, stops
     startup and names the variable.
   - An undeclared entry in `.env`, with or without the prefix, stops startup and names the entry.
   - The other mode's names in the environment or `.env` are accepted and have no effect.
   - A secret variable in `.env` or in YAML stops startup.
   - No message contains the value.
2. **Old names fail:** a representative earlier configuration (for example `openbao_address` in
   YAML, `C4GH_RECRYPTOR_PORT`, `DEFAULT_WORKING_DIR_COMPUTE` in `.env`) stops startup with its
   name.
3. **Presence and format at load:** a missing required setting and an invalid value are each
   reported by field, together with other problems, before TLS setup.
4. **YAML file:** setup writes every field, with `null` for required fields that have no default;
   it keeps values that are already in the file; it never writes an environment or `.env` value
   or a secret.
5. **Environment names:** nested names such as `C4GH_RECRYPTOR_COMPUTE_OPENBAO_TOKEN_PATH` reach
   their field. A test checks the four naming rules over both settings models.
6. **Working directory:** the bootstrap variable moves the working directory, from the
   environment and from `.env`. `working_dir` in YAML is refused.
7. **User key files:** the user key settings change which files the service validates, generates
   and uses.
8. **Secrets:** the existing passphrase source tests keep their behavior with the new variable
   names. Each mode reads only its own passphrase variable. The variable is removed after it is
   read.
9. **`/info`:** each mode reports its `name`, `version` and `mode`.
10. **Components:** the OpenBao, Keycloak and listener tests use the sections directly.
11. **Paths:** relative path settings are resolved against the working directory, also when the
    service starts from another current directory.

Verification for each commit: the default suite and flake8. At the end: the opt-in real-OpenBao
suite. The Keycloak browser test needs Docker or a local Keycloak; report it as not run if
neither is available.

## Open questions

None. The [plan](../plans/2026-12-07-settings-harmonisation.md) has the full name table, which
the user approved on 2026-12-07.

## User Check-in

Done: the user approved this design and its plan on 2026-12-07. That approval authorizes the
implementation.
