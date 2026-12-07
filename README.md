# Crypt4GH Recryptor Service

## Installation

Install mkcert (https://github.com/FiloSottile/mkcert), e.g.:

`brew install mkcert`

For local TLS trust, CA-key risks and possible future alternatives, see
[TLS and mkcert](docs/tls-and-mkcert.md). At each start with HTTPS, the service runs
`mkcert -install`. It creates the leaf certificate and its private key in `certs/` if either file is
missing. It then sets both files to mode `0600`, so that only the service's user can read them.

Install crypt4gh-recryptor-service

`pip install crypt4gh-recryptor-service`

## Private key passphrase

The passphrase unlocks the encrypted private keys of the service. The service never reads it from
`c4gh_config.yml` or from a `.env` file. It never writes the passphrase to a file.

### Passphrase sources

At startup, the service uses the first source that is configured, in this order:

1. The environment variable `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE`, written in capital letters.
   Earlier versions also accepted other cases. If such a spelling is set, startup stops.
2. A protected file. Give its path in the `private_key_passphrase_file` setting, or in the
   environment variable `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE_FILE`. The path is configuration and
   can be in `c4gh_config.yml`. The file content is the secret.
3. User mode only: a prompt at the terminal. Compute mode never asks for the passphrase.

The service reports which source it uses, but not the passphrase. If the selected source cannot be
read, startup stops. In user mode, startup also stops if the passphrase does not unlock the user
private key. The service does not try the next source. In compute mode, startup stops if the
passphrase does not unlock the passphrase check record in OpenBao (see
[Passphrase check record](#passphrase-check-record)).

After the service reads the environment variable, it removes the variable from its own process
environment. Code that runs later in the service, and processes that the service starts, cannot
read it there. The removal does not remove the value from the place that set it, for example a shell
history, a script or a process manager's configuration.

The passphrase file must be UTF-8 text. The service removes one final line break (LF or CRLF), and
keeps all other characters, including spaces. You must restrict access to the file and to its
directories. The service does not check the owner or the permissions of the file.

The service keeps the passphrase in memory while it runs. A person who can inspect the running
process can possibly read it.

### An empty environment variable

If `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE` is set but empty, the service uses an empty passphrase.
It does not use the file or the prompt. With an empty passphrase:

- An existing unencrypted user private key loads. The service shows a warning that the key is
  unencrypted.
- An existing encrypted user private key does not load, and startup stops.
- User mode does not generate a new user key pair, and startup stops.
- Compute mode does not start. It needs a non-empty passphrase, because it encrypts the compute
  private keys with it. An empty passphrase file has the same result.

To use the file or the prompt, remove the variable from the environment. Do not set it to an empty
value.

### Migration from earlier versions

Earlier versions read the passphrase from the `private_key_passphrase` setting in `c4gh_config.yml`
and from `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE` in `.env`. They wrote a known default passphrase to
`c4gh_config.yml` if you did not choose one. Now, if either file holds the passphrase, startup stops
in both modes, also when another source is configured. The service does not use, show or change the
stored value. To continue:

1. Note the value. Keys made by an earlier version need this same passphrase, also if it is the
   earlier default value.
2. Remove the `private_key_passphrase` line from `c4gh_config.yml`, or remove the
   `C4GH_RECRYPTOR_PRIVATE_KEY_PASSPHRASE` line from `.env`.
3. Give the same passphrase through the environment variable or the protected file. In user mode,
   you can also type it at the prompt.

Other settings can stay in `.env`.

## Setup and run - User mode

Before starting user mode, configure the exact Galaxy origin in
`c4gh_recryptor_user/c4gh_config.yml`:

```yaml
allowed_origins:
  - https://galaxy.example.org
```

Origins must include the scheme and optional port, with no trailing slash or path. Wildcards are
rejected. The default is an empty list, which disables cross-origin browser access until an origin is
configured.

Configure `keycloak_issuer` and `keycloak_client_id` for the public Keycloak client. The default
callback is `https://localhost:61357/auth/callback`. You can omit `keycloak_callback_url` when
the listener and registered URI match this default. Otherwise, set it to the registered URI for
the listener. The callback must use HTTPS, match the registered URI exactly, and use the path
`/auth/callback` or `/auth/callback/`. Set these values in
`c4gh_recryptor_user/c4gh_config.yml`, `.env`, or environment variables with the
`C4GH_RECRYPTOR_` prefix. The private key passphrase is an exception: see
[Private key passphrase](#private-key-passphrase). Optional `keycloak_ca` and `compute_ca` settings name CA bundle files;
without them, the service uses system CAs. Keep `use_https` enabled.

`crypt4gh-recryptor-service user`

The service opens a browser after its HTTPS listener starts. Sign in to Keycloak to enable
recryption. Restart the service to sign in again after the token expires. If the service cannot
open a browser, it prints the sign-in URL once to standard output. This URL contains the PKCE
state and remains useful only while that sign-in is pending. If standard output goes to a file,
the file retains the URL.

### User key pair

The user key pair is `c4gh_recryptor_user/user_keys/user_key.priv` and `user_key.pub`. Before the
service starts, it checks the pair. The service never changes or replaces existing key files.

- If both files exist, the service checks that the private key matches the public key. If the
  private key is encrypted and no passphrase source is configured, the service asks for the
  passphrase at the terminal. You have three attempts. Without a terminal, startup stops and tells
  you how to configure a source.
- If the private key is unencrypted, the service starts and shows a warning. Anyone who gets a copy
  of the file can use the key.
- If only one of the two files exists, startup stops. Restore the missing file, or move the remaining
  file away.
- If both files are missing, the service asks at the terminal if it can generate a new pair. A new
  pair cannot decrypt data that was encrypted for an earlier user key. Without a terminal, startup
  stops. If a passphrase source is configured, the new private key uses that passphrase. If not, the
  service asks you for a new passphrase two times. Save it in a password manager: you must give it
  each time the service starts. If you give no passphrase, the service asks you to confirm an
  unencrypted key.

User mode does not use a `compute_keys` directory. Earlier versions created a
`c4gh_recryptor_user/compute_keys` directory. The service does not remove it. You can remove it
manually.

### Optional Keycloak browser acceptance test

The ordinary test suite does not require Docker or a browser. The opt-in test uses a temporary
Keycloak 26.1.4 container, a disposable realm and test credentials, Chromium, and both local compute
listeners. It uses a locally supplied Galaxy-origin page; it does not run Galaxy. The test removes
its Keycloak container on exit. Playwright runs Chromium headlessly and signs in automatically with
the disposable credentials, so no browser window opens and no sign-in URL is printed.

For this test on macOS or Linux, install `mkcert` and set up its local CA in the browser's trust
store in your own shell before running the test. The test requires the existing `mkcert` CA
certificate and its signing private key. It uses them to create a disposable localhost server
certificate and a new server private key; it does not install or change trust. It never copies the
CA private key into the container. Protect that key: it can sign certificates trusted by your
machine. The separate Crypt4GH user key is generated for the test.

Use a working Docker daemon, permission to run Docker, and the system libraries required by
Playwright Chromium. The Docker daemon must be able to pull `quay.io/keycloak/keycloak:26.1.4`,
or the image that `C4GH_TEST_KEYCLOAK_IMAGE` names.
The browser must trust the `mkcert` CA; on Linux, one-time browser trust setup may itself need NSS
tools. Install the browser for the pinned test-only Playwright version in your own shell:

```sh
uv run --locked --with playwright==1.51.0 playwright install chromium
```

The compute listener in this test gets its Keycloak client secret from a disposable OpenBao
server, selected as in the OpenBao integration test below. By default this is a container, so
the Docker daemon must also be able to pull `quay.io/openbao/openbao:2.7.3`. The test removes
both containers on exit and prints the Keycloak and OpenBao versions and image digests it used.
Then run:

```sh
RUN_KEYCLOAK_BROWSER_TEST=1 uv run --locked --with playwright==1.51.0 pytest tests/integration/test_keycloak_browser.py
```

If Keycloak does not become ready, rerun with `pytest -s` in the command above to show the
fixture's progress and startup diagnostics when the test stops or is interrupted. The output uses
fixed operation names and classifications, not raw Docker output or Keycloak logs. The logs may be
unavailable if Docker has already removed the container.

If a prerequisite is missing, the selected test fails rather than silently skipping. Chromium in
this test does not establish browser trust or private-network behavior in the supported deployment.
Test Chrome and Safari on macOS separately and record browser versions, certificate trust, applicable
private-network permission and preflight results.

### Interactive production browser-launch test

This opt-in test starts the temporary Keycloak container and compute listeners, then runs the user
command's production browser opener. It uses a test certificate instead of running `mkcert -install`
at service startup; it does not change host trust. It requires a terminal, a browser trusted for the
existing `mkcert` CA, and the same Docker and `mkcert` prerequisites above. Playwright is not
required for this test.

Select the browser you want to check, then run in your own terminal:

```sh
RUN_KEYCLOAK_BROWSER_TEST=1 RUN_KEYCLOAK_MANUAL_BROWSER_TEST=1 uv run --locked pytest -s tests/integration/test_keycloak_browser.py::test_production_browser_launch_with_manual_sign_in
```

When prompted, confirm within 60 seconds that the browser opened automatically. Sign in within
180 seconds with the disposable account `test-user` / `test-password`. The test checks a synthetic
recryption and a certificate-protected recryption to a job key. A printed fallback URL does not count
as automatic opening. The test uses the configured browser; it does not change your default browser.

Run separately with Chrome and Safari on macOS and record browser versions and trust results. Test
the actual Galaxy flow, applicable private-network permission and preflight behavior separately;
this test does not run Galaxy or establish deployment isolation. Do not share sign-in or callback
URLs, tokens, codes, PKCE state, private keys, or compute headers. Browser history can retain URLs.

## Setup and run - Compute mode

`crypt4gh-recryptor-service compute`

Compute mode needs the passphrase from the environment variable or the protected file. It never asks
for it at the terminal. If no source is configured, startup stops. See
[Private key passphrase](#private-key-passphrase).

The first authenticated request for a valid user public key binds that key to the token's issuer
and subject. Later requests for the same key must use that identity. A claim does not prove
private-key possession or rightful ownership, and it does not separate users' jobs. If a request
conflicts, another account, including an earlier account, may have claimed the key, or an attempted
exploit is possible. Use a new keypair for new data; it cannot restore access to existing data.

Compute mode keeps claims, compute keypairs and the Keycloak client secret in OpenBao. It does not
create or read local key, claim or index files, and it never falls back to them.

At startup, compute reads the Keycloak client secret from OpenBao and checks the passphrase (see
[Passphrase check record](#passphrase-check-record)) before it sets up TLS. A startup that fails
these checks does not run `mkcert`.

Compute mode starts two HTTPS listeners: a public listener for `POST /get_compute_key_info`, protected
by Keycloak access tokens, and an internal listener for the recryption routes, which accepts only one
pinned Pulsar client certificate. It refuses to start, and names the invalid settings, unless these are
configured:

| Setting                      | Description                                                         |
|------------------------------|---------------------------------------------------------------------|
| `pulsar_port`                | Port of the internal listener; must differ from `port`              |
| `pulsar_host`                | Host of the internal listener (default: `localhost`)                |
| `pulsar_client_certificate`  | PEM file with the single, non-CA client certificate Pulsar uses     |
| `keycloak_introspection_url` | HTTPS token introspection endpoint, without credentials in the URL  |
| `keycloak_ca`                | Optional CA bundle for verifying Keycloak (default: system CAs)     |
| `keycloak_issuer`            | Required `iss` claim of accepted tokens                             |
| `keycloak_audience`          | Required `aud` claim of accepted tokens                             |
| `keycloak_client_id`         | Client used to authenticate to the introspection endpoint           |
| `openbao_address`            | HTTPS address of OpenBao, without credentials in the URL            |
| `openbao_ca`                 | Optional CA bundle for verifying OpenBao (default: system CAs)      |
| `openbao_token_file`         | File that contains the service's OpenBao token                      |
| `openbao_mount`              | Path of the KV version 2 secrets engine                             |
| `openbao_path_prefix`        | Path inside the mount for this deployment, for example `recryptor`  |

Set each as an environment variable prefixed with `C4GH_RECRYPTOR_` (e.g.
`C4GH_RECRYPTOR_OPENBAO_ADDRESS`), in `.env`, or in `c4gh_recryptor_compute/c4gh_config.yml`.
Do not put the private key passphrase in `.env` or in `c4gh_config.yml`. `use_https` must remain
`true`. Mount and prefix contain only letters, digits, `_`, `-` and `/` between path segments.

The Keycloak client secret is not a compute setting. Compute refuses to start if
`keycloak_client_secret` is set anywhere, so that an old local copy is not used by mistake. Remove
the setting, and any copy in `c4gh_config.yml` or `.env`, after you put the secret in OpenBao.

### OpenBao operating guide

This release supports one or more compute processes on **one host** with **one** OpenBao instance.
It does not support compute processes on more than one host (see "Deferred work" below).

#### Records and namespace

Compute uses these paths in the KV version 2 mount `<mount>`, below `<prefix>`:

| Path                        | Content                                                                 |
|-----------------------------|-------------------------------------------------------------------------|
| `<prefix>/keycloak`         | Field `client_secret`: the Keycloak introspection client secret         |
| `<prefix>/passphrase-check` | A key pair whose private key is encrypted with the compute passphrase   |
| `<prefix>/claims/<locator>` | One record for each canonical user public key: the key, the first       |
|                             | claimant's issuer and subject, all issued compute keypairs with their   |
|                             | private keys and expiration times, and the current pair                 |

`<locator>` is the SHA-256 digest of the canonical user public key, in hexadecimal. A compute key ID
has the form `cnk:<locator>.<pair id>`. The ID is not a credential, but anyone who knows a user's
public key can calculate its locator. The locator also lets OpenBao audit logs and path listings
connect requests for the same user key. Path names and audit entries do not contain the issuer,
subject or key material.

Compute uses check-and-set writes on each record. Concurrent processes cannot change an established
claim or replace an issued pair. If a write result is uncertain, compute reads the record again
before it continues. Compute returns `503 Compute key store unavailable` when OpenBao is sealed,
unreachable, denies access, or returns a malformed, deleted or destroyed record, or when it cannot
confirm a write. It does not treat a deleted record as a new user key.

#### Cutover from file-backed compute state

1. Stop all compute processes.
2. Create a new KV version 2 mount, or select a new, empty prefix in an existing mount. Do not reuse
   a prefix that held earlier records.
3. Write the Keycloak client secret to `<prefix>/keycloak` with field `client_secret`, for example:
   `bao kv put -mount=<mount> <prefix>/keycloak client_secret=-` (read the value from standard
   input, not from a command argument).
4. Create the service policy and service token (see below). Remove `keycloak_client_secret` from
   the compute settings.
5. Start compute with the `openbao_*` settings.

Compute does not migrate file-backed state. All compute key IDs issued before the cutover become
invalid and return `404 Unknown crypt4gh_compute_keypair_id`. Users get new compute key IDs from
`get_compute_key_info`. The first claim for each user key is made again: a claim made before the
cutover does not carry over. After the cutover, dispose of the old `compute_keys` directory and
its backups as you would other private-key material. Compute does not read or delete it.

#### Passphrase check record

Compute encrypts the compute private keys with the private key passphrase. A wrong passphrase must
not start compute: it cannot use the existing keys, and it would make new keys that need it.

At startup, compute reads `<prefix>/passphrase-check`:

- If the record does not exist, compute makes a new key pair, encrypts its private key with the
  passphrase and writes the record. This occurs at the first startup in a new namespace.
- If the record exists, compute confirms that the passphrase unlocks its private key. If it does not,
  startup stops with `The compute passphrase does not unlock the passphrase check record in OpenBao`.
- If the record is not valid, is deleted or destroyed, or OpenBao is not available, startup stops.
  Compute never replaces the record.

Limits:

- The check does not cover claim records that compute wrote with another passphrase before the
  record existed.
- You cannot change the passphrase. The keys in existing records stay encrypted with the old
  passphrase. To use a new passphrase, start with a new namespace, as in the cutover above.
- If an administrator deletes the record and its metadata, the next startup makes a new record with
  the passphrase that it has.

#### Service identity and policy

Give compute a token that has only this policy (replace `<mount>` and `<prefix>`):

```hcl
path "<mount>/data/<prefix>/claims/*" {
  capabilities = ["create", "read", "update"]
}
path "<mount>/metadata/<prefix>/claims/*" {
  capabilities = ["read"]
}
path "<mount>/data/<prefix>/keycloak" {
  capabilities = ["read"]
}
path "<mount>/data/<prefix>/passphrase-check" {
  capabilities = ["create", "read"]
}
path "<mount>/metadata/<prefix>/passphrase-check" {
  capabilities = ["read"]
}
```

Do not give the service identity `delete`, `list`, `sudo`, `destroy`, metadata write or delete,
or policy administration capabilities. Compute needs metadata read to tell a deleted record from a
new user key.

Compute reads the token from `openbao_token_file` for each OpenBao request, so an agent (for
example OpenBao Agent auto-auth) can renew or replace the token in that file while compute runs.
Only the compute service identity may read the file. Revoke the token when you take the service out
of operation or suspect that the token is known to others. After revocation, compute fails closed
with `503` until it gets a valid token. Compute reads the Keycloak client secret at startup only;
restart compute after you change it.

Keep the token out of URLs, command arguments and logs. Compute does not log the token, OpenBao
responses, keys, headers or passphrases.

#### TLS and audit

Compute always verifies the OpenBao server certificate and host name. Use `openbao_ca` when the
OpenBao certificate is not issued by a system CA. Protect the OpenBao TLS private key.

Turn on an OpenBao audit device and send its output to protected storage. Audit entries show the
paths that compute reads and writes, which lets a reader connect requests for one user key (see
"Records and namespace"). Monitor audit output for deletion, destruction, metadata changes, policy
changes and token creation on this mount, because these operations can remove claims or issued
keys.

#### Operator-owned inputs

OpenBao cannot protect its own bootstrap material. The operator owns and protects:

- initialization, unseal keys or auto-unseal configuration, and the root or bootstrap token
- the OpenBao storage backend and the OpenBao TLS private key
- the compute service token and how it is delivered and renewed
- availability, upgrades and monitoring of OpenBao

An administrator with delete or destroy access, or access to OpenBao storage or backups, can remove
claims or restore an earlier state. Compute cannot detect all such changes.

#### Growth, versions and retention

Compute does not remove expired compute keypairs. Each record keeps all its pairs, so records grow
by one pair for each rotation (at most one rotation each `compute_key_expiration_delta_secs` minus
`compute_key_min_expiration_delta_req` while the user is active). KV version 2 also keeps earlier
versions of each record, and these contain private keys.

Set the mount's `max_versions` after review. A low value limits how many old private keys stay in
version history, but it also removes recovery material. A high value keeps more recovery material
and more secret material. Backups and replicas keep their own copies. Removing a record or a version
in OpenBao does not remove these copies, and this guide does not describe secure deletion.

#### Backup, restore and loss

Back up OpenBao with its snapshot tools and protect backups as private-key material. Test backup
and restore in the actual deployment before you approve it.

A restore can roll back first claims or remove issued compute keypairs. After known loss, deletion
or rollback:

1. Stop all compute processes.
2. Compare the restored records with independently protected evidence of first claims and issued
   keys, for example protected audit output.
3. If that evidence is not available, do not state that claims or issued keys are preserved. Either
   recover the records, or reset the namespace (a new prefix, as in the cutover) and record the
   consequences: all IDs become invalid, and any identity can make the next first claim.
4. Start compute only after this decision.

Returning to an earlier release that uses file-backed compute state is not a safe rollback: its
files do not contain claims or keys issued after the cutover.

#### Deferred work

- **More than one compute host.** Support needs evidence of shared OpenBao consistency,
  authentication from each host, behavior during failover, timeouts and cross-host operation. This
  release does not supply that evidence.
- **Migration between OpenBao deployments.** A migration must keep each first claim and each issued
  pair, including retained versions and their exposure. This release does not establish these
  guarantees, so it does not support migration.

### OpenBao integration test

The ordinary test suite uses a local OpenBao test double; it does not establish check-and-set,
durability, TLS, authentication or recovery behavior. The opt-in integration test runs a disposable
OpenBao server with Raft storage and the test CA, provisions the policy above, and runs compute
processes against it. Set `RUN_OPENBAO_TEST=1` to run it:

```sh
RUN_OPENBAO_TEST=1 uv run --locked pytest -v tests/integration/test_openbao_compute.py
```

By default, the test runs OpenBao in a Docker container from `quay.io/openbao/openbao:2.7.3`.
The container publishes its API on `127.0.0.1` only, runs as root inside the container, and is
removed when the test ends. These settings change the server:

| Setting                    | Effect                                                              |
|----------------------------|---------------------------------------------------------------------|
| `C4GH_TEST_OPENBAO_IMAGE`  | Run the container from this image instead of the pinned image       |
| `C4GH_TEST_OPENBAO_BIN`    | Run this local `bao` binary instead of a container                  |

The test fails rather than skips when Docker is not available and no binary is set, when either
setting is set but empty, or when both are set. It prints the OpenBao version that the server
reports, and the binary path or the image and its digest, so that results can be traced to the
server. Use the same OpenBao version for the binary and the image, so that the results are
comparable. The image is pinned by tag; pin it by digest (`image@sha256:...`) after you verify
the image. Without `RUN_OPENBAO_TEST=1` the test is skipped. The test does not test token
renewal by an agent, backup and restore, audit devices or more than one host.

Compute accepts an access token only if token introspection reports its `sub` claim and an `aud`
claim that contains `keycloak_audience`. In Keycloak 25 and later, the `sub` claim comes from the
`basic` client scope. If you set the default client scopes of the user-mode client yourself, include
`basic`, together with a scope that adds the compute audience. A realm import that defines its own
client scopes does not get the built-in `basic` scope; define it with a subject (`sub`) mapper.

### Pulsar credential and job isolation risk

The internal listener authenticates a holder of the pinned certificate's private key, not a
particular program, user, or job. It does not authorize each recryption request against a Keycloak
identity. A tool that obtains the private key and can reach the listener could call the recryption
routes. A tool could also use that authority if it can invoke trusted code as an unrestricted
recryption proxy. The compute header is sensitive authority: protect it as well as the key.

The compute deployer must protect the client private key, compute headers, job files, and plaintext
from other users' jobs. Only trusted Pulsar stage-in and output-encryption steps should be able to use
the client key and invoke recryption. Before enabling the internal path, identify the effective trusted
and tool identities, key path and permissions, all container mounts including system binds, network reachability,
and controls on trusted invocation. File permissions do not isolate a tool running as the same
identity, and a read-only mount still permits reads. Pin the dedicated client public leaf, not its CA;
the certificate itself is not secret.

For the SemSec demo, the pinned Galaxy revision puts compute headers and key references in the job's
`configs` directory, which is included in its default Pulsar tool mounts. A tool with permission to
read the plan could obtain the headers. The [Galaxy PR discussion](https://github.com/galaxyproject/galaxy/pull/23986#issuecomment-7187869472)
describes this risk and a later mitigation; do not assume that mitigation is in the pinned revision.
The SemSec playbook includes delivery of the client key and certificate to Pulsar and the public
leaf to the recryptor in its normal PKI provisioning sequence. The `recryptor-client` tag remains
available for targeted operations. Deployment requires separate authorization. The Galaxy destination
configuration names the Pulsar client files and private listener. These are prepared changes, not
evidence of deployment or successful delivery. The operator handoff is a proposal pending independent
review. The demo's cross-job isolation, mounts, key access, and invocation controls remain unverified.
Do not enable the path until delivery and the
runtime boundary are resolved. After separately authorized deployment,
operators must verify delivery and the boundary using the [deployment checks](docs/superpowers/plans/2026-11-26-keycloak-recryptor-auth.md#task-4-verify-and-record-the-supported-deployment).
Do not report the boundary as verified or make an end-to-end security claim until those checks pass.
Local listener tests do not establish those deployment controls.

## Compute-mode API

Compute mode exposes three header-focused routes:

- `POST /get_compute_key_info`
  - Request:
    - `crypt4gh_user_public_key` (string, full Crypt4GH user public key content)
  - Response:
    - `crypt4gh_compute_public_key`
    - `crypt4gh_compute_keypair_id`
    - `crypt4gh_compute_keypair_expiration_date`

- `POST /recrypt_header_to_job_key`
  - Request:
    - `crypt4gh_header` (base64-encoded Crypt4GH header bytes)
    - `crypt4gh_compute_keypair_id`
    - `crypt4gh_job_public_key` (string, full Crypt4GH job public key content)
  - Response:
    - `crypt4gh_header` (base64-encoded rewritten header)
    - `crypt4gh_compute_public_key`
    - `crypt4gh_compute_keypair_id`
    - `crypt4gh_compute_keypair_expiration_date`

- `POST /recrypt_header_to_user_key`
  - Request:
    - `crypt4gh_header` (base64-encoded Crypt4GH header bytes)
    - `crypt4gh_compute_keypair_id`
  - Response:
    - `crypt4gh_header` (base64-encoded rewritten header)
    - `crypt4gh_compute_keypair_id`
    - `crypt4gh_compute_keypair_expiration_date`

### Header-only contract

These routes are header-only in this slice: the service receives and returns Crypt4GH header bytes (base64-encoded) and key metadata; no full encrypted body payload is sent through these API endpoints.

### Header handling

The service does not write Crypt4GH headers to files. This applies to the user-mode
`POST /recrypt_header` route and both compute recryption routes. A short-lived runner process
receives the input header through a private pipe and returns the recrypted header through a pipe.
Headers and the key passphrase are not put in process arguments, the environment, logs or error
responses. The `headers/` directory in the working directory now holds only temporary per-request
public-key files, which the service removes when the request ends.

Earlier versions wrote header files to `headers/`. The service does not remove files left by those
versions. An operator can inspect and remove them manually.

This statement covers only files written by this service. It does not cover how the operating system
handles process memory, swap or crash dumps, or how Galaxy, Pulsar or other clients store headers.

## Browser access and CORS

Only user mode is browser-facing, and it enables CORS only for the exact origins listed in
`allowed_origins`. Cookies and other browser credentials are not accepted, and the only non-safelisted
request header allowed is `Content-Type`.

Compute mode never installs CORS middleware. CORS is a browser boundary, not authentication; Service B
must still be reachable only through an authenticated and authorized compute-side channel.
