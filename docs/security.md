# Security: threat model, protections and known limitations

This document explains what the Crypt4GH Recryptor Service must protect against, how it protects
data, and where its protection is not complete yet. It covers the service itself. It also covers
the parts of the surrounding system that decide what the protection of the service is worth: the
Galaxy integration ([galaxyproject/galaxy#23986](https://github.com/galaxyproject/galaxy/pull/23986)),
Pulsar and the deployment.

The document describes release v0.10.0, and the Galaxy pull request as of December 2026. The
SemSec demonstration runs an earlier Galaxy branch, which differs in some points (see
[Versions](#versions)). Nobody
has reviewed the service against this threat model as a whole yet
([#25](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/25)). The findings below
come from a review of the design. That review looked for threats that come from an unclear threat
model. It was not a complete audit.

- [Terms](#terms)
- [Abbreviations](#abbreviations)
- [How the parts work together](#how-the-parts-work-together)
- [Versions](#versions)
- [Threat model](#threat-model)
- [How data is protected](#how-data-is-protected)
- [What a breach gives an attacker](#what-a-breach-gives-an-attacker)
- [Risk and priority](#risk-and-priority)
- [Known limitations](#known-limitations)
- [What was checked and holds](#what-was-checked-and-holds)
- [Guidance for deployers](#guidance-for-deployers)
- [Changes needed in Galaxy and Pulsar](#changes-needed-in-galaxy-and-pulsar)
- [Related issues](#related-issues)

## Terms

The service runs in two modes. This document uses these names for them and for the other parts:

| Term | Meaning |
| --- | --- |
| **User-side recryptor** | The service in user mode (`crypt4gh-recryptor-service user`). It runs on the user's computer and holds the user's private key. Galaxy's web page in the user's browser calls it. |
| **Compute-side recryptor** | The service in compute mode (`crypt4gh-recryptor-service compute`). It runs on the compute side and holds the compute key pairs. It has two listeners. |
| **Public listener** | The listener of the compute-side recryptor that the user-side recryptor calls, through a proxy from the internet. Route: `POST /get_compute_key_info`. It accepts only Keycloak access tokens. |
| **Internal listener** (Pulsar listener) | The listener of the compute-side recryptor that jobs on the Pulsar hosts call. Routes: `POST /recrypt_header_to_job_key` and `POST /recrypt_header_to_user_key`. It accepts only one pinned client certificate. |
| **Client key** | The private key of the client certificate that the internal listener pins. It is on the Pulsar hosts. Whoever holds it can call the internal listener. |
| **Orchestrating Galaxy** | The Galaxy server that users work in. Typically a public server. It stores datasets, sends jobs to Pulsar and stores grants. |
| **Pulsar** | The service on the compute side that receives jobs from Galaxy and runs them. |
| **Compute side** | The Pulsar hosts, the compute-side recryptor and OpenBao. The secure processing environment. |
| **OpenBao** | The secret store where the compute-side recryptor keeps claims and compute key pairs. |
| **User key pair** | The user's own Crypt4GH key pair. The data archive encrypts data for its public key. |
| **Compute key pair** | A short-lived key pair (7 days by default, `keys.lifetime_secs`) that the compute-side recryptor makes for one user key. |
| **Header** | The part of a Crypt4GH file that holds the file's data key, encrypted for one or more public keys. Who can decrypt the header can decrypt the file. |
| **Compute header** | A header that the user-side recryptor has recrypted for a compute public key. |
| **Grant** | Galaxy's record that a user authorised a dataset for computation. It holds the compute header and the compute key pair ID. |
| **Claim** | The compute-side recryptor's record that binds a user public key to the first Keycloak identity that asked for it. |
| **Job key pair** | A key pair that a job makes for itself, used only by that job. |
| **Protection plan** | A file that Galaxy writes into the job's directory. It lists the compute headers and key pair IDs of the job's inputs, and which compute key pair the outputs are for. |
| **Job script** | The shell script that Galaxy writes for each job, and that Pulsar runs. It runs the stage-in step, the tool and the output step. |

## Abbreviations

| Abbreviation | Meaning |
| --- | --- |
| API | Application programming interface: the routes that a program calls |
| CA | Certificate authority: an issuer of certificates that clients trust |
| CI | Continuous integration: the tests that run automatically for each change |
| CORS | Cross-origin resource sharing: the browser rules for which web pages can call a service |
| EGA | European Genome-phenome Archive |
| HSM | Hardware security module: a device that holds keys and uses them without letting them out |
| HTTPS | HTTP over TLS |
| ID | Identifier |
| KiB | Kibibyte: 1024 bytes |
| PEM | A text format for keys and certificates |
| PKCE | Proof Key for Code Exchange: a protection of the sign-in against stolen authorisation codes |
| PKI | Public key infrastructure: the CAs, certificates and keys of a deployment |
| PR | Pull request |
| S256 | The SHA-256 method of PKCE |
| TLS | Transport Layer Security: encryption and authentication of network connections |
| TPM | Trusted Platform Module: a chip in a computer that holds keys |
| URL | Web address |
| VCF | Variant Call Format: a file format for genetic variants |
| VM | Virtual machine |
| X25519 | The key exchange algorithm that Crypt4GH keys use |

## How the parts work together

Crypt4GH encrypts the data of each file with a data key. The file's header holds the data key,
encrypted for one or more public keys. Recrypting the header for another public key gives that key
access to the whole file. The data itself does not change. The service only ever handles headers.

1. **The user authorises a dataset.**
   1. In the user's browser, Galaxy's web page sends the header of the dataset to the user-side
      recryptor on `https://localhost:61357`.
   2. The user-side recryptor asks the public listener of the compute-side recryptor for a compute
      public key. It sends the user's public key and the user's Keycloak access token.
   3. The compute-side recryptor makes a compute key pair for the user's key, or uses the current
      one, and returns the public key and the key pair ID.
   4. The user-side recryptor decrypts the header with the user's private key and encrypts it for
      the compute public key. It returns this compute header to the web page.
   5. Galaxy stores the compute header and the key pair ID as a grant. The user's private key never
      leaves the user's computer.
2. **A job decrypts its inputs.**
   1. Galaxy writes the job script and the protection plan, and sends the job to Pulsar.
   2. On the Pulsar host, the stage-in step of the job script makes a job key pair. It sends each
      compute header, with the key pair ID and the job public key, to the internal listener. It
      authenticates with the client key.
   3. The compute-side recryptor decrypts each header with the compute private key and encrypts it
      for the job public key.
   4. The stage-in step decrypts the inputs. The tool then runs in a container on the decrypted
      inputs.
3. **The outputs go back to the user.**
   1. The output step encrypts each output with a new data key, with a header for the compute
      public key.
   2. It sends the header to the internal listener, which recrypts it for the user's public key.
   3. The encrypted outputs go to Galaxy. Only the user can decrypt them.

The user chooses which compute-side recryptor to trust. The user-side recryptor gets its address
and CA from its own configuration (`compute.host`, `compute.port`, `compute.ca_path`), not from
Galaxy. Galaxy can choose among compute destinations that use that compute-side recryptor.

## Versions

| Part | This document | SemSec demonstration |
| --- | --- | --- |
| Recryptor | v0.10.0 | v0.10.0 |
| Galaxy | Pull request [#23986](https://github.com/galaxyproject/galaxy/pull/23986), commit `51e08c7` (December 2026) | Branch `crypt4gh_demo_fixes` of `davelopez/galaxy`, commit `0560207` (November 2026) |
| Pulsar server on the Pulsar host | 0.16.0 | 0.16.0 |

The Galaxy branch of the SemSec demonstration is the basis of the SemSec reports, but nobody
develops it further. All further work on the Galaxy integration happens in the pull request. The
pull request was rebased on a newer Galaxy, so the two do not share their history. The SemSec
deployment moves to the code of the pull request in
[deployment #10](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/10).

The code that decrypts and encrypts on the Pulsar host (`galaxy-protected-stage` and the setting
of metadata) is Galaxy's own code, not part of the Pulsar package. Pulsar runs it from a copy of
Galaxy on the Pulsar host (`galaxy_home`). Its version is therefore the Galaxy version in the
table, not the Pulsar version. The pull request does not change the Pulsar package.

Differences that matter for security:

- **The protection plan (A9).** Open in the SemSec demonstration: the plan with the compute headers
  stays in the job's `configs` directory, which is mounted into the tool's container while the tool
  runs. Fixed in the pull request.
- **Checks of the Pulsar destination.** The pull request checks more settings of a Pulsar
  destination before it starts a protected job. These checks are in Galaxy's code, so they help
  against mistakes in the configuration, not against a breached Galaxy.
- **Lifetimes.** In the SemSec demonstration, Galaxy's job configuration sets how long a protected
  job may run (a walltime limit), and Galaxy checks the grants against it. In the pull request, the
  compute-side recryptor sets these limits, with the lifetime of the compute key pairs and
  `keys.min_remaining_secs`.
- **Documentation.** The administrator documentation of the pull request describes what deployers
  of the compute side must protect, and supports protected jobs only on Pulsar with tools in
  containers.

Unless a limitation below says otherwise, it applies to both versions.

## Threat model

### Trust

This table lists the people, systems and code that the design depends on, and how far it trusts
each of them.

| Part | Trust | Notes |
| --- | --- | --- |
| The user, their computer and the user-side recryptor | Trusted | Holds the user's private key. Measures that make attacks on it harder are still useful. |
| The orchestrating Galaxy: its code, database, administrators and the web pages it serves | **Not trusted** | A breached Galaxy must not be able to decrypt data. |
| The compute side: Pulsar hosts, the compute-side recryptor and OpenBao | Trusted | The trust boundary. If an attacker breaches it, the damage must still be limited in scope and in time. |
| The identity provider (Keycloak, or a federated provider) | Trusted by the user and by the compute side | Galaxy's operators must not run it. Its administrators can act as any user, for example with Keycloak's impersonation feature. Its other users are not trusted. |
| Tools that run on decrypted data | Not trusted | They run in containers. Screening tools is not sufficient: crafted input data can exploit a parser in an ordinary tool. |
| The data archive (EGA or a national node) | Trusted | Encrypts data for the user's public key. |
| The infrastructure provider: the operators of the cloud or virtualisation layer under the compute side | Trusted, as part of the compute side | Can read the disks, and often the memory, of the virtual machines, also through snapshots. Confidential VMs reduce this trust. |
| Galaxy and Pulsar code that runs on the compute side, and the job script that Galaxy writes | Needed, but not trusted alone | Large and fast-changing. Each important protection has an independent guard. See [The code base](#the-code-base). |
| Guards: the compute-side recryptor's own checks, and a validating gateway | Trusted | Small, change slowly, reviewed against this threat model. |

The design treats the orchestrating Galaxy as untrusted because Galaxy is typically a public
server, run by people who have no agreement with the data holders. The design must stay secure if
an attacker controls Galaxy's code or database, or if a Galaxy administrator acts against the
users.

### The code base

Who runs a part is one source of risk. Where its code comes from, and how fast that code changes,
is another.

The compute side runs code from the Galaxy and Pulsar projects: Pulsar itself, the stage-in and
output steps (`galaxy-protected-stage`), and the code that sets metadata on decrypted files.
Galaxy also writes the job script. These code bases are large, change fast and have many
contributors. Nobody reviews their changes against this threat model. A feature added for another
reason can silently break a protection, for example with a new mount, a new route or a new way to
send output streams. A path that was secure can become insecure again in a later release.

Who chooses the version matters as much. In the SemSec demonstration, the playbook installs the
Galaxy code on the Pulsar host from the same repository and commit as the Galaxy server
(`galaxy_commit_id` of the Galaxy host). Each upgrade of Galaxy thus also replaces the code that
decrypts the data on the compute side, and nobody on the compute side reviews it. The compute
operator must choose and pin that version separately. The two versions must still fit together:
until a versioned interface (GP14) checks this, the compute operator compares them before each
upgrade.

Two other sources of code have the same kind of risk. The container images of tools come from
public registries, and an image can change under the same name. The recryptor's own dependencies
are pinned with hashes in `uv.lock`.

The design therefore treats this code as necessary, but not sufficient alone. An honest Galaxy
with a bug can have the same effect as a breached Galaxy (see A6). Each important protection has
two layers:

- **The fix:** the change in the part where it belongs, for example in Pulsar's configuration.
- **A guard:** a second, independent check of the same property, in a part that is small, changes
  slowly and is reviewed against this threat model. It catches bugs and regressions in the fix,
  and attacks that get around it.

### Goals

1. A breached Galaxy, including its administrators, cannot decrypt data, and cannot make another
   party decrypt data for it.
2. A breached Pulsar host or compute-side recryptor gets as little as possible: only the data of
   jobs that run while it is breached, not the data of earlier or later jobs.
3. A user of the identity provider cannot use or block the keys of another user.
4. Decrypted data stays on the compute side. Users get job outputs encrypted for their own key.
5. The protections do not depend only on one large, fast-changing code base being free of bugs,
   exploits and regressions. A second, independent check enforces the most important properties.

### Out of scope

The service and the SemSec project do not try to solve these problems. Where a deployment can
still reduce the risk, [Guidance for deployers](#guidance-for-deployers) tells how.

- Escapes from tool containers, and protection against root on the compute hosts (for example with
  confidential computing or attestation).
- Screening tools for malicious content.
- Security of the user's computer and operating system.

## How data is protected

The service itself does these things:

- **Two listeners for two kinds of callers.** The public listener accepts only Keycloak access
  tokens. It checks them with the identity provider (token introspection): the token must be
  active, and its issuer, audience and expiry must match. The internal listener accepts only one
  pinned client certificate. It pins the certificate itself (the leaf), not its CA.
- **First-claim binding.** The first authenticated request for a user public key binds that key to
  the issuer and subject of the token. A request from another identity gets status `409`.
- **Short-lived compute key pairs.** A compute key pair is valid for 7 days by default. A job can
  start only with a pair that has at least `keys.min_remaining_secs` left. OpenBao stores the
  private keys encrypted with the compute passphrase.
- **Headers stay in memory.** A short-lived runner process does each recryption. It gets headers,
  keys and the passphrase through pipes. They are not in files, process arguments, the environment,
  logs or error responses. All recryption failures give the same status `422`, so an error tells
  nothing about the header. The service does not give `C4GH_LOG` to the runner, because the
  Crypt4GH library writes private key material to its log at debug level. See
  [Header handling](../README.md#header-handling) in the README.
- **Secrets are never settings.** A setting can only name a file that holds a secret. See
  [Secrets](../README.md#secrets) in the README.
- **Sign-in of the user-side recryptor.** It uses PKCE (S256) and `state`, and a callback URL that
  must match the registered one exactly. Its browser interface accepts requests only from the exact
  origins in `allowed_origins`, without cookies or other credentials. See
  [Browser access and CORS](../README.md#browser-access-and-cors) in the README.
- **TLS for all connections.** The service checks the certificate and host name of each server
  that it connects to. See [Trusted certificates](../README.md#trusted-certificates) in the README.
- **A narrow OpenBao policy.** The compute-side recryptor cannot delete, list or change metadata.
  See the [OpenBao operating guide](../README.md#openbao-operating-guide) in the README.

## What a breach gives an attacker

This table shows what an attacker gets today from each kind of breach, and what would limit it.
The labels (A1, B2, …) refer to [Known limitations](#known-limitations).

| Breach | What the attacker gets today | What would limit it |
| --- | --- | --- |
| The orchestrating Galaxy (code, database or administrators) | Any job script it likes, run on the Pulsar host where the client key is (A1–A5). With that, the decryption of any dataset that has a grant with a valid compute key pair. Directly: all compute headers, and the tools' output streams (A7). | The compute side decides what runs (A1), and a gateway checks it. Then Galaxy gets nothing it can decrypt. |
| A Pulsar host | The decrypted data of the jobs that run. Every compute header that it has seen, which it can recrypt with the client key for as long as the pairs can start jobs (up to 7 days). The client key itself, which still works after the breach, and is the same on every Pulsar host. | Per-job authorisation ([#7](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/7)): only the jobs that run during the breach. One client certificate for each host, which an operator can revoke ([#13](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/13), [#22](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/22)). |
| The host of the compute-side recryptor | The passphrase and the OpenBao token, so every compute private key, also expired ones (B5). Together with Galaxy's database: every dataset that anyone ever authorised. | Destroy expired pairs ([#12](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/12)). Keep the keys out of reach of the public listener ([#16](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/16)). |
| Copies of Galaxy's database and of OpenBao's data and secrets, for example from backups | Every dataset that anyone ever authorised (B5). | Destroy expired pairs and grants ([#12](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/12)). Keep backups for a limited time only. |
| A user of the identity provider | Can claim another user's public key first, and lock its owner out (B2). | Proof of possession ([#21](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/21)). |
| The infrastructure provider, or someone with a VM snapshot | What the snapshot holds: the decrypted data of running jobs, the client key and OpenBao's data. If the snapshot includes memory, also keys and passphrases. | Full-disk encryption with the key out of the provider's reach; no snapshots, or only encrypted ones; confidential VMs. |
| A gateway, if one is built | It is part of the compute side. As a guard alone, it can let through what it should refuse, but it cannot decrypt anything. As key holder, the same as a Pulsar host with the client key (B1). | Keep it small and reviewed, on its own host. |
| A tool, or crafted input data that exploits a tool | The decrypted data of its job. With network: a way to send it anywhere (A2). Without network: only covert channels (D3). | No network for tool containers, enforced on the compute side. |

## Risk and priority

This section rates the risk of each limitation in [Known limitations](#known-limitations), and puts
the fixes in order. The ratings come from the design review. They are judgements, not
measurements. Change them when the design or the deployment changes.

**Risk** combines how easy the attack is with how much it gives:

- **High:** one party that the threat model does not trust (a breached Galaxy, crafted input data,
  or one user) can get decrypted data, or many users are affected.
- **Medium:** the attack needs a breach of the trusted compute side, more than one condition, or
  access that few have. Or it gives only parts of data, or it blocks access to data.
- **Low:** the attack is hard, or it gives little.

**Priority** tells when to fix:

- **Must:** fix before the system holds real sensitive data. Small fixes of real risks are also
  here.
- **Should:** fix soon, or before the system grows (more hosts, a federated identity provider).
- **Could:** fix when the related part changes, or when time allows.
- **Document:** no fix is planned. State the limitation to users and deployers.

**Where** tells which part must change: the recryptor, Galaxy or Pulsar, the gateway, or the
deployment. GP numbers refer to [Changes needed in Galaxy and Pulsar](#changes-needed-in-galaxy-and-pulsar). **Guard** tells which part checks the property independently, if any (see
[The code base](#the-code-base)).

| Label | Limitation | Risk | Priority | Where | Guard |
| --- | --- | --- | --- | --- | --- |
| A1 | Galaxy writes the job script, and it runs next to the client key | High | Must | Galaxy/Pulsar (GP1), Deployment | Gateway |
| A4 | Pulsar's `private_token` lets Galaxy run any command | High | Must, with A1 | Galaxy/Pulsar (GP1), Deployment | Gateway |
| A5 | Pulsar's download route lets Galaxy read files of a running job | High | Must, with A1 | Galaxy/Pulsar (GP5) | Gateway |
| A3 | Galaxy's job configuration sets settings of the compute side | High | Must, with A1 | Galaxy/Pulsar (GP3), Deployment | Gateway |
| A2 | Galaxy sets the container options; tool containers have network | High | Must | Deployment now, Galaxy/Pulsar (GP4) later | Gateway |
| A6 | A job can encrypt its outputs for another user | High | Must | Recryptor ([#24](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/24)), Galaxy/Pulsar (GP6) | Recryptor ([#24](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/24)) |
| A8 | Credentials for the object store in the job directory | High | Must (fix in progress) | Galaxy/Pulsar (GP8) | Gateway |
| A7 | The tool's output streams go to Galaxy | Medium | Must (small fix) | Galaxy/Pulsar (GP7) | Gateway |
| B4 | The public listener does not check the client of a token | Medium | Must (small fix) | Recryptor ([#23](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/23)) | — |
| E | Data left behind on the Pulsar hosts | Medium | Must | Deployment | Gateway (cleanup only) |
| B1 | The client key authenticates a holder, not a job | Medium | Should | Recryptor ([#7](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/7), [#6](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/6)), Galaxy/Pulsar (GP18), possibly Gateway (key holder) | — |
| B2 | Anyone can claim another user's public key first | Medium | Should; Must before a federated identity provider | Recryptor ([#21](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/21)) | — |
| B3 | Nobody can revoke a compute key pair | Medium | Should | Recryptor ([#22](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/22)), Galaxy/Pulsar (GP12) | — |
| B5 | Nothing destroys expired compute key pairs | Medium | Should | Recryptor ([#12](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/12)), Galaxy/Pulsar (GP11), Deployment | — |
| B7 | Both listeners run in one process | Medium | Should | Recryptor ([#16](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/16)) | — |
| B9 | Everything on a Pulsar host can use the client key | Medium | Should, after its own design | Galaxy/Pulsar (GP2), Deployment, possibly Gateway (key holder) | — |
| C1 | Galaxy's web page controls the user-side recryptor | Medium; High with A1 | Should | Recryptor ([#26](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/26)) | — |
| C3 | The service installs a local CA | Medium, mostly outside this service | Should | Recryptor ([#14](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/14)) | — |
| D3 | Outputs can leak data through what is not encrypted | Medium | Should, and document | Galaxy/Pulsar (GP13), Recryptor | Gateway (possible) |
| B6 | One pinned client certificate for all Pulsar hosts | Low; Medium with more hosts | Could; Should before a second host | Recryptor ([#13](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/13)), Deployment, or possibly Gateway (key holder) | — |
| A9 | The tool can read the compute headers | Low | Done in the pull request; open in the SemSec demonstration | Galaxy/Pulsar (GP9) | Gateway |
| A10 | Galaxy administrators can act as other users | Low | Could | Deployment; Galaxy/Pulsar (GP19; GP1, GP6) | Gateway |
| A11 | Tools that declare credentials can run on decrypted data | Low | Could | Galaxy/Pulsar (GP10) | Gateway |
| C2 | Another process can take the callback port | Low | Could | Recryptor ([#11](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/11)) | — |
| B8 | The compute private keys must leave OpenBao to be used | Low | Document | — | — |
| D1 | Crypt4GH does not prove who encrypted a file | Low | Document | — | — |
| D2 | Segments can be moved | Low | Document | — | — |

A1, A3, A4 and A5 have one fix in common: the compute side, not Galaxy, decides what runs on it.
That is the largest change, and the most important one. Until it exists, the design does not meet
its first goal: a breached Galaxy can decrypt data. The gateway guards that fix; it does not
replace it.

## Known limitations

Each limitation tells what the problem is, gives an example, and tells what would fix it. For
risk and priority, see [Risk and priority](#risk-and-priority).

### A. The boundary on the compute side depends on the Galaxy integration

The compute-side recryptor trusts whoever holds the client key. Code on the Pulsar host decides
what that key is used for. Today, most of that code and its settings come from the orchestrating
Galaxy. Pulsar is designed for a Galaxy that it can trust, and this design assumes the opposite.
Thus the boundary on the compute side is not yet where the threat model needs it.

The limitations in this group are outside the recryptor. They are here because they decide what
the protection of the recryptor is worth. A1 is the most important.

Each fix in this group has two layers (see [The code base](#the-code-base)). The **fix** removes
the problem in the part where it belongs, mostly by taking power from Galaxy over the compute side.
The **guard** checks the result independently, mostly in a validating gateway (see
[A guard on the compute side](#a-guard-on-the-compute-side-a-validating-gateway)). The guard does
not replace the fix: it is there because the fix lives in code that changes fast.

- **A1. Galaxy writes the job script, and the job script runs next to the client key.** (risk: High)
  Galaxy writes the job script, and Pulsar runs it on the Pulsar host, outside the tool's
  container. The stage-in step that uses the client key runs from that script, as the same system
  user. Nothing separates the code that uses the client key from the script that Galaxy sends.

  *Example:* An attacker controls Galaxy. Galaxy's database has the compute header of a victim's
  dataset. The attacker sends a job whose script calls the internal listener directly, with the
  client key, the victim's compute header and a job public key that the attacker made. The
  compute-side recryptor returns the header encrypted for the attacker's key. Galaxy already has
  the encrypted file, so the attacker can now decrypt it. This works for as long as the victim's
  compute key pair can still start jobs: until less than `keys.min_remaining_secs` is left.

  *Fix:* The compute side writes the job script, from a description of the job (tool, inputs,
  parameters) that Galaxy sends. Galaxy does not send commands. Galaxy still chooses the inputs, so
  the fix of A6 ([#24](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/24)) is also necessary. Separate system users on the Pulsar host do not fix A1
  alone, but they limit the effect of a breached Pulsar host (see B9).

  *Guard:* The gateway refuses jobs that contain shell commands, and jobs for tools that are not
  allowed.

- **A2. Galaxy sets the container options, including the network.** (risk: High) By default, tool
  containers have network: Docker's bridge network, or the host's network with Apptainer. The host's
  network reaches not only the internet but also Galaxy, the object store, the compute-side
  recryptor and OpenBao.

  *Example:* A crafted VCF file exploits a parser bug in an ordinary, screened tool. The exploit
  sends the decrypted inputs of the job to a server on the internet. The user who ran the job did
  nothing wrong.

  *Fix:* No network at all for tool containers (`--net --network none` for Apptainer, `--net none`
  for Docker). Blocking only the internet is not sufficient. The compute side must set it, in
  Pulsar's configuration or in Apptainer's system configuration, so that Galaxy cannot turn it off.

  *Guard:* The gateway refuses jobs whose container options give network.

- **A3. Galaxy's job configuration sets settings of the compute side.** (risk: High) These settings
  are: the address of the compute-side recryptor, its CA, the paths of the client key, `cleanup_job`
  and verbose errors.

  *Example:* A breached Galaxy points `crypt4gh_recryptor_ca_cert` to a CA of its own and
  `crypt4gh_recryptor_url` to a server that it controls, or turns on verbose errors, so that error
  traces with decrypted data come back to it (A7). The code of the pull request removes the job
  directory of each protected job, whatever `cleanup_job` says, but a breached Galaxy can skip that
  too: the job script and the cleanup call come from Galaxy. The job directories, with the
  decrypted data in them, then stay on the Pulsar host, where A5 lets Galaxy read parts of them.

  *Fix:* Pulsar reads these settings from its own configuration
  ([deployment #7](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/7)).

  *Guard:* The gateway refuses jobs that contain these settings.

- **A4. Pulsar's `private_token` lets whoever holds it run any command.** (risk: High) The command
  runs as the Pulsar user. That is how Pulsar works: it trusts Galaxy. Galaxy holds the token.

  *Example:* The same attack as in A1, without a tool: Galaxy sends a command line that reads the
  client key and calls the internal listener.

  *Fix:* With the fix of A1, Pulsar accepts only job descriptions for protected jobs, not command
  lines. Pulsar's message-queue mode also removes the network port, but not this problem.

  *Guard:* The gateway refuses command lines.

- **A5. Pulsar's download route lets Galaxy read files of a running job.** (risk: High) The route
  `GET /jobs/{id}/files` returns files from the job's outputs, working and metadata directories.
  The decrypted inputs are outside its reach.

  *Example:* While a job runs, a breached Galaxy downloads the tool's output files before the
  output step encrypts them.

  *Fix:* A Pulsar option that turns the route off for protected jobs.

  *Guard:* The gateway blocks the route for protected jobs.

- **A6. A job can encrypt its outputs for another user.** (risk: High) The protection plan names the
  compute key pair that the outputs are encrypted for (`output_key_ref`), separately from the key
  pairs of the inputs. Galaxy writes the plan, and nothing on the compute side checks that they
  belong to the same user.

  *Example:* Mallory authorises a dataset of her own, so she has a compute key pair. A breached
  Galaxy runs a job with Alice's dataset as input and a tool that copies it. It sets the output key
  pair to Mallory's pair. The output step encrypts a copy of Alice's data for Mallory. A bug in an
  honest Galaxy could have the same result.

  *Fix:* The compute-side recryptor returns a fingerprint of the user key, and the stage-in and
  output steps check that the inputs and the output key pair have the same fingerprint
  ([#24](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/24)). An earlier Galaxy
  implementation had this rule: one user key for each job.

  *Guard:* The compute-side recryptor refuses an output recryption for a key pair with another
  fingerprint than the one that the output step expects (`expected_user_key_fingerprint`, [#24](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/24)).
  This check does not depend on the Galaxy code.

- **A7. The tool's output streams go to Galaxy.** (risk: Medium) Pulsar sends the tool's standard
  output and standard error to Galaxy. Galaxy removes them only when it stores the job in its
  database. Before that, Galaxy writes to its log the start of the standard error (for older tools)
  and the messages of the tool's error patterns, which can contain the text that matched. The job
  script's own output is not removed either. That output includes error traces from the stage-in
  step and from the setting of metadata on decrypted files.

  *Example:* A tool stops with "invalid record: chr1 12345 rs123 A G …" on standard error. That
  line is personal genetic data, and it is now in Galaxy's memory and possibly in its log.

  *Fix:* Pulsar sends no tool output streams for protected jobs, only the exit code. The job
  script's own output is treated the same way.

  *Guard:* The gateway removes output streams from Pulsar's answers for protected jobs.

- **A8. Credentials for the object store are in the job directory.** (risk: High) With Pulsar's
  remote metadata, Pulsar writes the outputs to the object store directly. The credentials for that
  are in the job directory. They give read and write access to the whole store.

  *Example:* A breached Pulsar host, or a breached Galaxy through A1, reads the credentials and
  replaces another user's encrypted files in the store. A breached Galaxy can also download the
  credentials through Pulsar's download route (A5): they are in `object_store_conf.json` in the
  metadata directory, which the route covers. This comes from reading the code, not from a test.

  *Fix:* Galaxy PR [#25246](https://github.com/galaxyproject/galaxy/pull/25246) replaces the
  credentials with a signed URL for each file.

  *Guard:* The gateway refuses job setups that contain credentials for the object store.

- **A9. The tool can read the compute headers (fixed in the pull request, open in the SemSec
  demonstration).** (risk: Low) The
  protection plan holds the compute headers of the job's inputs. Galaxy writes it to the job's
  `configs` directory, which is mounted into the tool's container. Since commit
  [9b11974](https://github.com/galaxyproject/galaxy/commit/9b119749ac6db26b0c49f198b6dd942022631695)
  in the pull request, the stage-in step moves the plan into the job's `_protected` directory
  after it decrypts the inputs, before the tool runs. Only `_protected/inputs` is mounted into the
  tool's container. The job script's own copy of `configs`, which reruns start from, is not mounted
  either. A test tool checks, on the local runner and on Pulsar with Docker, that no copy of the
  plan is visible from inside the container.

  The protection depends on Galaxy's code: a later change to the mounts or to the stage-in step can
  bring the problem back. Galaxy also controls the container options (A2, A3). A leaked header
  alone gives nothing: a tool cannot use it without the client key.

  *Example (before the fix):* A tool copies the compute headers from `configs` into an output.
  Together with the client key (B9), or with a breached Pulsar host, they decrypt the whole
  dataset, as long as the compute key pair can still start jobs.

  In the Galaxy branch of the SemSec demonstration, the plan stays in `configs` while the tool runs
  (see [Versions](#versions)).

  *Fix:* Done in the pull request (GP9). Keep the test, so that a regression fails in CI. Move the
  SemSec demonstration to the code of the pull request
  ([deployment #10](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/10)).

  *Guard:* The gateway refuses container mounts that the compute side does not allow.

- **A10. Galaxy administrators can act as other users.** (risk: Low) Galaxy can let administrators
  impersonate users (`allow_user_impersonation`). An administrator who does this can start jobs
  with the user's grants. Alone, this gives nothing: the outputs are encrypted for the user. But it
  is another way into A1 and A6, without a breach of Galaxy.

  *Example:* A Galaxy administrator impersonates Alice and runs a job on her dataset, with the
  output key pair set to the administrator's own pair (A6).

  *Fix:* Keep `allow_user_impersonation` off (the default). Galaxy states in the setup of each
  protected job that impersonation is off, and Pulsar refuses protected jobs without that
  statement (GP19). This catches a mistake in the configuration and regressions in an honest
  Galaxy. A breached Galaxy can turn impersonation on and make a false statement, so the real
  protection is the fixes of A1 and A6.

  *Guard:* The gateway refuses protected jobs without the statement.

- **A11. Tools that declare credentials can run on decrypted data.** (risk: Low) For protected
  inputs, Galaxy refuses tools that get the user's file sources, because they could send data out
  of Galaxy. It does not refuse tools that declare `<credentials>`, which exist to connect to
  external services. Without network (A2) the credentials are of no use.

  *Fix:* Galaxy refuses such tools for protected inputs, as it does for tools with file sources.

  *Guard:* The gateway's list of allowed tools does not include them.

#### A guard on the compute side: a validating gateway

A gateway is a small proxy on its own host, between Galaxy and Pulsar. Galaxy talks only to the
gateway. The gateway passes on Pulsar's API and the upload of datasets, and it checks each request
and each answer against fixed rules. It refuses everything that the rules do not allow.

The gateway is a guard, not the fix. It does not make jobs, and it does not hold rules that belong
in Pulsar or Galaxy. Its purpose is to reduce how much the protections depend on the Galaxy and
Pulsar code being free of bugs, exploits and regressions (see [The code base](#the-code-base)).

It checks these rules:

- **Requests:** only allowed tools; no shell commands; container options without network and with
  only the mounts that the compute side allows; none of the settings that belong to the compute
  side, such as turning cleanup off (A1–A4, A9, E).
- **Answers:** no tool output streams for protected jobs; no download route for protected jobs
  (A5, A7).
- **Storage:** signed URLs only, no credentials for the object store (A8).
- **Outputs, possibly:** only declared outputs, size classes and allowed metadata (D3). This rule
  is less clear-cut than the others.
- **Versions:** only versions of the interface between Galaxy and the compute side that it knows.

For the gateway to be a useful guard, it must stay small, change slowly, have its own version, and
have a test for each rule. Its review must be against this threat model. It must run on a host
that only the compute operator controls. A breached gateway is a breach of the compute side.

A possible second role, which is a fix and not a guard: the gateway could hold the client key, and
make the recryption calls for each job after it checks them against that job. Then the Pulsar hosts
would hold no client key (see B1 and B6). This is only an idea. It changes what the gateway is, and
needs its own design and review before anyone decides on it.

No such gateway exists yet. See [#27](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/27).

### B. The compute-side recryptor

- **B1. Between Pulsar and the compute-side recryptor, the client key authenticates a holder, not a
  job.** (risk: Medium) The internal listener accepts any request that comes with the client key. It
  does not know which job sends the request, or for which user. It recrypts any compute header for
  any job key, for as long as the compute key pair can still start jobs. A compute header is
  therefore as sensitive as the client key.

  *Example:* An attacker copies the client key from a Pulsar host, or from a backup of it. Later,
  the attacker gets compute headers from Galaxy's database. From any host that can reach the
  internal listener, the attacker can now recrypt those headers for a key of their own.

  *Fix:* Per-job authorisation signed by Galaxy
  ([#7](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/7)) limits a breached
  Pulsar host to the jobs that Galaxy sends while it is breached. It does not help against a
  breached Galaxy; that needs A1. An audit log that can be compared with Galaxy's job records
  ([#6](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/6)) shows misuse.

  A possible further fix, which needs its own design and review: move the client key from the
  Pulsar hosts to the gateway (see
  [A guard on the compute side](#a-guard-on-the-compute-side-a-validating-gateway)). The gateway
  would make the recryption calls for each job, after it checks them against that job. Then a
  breached Pulsar host holds no client key, and gets only the decrypted data of its own jobs. A
  copied key from a Pulsar host no longer exists. B6 then no longer applies to the Pulsar hosts:
  each can have its own credential for the gateway, which an operator can revoke alone. B6 applies
  to the gateways instead, if there is more than one. This would also make the gateway a more
  valuable target, and give it a larger role than a guard. Whether it is worth that needs to be
  thought through separately.

  The compute deployer must protect the client key, the compute headers, the job files and the
  decrypted data from the jobs of other users. Only the stage-in and output steps should be able
  to use the client key and call the internal listener. File permissions do not isolate a tool that
  runs as the same system user, and a read-only mount still lets the tool read. The certificate
  itself is not secret.

- **B2. Anyone can claim another user's public key first.** (risk: Medium) User public keys are
  public. Anyone with an account that the compute-side recryptor accepts can ask for a compute key
  pair for another user's public key, before the owner does. The attacker cannot decrypt anything,
  because only the owner can make compute headers. But the owner then gets status `409` permanently,
  and loses access to the data already encrypted for that key. Claims cost nothing, so one account
  can also make an unlimited number of claim records.

  *Example:* Mallory knows Alice's public key from a shared archive request. Before Alice uses the
  service for the first time, Mallory asks for a compute key pair for Alice's key. Alice can then
  not use her key with this compute-side recryptor. The archive must encrypt her data again for a
  new key.

  *Fix:* Proof that the caller holds the private key
  ([#21](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/21)).

- **B3. Nobody can revoke a compute key pair.** (risk: Medium) A pair stays valid until it expires.
  The only way to stop all pairs is a new OpenBao namespace, which also removes all claims.

  *Example:* Alice thinks that her laptop was breached, or an operator finds that a Pulsar host
  was breached. Neither can stop the pairs that are in use. They stay valid for up to 7 days.

  *Fix:* Revocation by users and by operators
  ([#22](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/22)).

- **B4. The public listener does not check which client a token was issued to.** (risk: Medium) It
  checks issuer, audience and expiry, but not the client or the token type. Galaxy is a client of
  the same identity provider, and it stores the access tokens of its users. Today, only the setup of
  the identity provider keeps Galaxy's tokens out: only the client of the user-side recryptor adds
  the audience of the compute-side recryptor, and token exchange is off.

  *Example:* The identity provider adds the audience to all clients, for example through a shared
  client scope. A breached Galaxy can then use the stored tokens of its users to call the public
  listener in their names, and make claims for any public key (B2).

  *Fix:* Accept only access tokens issued to the client of the user-side recryptor
  ([#23](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/23)).

- **B5. Nothing destroys expired compute key pairs.** (risk: Medium) The 7-day lifetime limits what
  the compute-side recryptor will do. It does not limit what someone with the stored data can
  decrypt. Galaxy keeps every compute header, and OpenBao keeps every compute private key, also
  earlier versions of each record. So there is no forward secrecy: old data does not become safe
  when old keys expire.

  *Example:* Two years after a project ends, a copy of Galaxy's database leaks. An old OpenBao
  backup, its unseal keys and the compute passphrase are also found. Together they decrypt every
  dataset that anyone authorised.

  *Fix:* Destroy expired pairs and the old versions of the records, and delete expired grants in
  Galaxy ([#12](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/12)).

- **B6. The internal listener pins only one client certificate.** (risk: Low; Medium with more
  hosts) All Pulsar hosts must share one client key. If one host is breached, the key of all hosts
  is exposed, and an operator cannot cut off one host alone
  ([#13](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/13)).

- **B7. Both listeners run in one process.** (risk: Medium) The public listener, which can be
  reached from the internet through a proxy, shares the passphrase and the OpenBao token with the
  internal listener. A flaw in the public listener can thus reach all compute private keys
  ([#16](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/16)).

- **B8. The compute private keys must leave OpenBao to be used.** (risk: Low) Crypt4GH uses X25519
  keys, and OpenBao's transit engine cannot decrypt with them. So the compute-side recryptor reads
  the keys and decrypts with them itself. Whoever controls its host can reach all keys.

- **B9. Everything on a Pulsar host can use the client key.** (risk: Medium) The Pulsar API, the
  job script, and the stage-in and output steps all run as the same system user, and that user can
  read the client key. So a breach of any of them gives the client key: a bug in Pulsar's API, which
  Galaxy talks to; code from the stage-in or output step; or a tool that escapes its container.
  With the key, the attacker can call the internal listener for any compute header, also outside of
  jobs and after the breach is closed (see B1).

  *Example:* A crafted input file exploits a tool, and the tool escapes its container. It runs as
  the Pulsar user, copies the client key, and sends it out. The attacker can use the key until it
  is replaced.

  *Fix:* Keep the client key away from the code that does not need it. This needs its own design.
  The variants, from more to less protection:

  - Three system users: the Pulsar API, the job script and a key holder. The key holder makes the
    recryption calls for the job and does the decryption. This protects the key also against a
    breach of Pulsar's API.
  - Two system users: the job script as its own user, and Pulsar together with the key. The
    stage-in and output steps then move from the job script into Pulsar. This protects the key
    against the job script and the tool, but not against a breach of Pulsar's API.
  - The key off the host: in the gateway (see [#27](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/27)), or in a TPM or HSM (GP16). With a TPM or HSM,
    nobody can copy the key, but a breached process can still use it while the breach lasts.

  Each variant has costs:

  - The single-host managers of Pulsar run the job script as Pulsar's own user. Another user needs
    `sudo` rules or a privileged helper: new code, and a new attack surface.
  - A key holder is a new component, with its own interface (a local socket, for example), its own
    way to tell jobs apart, and its own limits. It needs its own design and review.
  - Files in the job directory are written and read by different users. This needs shared groups
    or access control lists, and cleanup needs privilege.
  - On a cluster, the job runs on a compute node, not on the Pulsar host. A call over the network to
    the key holder needs a credential for each job, which is the problem of B1 again.
  - More setup for deployers, and more ways to set it up wrong.

  The key holder can only limit each job to the job's own inputs if it gets the list of inputs from
  a trusted source: the fix of A1, or an authorisation for each job ([#7](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/7)). Without that, separation
  still has value: the key cannot leave the host, and each use goes through a job that the audit
  log ([#6](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/6)) records.

### C. The user side

- **C1. Galaxy's web page controls the user-side recryptor.** (risk: Medium; High with A1) The
  user-side recryptor recrypts each header that a page from an allowed origin sends. It does not ask
  the user. Thus a breached Galaxy can get grants for any of the user's datasets, not only those
  that the user chose.

  *Example:* A breached Galaxy adds script to its web page. While Alice uses Galaxy, the script
  sends the headers of all her datasets to her user-side recryptor, and Galaxy stores the compute
  headers. Alone, this gives Galaxy nothing it can decrypt. Together with A1, Galaxy can decrypt
  all of Alice's datasets.

  The same holds for any script that runs on Galaxy's address, also with an honest Galaxy: for
  example a user's HTML dataset that Galaxy shows without sanitising it (an administrator setting),
  or a visualisation plugin. Another Galaxy user could thus make grants for a victim's datasets.

  *Fix:* The user-side recryptor asks the user to confirm each recryption, and shows which dataset
  it is for ([#26](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/26)).

- **C2. Another process can take the callback port of the sign-in.** (risk: Low) The user-side
  recryptor receives the result of the sign-in on a fixed local port. Another process on the user's
  computer could listen on that port first. PKCE and `state` prevent it from using the code that it
  receives.

  *Fix:* A dynamic port, and a check that the callback reaches the process that started the
  sign-in ([#11](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/11)).

- **C3. The service installs a local CA that can sign certificates for any host.** (risk: Medium,
  mostly outside this service) Both
  modes always use HTTPS. At each start, after the checks of the passphrase, the keys and OpenBao,
  the service runs `mkcert -install`. mkcert makes a local CA if there is none, and makes the
  operating system and the browsers trust it. If the file at `tls.cert_path` or at `tls.key_path` is
  missing, the service makes a leaf certificate and private key there, signed by that CA. It then
  sets the mode of both files to `0600`. The leaf certificate is normally public. Its private key is
  secret.

  The [mkcert documentation](https://github.com/FiloSottile/mkcert) says that its CA files are
  normally in the user's application-data directory. `mkcert -CAROOT` shows the location, and the
  `CAROOT` environment variable selects another one. Other tools can share the CA: do not silently
  move, delete or replace it. Upstream describes mkcert as a development tool, and warns that its
  CA signing key is very sensitive. The [mkcert source](https://github.com/FiloSottile/mkcert/blob/master/cert.go)
  writes the CA key as an unencrypted PEM file with mode `0400`, and the leaf key as an unencrypted
  file with mode `0600`. It loads the CA key from a file, and has no interface to sign with a key
  held in the macOS Keychain. This comes from reading the source, not from a check of an installed
  version. A trusted CA certificate in the Keychain is different from its private key.

  The CA key can sign certificates for any host, not only `localhost`. If an attacker gets it, they
  can make certificates that every client that trusts the CA accepts. To impersonate a server, the
  attacker must also redirect, intercept or otherwise reach the client. Thus installing the CA can
  affect trust outside this service. Restrictive file modes do not protect against an attacker who
  runs as the same user or as an administrator, or against an unencrypted backup. Full-disk
  encryption reduces some offline risks, but it does not protect a key while the account is
  unlocked. A stolen leaf key covers fewer names, but together with a redirection it can also let
  an attacker impersonate the service.

  *Example:* Malware that runs as the user copies the mkcert CA key. Later, on a network that the
  attacker controls, it makes a certificate for the identity provider. The user's browser accepts
  it, and the attacker gets the user's password for the sign-in.

  For the data that this service protects, the risk is low: the attacker gets no keys from it. But
  the CA key lets an attacker impersonate any website to the user, for example their bank or their
  e-mail, which makes phishing much easier. The service installs that CA on each user's machine,
  so the rating reflects this wider risk.

  *Fix:* No decision yet, and mkcert stays for now. Issue
  [#14](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/14) tracks a setup
  without `mkcert -install` at each start. On the compute side, deployments should give the
  listeners certificates from their own PKI (see [Guidance for deployers](#guidance-for-deployers)).
  Options to investigate for the user side:

  - A certificate from an organisation's PKI would avoid making a CA. Provisioning, renewal,
    browser trust, host name and access to the private key still need a solution.
  - A publicly trusted certificate for a controlled domain avoids installing a private CA. It needs
    control of the domain and validation. It is not a certificate for `localhost`.
  - A dedicated local CA still needs installation of trust and protection of its signing key. A
    local TLS proxy also needs a certificate, and adds another boundary.
  - A self-signed `localhost` certificate with a Keychain key that cannot be exported could reduce
    the exposure of an exportable CA key. It still needs browser trust. To check: whether the TLS
    stack can use the key without exporting it, how each browser scopes the trust, and whether
    other processes can use the key. Linux and headless systems need their own solutions.
  - `mkcert -csr` can sign a request whose leaf key is managed separately, but mkcert still needs
    its CA signing key.

### D. The data format and covert channels

- **D1. Crypt4GH does not prove who encrypted a file.** (risk: Low) Anyone with the user's public
  key can encrypt data for it. An output encrypted for the user does not prove that a given job made
  it.

  *Example:* A breached Galaxy replaces a job's output with a file that it made itself, encrypted
  for the user's public key. The user cannot see the difference.

  *Possible fix, not designed yet:* The compute-side recryptor signs each output header that it
  recrypts for a user, together with the job and the output. The user can then check that an
  output came from the compute side. This needs a design of its own.

- **D2. Segments can be moved.** (risk: Low) Crypt4GH encrypts each 64 KiB segment separately, and
  does not bind a segment to its position. Edit lists can hide parts of a file. Someone with write
  access to the encrypted files can thus change the order of segments or remove some. They could do
  the same with unencrypted files. This is a general problem of file integrity, not a problem of the
  service.

- **D3. Outputs can leak data through what is not encrypted.** (risk: Medium) A tool that sees
  decrypted data can hide some of it in the parts of the output that are not encrypted: output
  names, datatype metadata, the number of outputs and their sizes. Without network for tool
  containers (A2), this is the main way left for decrypted data to leave the compute side.

  *Example:* A crafted input file exploits a parser bug in an ordinary, vetted tool. The exploit
  writes 64 output files, and the size of each file encodes a few bits of a person's genetic
  variants. Such a set of variants can be small enough to leak this way. The attacker only needs to
  see the sizes, for example as a user who shares the history, or through Galaxy.

  *Fix:* No complete fix is known. Vetting tools does not help, because the easiest attack comes
  through the data, not through the tool (see A2). These measures make the channel narrower:

  - Allow only the outputs that the tool declares, with names that the compute side sets. Do not
    allow outputs that the tool names or discovers itself.
  - Send Galaxy no datatype metadata from decrypted data. The pull request does this: an encrypted
    output keeps only its header and its inner format as metadata, its metadata files (such as BAM
    indexes) are encrypted, and Galaxy ignores the information and metadata that the tool writes
    for it.
  - Pad each output to a size class, for example the next power of two. Crypt4GH edit lists can
    hide the padding from the user.
  - Record the sizes and the number of outputs in the audit log, so that unusual patterns show.

  Only the measure on metadata is implemented. The padding and the restrictions on outputs and
  names need changes in Galaxy. The administrator documentation of the pull request tells
  deployers that output names can come from the data.

  *Guard:* The gateway could check the outputs of protected jobs: only declared outputs, names
  that the compute side set, sizes in the size classes, and only allowed metadata fields. How to
  do this is less clear than for the other rules, and it is more work.

### E. Data left behind (risk: Medium)

The service writes no headers or keys to files. On the Pulsar hosts, decrypted data and keys can
still be left behind in these places:

- **Job directories** after a crash before the cleanup, or when a breached Galaxy skips the
  cleanup. The code of the pull request removes them whatever `cleanup_job` says.
- **Swap.** Pages of memory, also of tmpfs, can be written to swap.
- **Core dumps.** When the job script, the stage-in or output step, or the tool crashes, the kernel
  can write the memory of the process to a file. That memory holds keys and decrypted data. The
  host's setting decides where the file goes. Often it goes to systemd-coredump on the host's disk
  (`/var/lib/systemd/coredump`), also for processes in containers, because the setting applies to
  the whole kernel. Otherwise it can be a `core` file in the working directory, which Pulsar's
  download route can reach (A5).
- **Container storage outside the mounted directories.** A tool that writes elsewhere inside its
  container writes to Docker's overlay layer under `/var/lib/docker`, or, with Apptainer's
  `--contain`, to a session directory on the host for `/tmp` and similar paths that are not bound
  elsewhere.
- **Copies:** backups of Pulsar hosts, of Galaxy's database and of OpenBao (see B5), and snapshots
  of the virtual machines by the infrastructure provider, which can include memory.

Galaxy's administrator documentation for Crypt4GH describes some of the measures: swap,
restriction of `ptrace`, tmpfs or encrypted scratch storage, and removal after crashes.
[Guidance for deployers](#guidance-for-deployers) adds core dumps, container storage, snapshots and
disk encryption.

The gateway can guard one part of this: it refuses jobs that turn cleanup off (see A3). The rest
depends on how the Pulsar hosts are set up, which the gateway cannot see.

## What was checked and holds

The review read the code of both Galaxy versions and of Pulsar 0.16.0 (see
[Versions](#versions)). It also checked these protections, and found that they hold in both:

- **Separation of concurrent jobs, with containers.** All jobs on a Pulsar host run as the same
  system user, so file permissions do not separate them. The containers do: a tool's container
  gets only the subdirectories of its own job, not the job directory itself, and Apptainer runs
  with `--contain`, `--pid` and `--ipc` by default. A tool therefore cannot read the protection plan
  or the decrypted inputs of another job, or see its processes. This holds only when tools run in
  containers. Without containers, another job could read them.
- **Need-to-know in Galaxy's API.** The protection status of a dataset shows only whether it is
  protected, the scheme, and whether the current user has a usable grant. No route or export shows
  compute headers or key pair IDs to other users. Export and import never transfer grants.
- **Galaxy's own limits for protected inputs.** Only ordinary tools can decrypt them: no interactive
  tools, data managers or expression tools, and no tools with file sources. Galaxy's internal
  tools get only the encrypted data. Error messages from pattern matches lose the matched text. The
  job cache reuses jobs only from the same user.
- **Recryption errors** all give the same status `422`, so they tell nothing about the header.
- **Galaxy's stored tokens** fail the audience check of the public listener (see B4 for why this
  depends on the identity provider).
- **The compute key comes from the compute side.** The user-side recryptor gets the compute public
  key itself, from the compute-side recryptor in its own configuration. Galaxy cannot give it a key
  of its own.
- **No DNS rebinding against the user-side recryptor.** A malicious website cannot reach the
  user-side recryptor by making its own host name point to `localhost`, because the browser then
  checks the certificate against the website's host name, and the check fails. This comes from
  reasoning about the design, not from a test.

### Not verified at runtime

All results in this document come from reading the code and the design, not from tests on a
running deployment.

In the SemSec demonstration, nobody has verified the boundary on the Pulsar host at runtime:
isolation between jobs, container mounts and access to the client key. Before you rely on it,
identify the effective trusted and tool identities, the client key's path and permissions, all
container mounts including system binds, network reachability, and controls on how the trusted
steps are invoked. Then run the
[deployment checks](superpowers/plans/2026-11-26-keycloak-recryptor-auth.md#task-4-verify-and-record-the-supported-deployment).
Do not claim that the boundary is verified, or make an end-to-end security claim, before those
checks pass.

## Guidance for deployers

This table shows what a deployment can do today, and what needs a change in the code first.
Before you rely on the boundary on the compute side, run the checks in
[Not verified at runtime](#not-verified-at-runtime).

| Measure | Deployment only | Needs a change in the code |
| --- | --- | --- |
| Separate trust domains: Galaxy and the compute side as separate deployments, with separate administrators, secrets and CAs | Mostly | Settings of the compute side out of Galaxy's job configuration (A3) |
| Certificates for the listeners of the compute-side recryptor from the deployment's own PKI (`tls.cert_path`, `tls.key_path`), and trust only in the CAs that are needed (`ca_path`) | Yes | No `mkcert -install` in compute mode ([#14](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/14)) |
| The compute side in its own network segment. From Galaxy only Pulsar's API, or Pulsar's message-queue mode, which needs no inbound port | Yes | |
| Tool containers without any network (`--net --network none` for Apptainer, `--net none` for Docker), enforced on the compute side | Yes | |
| Only vetted tools, and none that run scripts from their configuration | Yes | |
| Tool container images pinned by digest, and served from a local cache that the compute operator controls | Yes | |
| An identity provider that Galaxy's operators do not run | Yes | |
| Galaxy and Pulsar code on the Pulsar hosts that the compute operator chooses, pins and reviews, with attention to the security notes of each release; not the version of the Galaxy server (see [The code base](#the-code-base)) | Yes | A versioned interface between Galaxy and the compute side |
| A validating gateway between Galaxy and Pulsar, as a guard | | Yes (a new component) |
| Tests in Galaxy and Pulsar for each protection (for example: a protected job has no network; its output streams are not sent), so that a regression fails in CI | | Yes |
| Named owners for the code in Galaxy and Pulsar that handles protected jobs, with a required review of each change to it (GP15) | Project process | |
| Job directories on tmpfs or encrypted scratch storage; swap off or encrypted, also because tmpfs pages can go to swap; `tmp_dir: true` and Apptainer's temporary directory inside the job directory | Yes | |
| Core dumps off on the Pulsar hosts: `fs.suid_dumpable=0`, `Storage=none` for systemd-coredump, `LimitCORE=0` for the Pulsar service | Yes | |
| Read-only root file systems for tool containers (`--read-only` for Docker; Apptainer images are read-only by default); Docker's storage and Apptainer's session directories on tmpfs or encrypted disk | Yes | |
| Full-disk encryption of the Pulsar hosts and of the host of the compute-side recryptor, with the key out of the infrastructure provider's reach (a TPM, or a key entered at boot). It protects disks and copies of them, not a running host | Yes | |
| No snapshots of the Pulsar and recryptor virtual machines, or only encrypted snapshots with restricted access | Yes | |
| Tools always in containers, so that jobs are separated. Each job also as its own system user: Pulsar's `queued_external_drmaa` manager (for clusters) runs each job with `sudo` as a user mapped from the name that Galaxy sends. This separates jobs from each other, but not from Galaxy, which chooses the name. | Partly (clusters only) | Yes, for the single-host managers, and for users that the compute side chooses |
| Dedicated Pulsar hosts for protected jobs; `ptrace` restricted (`kernel.yama.ptrace_scope = 2`) | Yes | |
| `allow_user_impersonation` off in Galaxy | Yes | |
| Pulsar hosts rebuilt regularly from a clean image, or disposable hosts | Yes | |
| Separate system users for the Pulsar API, the job script and the code that holds the client key | Partly | Yes (B9) |
| OpenBao's audit device | Yes | |
| An audit log that can be compared with Galaxy's jobs | | Yes ([#6](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/6)) |
| Unseal keys held by different people, or auto-unseal; the root token revoked after setup; the passphrase kept apart from the unseal keys | Yes | |
| systemd credentials bound to a TPM; OpenBao on its own host | Yes | |
| Backups encrypted, stored apart from the unseal keys and kept for a limited time; no backups of job directories | Yes | |
| The client key in a TPM or HSM, so that nobody can copy it | Yes | Galaxy's client accepts only file paths |
| One short-lived client certificate for each Pulsar host | Renewal | Yes ([#12](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/12), [#13](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/13)) |
| Confidential VMs for the Pulsar hosts | Yes | |
| Attestation of the Pulsar hosts by the compute-side recryptor | | Yes |

The SemSec deployment
([hdtr-semsec-galaxy-crypt4gh-deployment](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment))
is a demonstration. Its issues track what it should change and document. First,
[#10](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/10) moves it to the Galaxy code of the pull request; the others depend on that:
[#5](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/5) (hardening
of the demonstration), [#6](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/6)
(guidance for production), [#4](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/4)
(its network), and [#7](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/7)–[#9](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/9)
(changes that depend on Galaxy and on this service).

## Changes needed in Galaxy and Pulsar

The Galaxy integration ([galaxyproject/galaxy#23986](https://github.com/galaxyproject/galaxy/pull/23986))
is still a pull request, so these changes are listed here, not as Galaxy issues. The IDs are used
in [Risk and priority](#risk-and-priority). Risk and priority come from the limitations that a
change fixes, as rated there; for a change that fixes several, the highest. The changes for the
code base and for the guidance have no rated risk of their own.

| ID | Change | In | Fixes | Risk | Priority |
| --- | --- | --- | --- | --- | --- |
| [GP1](#gp1) | The compute side writes the job script | Galaxy, Pulsar | A1, A4 | High | Must |
| [GP2](#gp2) | The client key away from code that does not need it | Pulsar, Galaxy | B9 | Medium | Should, after its own design |
| [GP3](#gp3) | Settings of the compute side from Pulsar's own configuration | Galaxy, Pulsar | A3 | High | Must |
| [GP4](#gp4) | No network for tool containers, set on the compute side | Pulsar, Galaxy | A2 | High | Must |
| [GP5](#gp5) | Option to turn off the download route for protected jobs | Pulsar | A5 | High | Must |
| [GP6](#gp6) | One user key for each job, checked with fingerprints | Galaxy | A6 | High | Must |
| [GP7](#gp7) | No output streams to Galaxy for protected jobs | Pulsar, Galaxy | A7 | Medium | Must (small fix) |
| [GP8](#gp8) | Signed URLs instead of credentials for the object store | Galaxy, Pulsar | A8 | High | Must (in progress) |
| [GP9](#gp9) | The protection plan out of the tool's container | Galaxy | A9 | Low | Done in the pull request |
| [GP10](#gp10) | Refuse tools that declare credentials | Galaxy | A11 | Low | Could |
| [GP11](#gp11) | Delete expired grants | Galaxy | B5 | Medium | Should |
| [GP12](#gp12) | Handle revoked compute key pairs | Galaxy | B3 | Medium | Should |
| [GP13](#gp13) | Restrict what outputs show in clear | Galaxy | D3 | Medium | Should |
| [GP14](#gp14) | A versioned interface between Galaxy and the compute side | Galaxy, Pulsar | The code base | — | Should |
| [GP15](#gp15) | Security tests and code owners | Galaxy, Pulsar | The code base | — | Should |
| [GP16](#gp16) | Client key in a TPM or HSM | Galaxy | Guidance | — | Could |
| [GP17](#gp17) | Jobs as separate system users chosen by the compute side | Pulsar | Guidance | — | Could |
| [GP18](#gp18) | Per-job authorisations of recryptions | Galaxy | B1 | Medium | Should |
| [GP19](#gp19) | A statement that impersonation is off | Galaxy, Pulsar | A10 | Low | Could |

### Details

Each item says what changes, why, and what the change does not cover.

#### GP1

**The compute side writes the job script.** Today Galaxy writes the whole job script: the
stage-in step, the tool's command line, the setting of metadata and the cleanup. Pulsar runs it as
it is. For protected jobs, Galaxy instead sends a description of the job: the tool and its version,
the inputs, the parameter values and the outputs. The compute side makes the command line and the
job script from that description, with its own vetted copies of the tool definitions. Pulsar
refuses command lines for protected jobs. Galaxy's remote tool evaluation already makes the command
line on the compute side, but from the tool definition that Galaxy sends, so it is a start, not the
change. The pull request evaluates tools before their inputs are decrypted, but refuses remote tool
evaluation on Pulsar, where the tool runs right after the evaluation.Not covered: Galaxy still 
chooses the inputs of a job, see GP6.

#### GP2

**The client key away from code that does not need it.** On a Pulsar host, everything that runs
as the Pulsar user can read the client key: the Pulsar API, the job script, and a tool that escapes
its container. The change separates them, for example with three system users (the Pulsar API,
the job script, and a key holder that makes the recryption calls), or with one of the variants in
B9. It needs its own design first, because the key holder is a new component.

#### GP3

**Settings of the compute side from Pulsar's own configuration.** These settings are in Galaxy's
job configuration today: the address and the CA of the compute-side recryptor, the paths of the
client certificate and key, `cleanup_job` and verbose errors. Pulsar reads them from its own
configuration instead, and ignores or refuses them when Galaxy sends them. Pulsar removes the job
directory of a protected job itself, whatever Galaxy asks. Deployment
[#7](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/7) moves the
settings in the SemSec deployment when this change is available.

#### GP4

**No network for tool containers, set on the compute side.** Galaxy makes the container command
line today, so Galaxy decides about the network. Docker's default is a bridge network, and
Apptainer's default is the host's network. The compute side adds `--net none` (Docker) or
`--net --network none` (Apptainer) for protected jobs, or refuses container command lines that
give network. Also correct the comment in Galaxy's `container_classes.py` that says Docker
containers have no network by default. Until then, deployments can set it in the destination
(deployment [#5](https://github.com/elixir-europe/hdtr-semsec-galaxy-crypt4gh-deployment/issues/5)),
but Galaxy can change that setting.

#### GP5

**Option to turn off the download route for protected jobs.** Pulsar's route
`GET /jobs/{id}/files` lets Galaxy download files from a job's outputs, working and metadata
directories, also while the job runs. With remote metadata, Pulsar writes the outputs of protected
jobs to the object store itself, so Galaxy does not need the route for them. The option makes
Pulsar refuse the route for protected jobs. It could also refuse uploads to a job after the job
has started.

#### GP6

**One user key for each job, checked with fingerprints.** Galaxy writes into the protection plan
which compute key pair the outputs are encrypted for, and nothing on the compute side checks that it
belongs to the same user as the inputs. With [#24](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/24), the compute-side recryptor returns a
fingerprint of the user key with each recryption of an input. The stage-in step checks that all
inputs have the same fingerprint, and the output step sends it as
`expected_user_key_fingerprint`. The recryptor then refuses to recrypt outputs for another user
key. The fingerprints come from the recryptor, not from Galaxy.

#### GP7

**No output streams to Galaxy for protected jobs.** Pulsar returns the tool's standard output and
standard error, and the job script's own output, to Galaxy. Galaxy removes the tool's streams only
when it stores the job, and logs parts of them before that. For protected jobs, Pulsar returns only
the exit code and the state. Galaxy does not log the start of standard error or the messages of the
tool's error patterns for them. Users lose the streams for debugging. The compute operator can keep
them on the compute side for a short time, for support.

#### GP8

**Signed URLs instead of credentials for the object store.** With remote metadata, Galaxy writes
the credentials of the whole object store into the job's metadata directory
(`object_store_conf.json`), and Pulsar writes the outputs with them. Instead, Galaxy gives the job a
signed URL for each file that it may read or write, valid for a short time.
[galaxyproject/galaxy#25246](https://github.com/galaxyproject/galaxy/pull/25246) does this; Galaxy already has a signer for such URLs
(`StagingUrlSigner`). Galaxy makes the signatures, so a breached Galaxy can still sign URLs, but
the Pulsar host no longer holds credentials for the whole store.

#### GP9

**The protection plan out of the tool's container.** Done in the pull request (commit
[9b11974](https://github.com/galaxyproject/galaxy/commit/9b119749ac6db26b0c49f198b6dd942022631695)): after the stage-in step decrypts
the inputs, it moves the plan from `configs`, which is mounted into the tool's container, to
`_protected`, which is not. A test checks that the tool cannot see the plan. Not in the Galaxy
branch of the SemSec demonstration (see [Versions](#versions)).

#### GP10

**Refuse tools that declare credentials.** Galaxy refuses tools that get the user's file sources
for protected inputs. Tools that declare `<credentials>` for external services get the same
treatment.

#### GP11

**Delete expired grants.** Galaxy keeps grants, with their compute headers, also after their
compute key pair has expired. Because nothing destroys expired key pairs yet (B5), an old grant in
Galaxy's database or in a backup of it is still useful to an attacker who also gets the pair.
Galaxy deletes a grant when its compute key pair can no longer start jobs.

#### GP12

**Handle revoked compute key pairs.** When the compute-side recryptor can revoke a key pair
([#22](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/22)), Galaxy must handle the refusal: mark the grants of that pair as unusable, refuse
new jobs with them, and tell the user to authorise the dataset again.

#### GP13

**Restrict what outputs show in clear.** A tool can hide data in what is not encrypted: output
names, the number of outputs and their sizes (D3). For protected jobs, Galaxy accepts only the
outputs that the tool declares, with names that the compute side sets, and pads each output to a
size class. Datatype metadata from decrypted data is already not sent: done in the pull request.
This narrows the channel, but does not close it.

#### GP14

**A versioned interface between Galaxy and the compute side.** Galaxy and the Galaxy code on the
Pulsar host must fit together: the job script, the protection plan, the arguments of
`galaxy-protected-stage`, and the report on the outputs. The change gives this interface a version
number. The compute side refuses versions that it does not know. The compute operator can then pin
the Galaxy code on the Pulsar host separately from the Galaxy server (see
[The code base](#the-code-base)), and a mismatch fails safely.

#### GP15

**Security tests and code owners.** A test for each security property that Galaxy and Pulsar must
keep for protected jobs, so that a regression fails in CI. Examples: the protection plan is not
visible in the tool's container (A9, has a test), tool output streams are not stored (A7), the job
directory is removed. Also named owners for the code that handles protected jobs (in Galaxy
`lib/galaxy/job_execution/protection/` and `lib/galaxy/managers/dataset_protection.py`, and the
parts of Pulsar that run them), with a required review of each change to it.

#### GP16

**Client key in a TPM or HSM.** The client of the compute-side recryptor in `galaxy-protected-stage`
loads the client certificate and key from file paths (`crypt4gh_recryptor_client_key`). The change
lets it use a key in a TPM or HSM, for example through a PKCS #11 URI. Then nobody can copy the key
off the host. A breached process can still use it while the breach lasts.

#### GP17

**Jobs as separate system users chosen by the compute side.** Pulsar's single-host managers run
all jobs as the Pulsar user. Its cluster manager `queued_external_drmaa` can run each job as another
user, but maps that user from a name that Galaxy sends. The change lets the compute side choose the
user of each protected job, for example from a pool of job users, also on a single host. This
separates jobs from each other also without containers.

#### GP18

**Per-job authorisations of recryptions.** With [#7](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/7), Galaxy signs an authorisation for each
job: the job, its inputs and the key pair of its outputs. The compute-side recryptor checks the
signature before it recrypts. A stolen client key alone is then not enough to recrypt. A breached
Galaxy can still sign authorisations, so this does not fix A1, but it gives the audit log
([#6](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/6)) a record to compare with.

#### GP19

**A statement that impersonation is off.** Galaxy states in the setup of each protected job that
`allow_user_impersonation` is off, and Pulsar refuses protected jobs without that statement. This
catches mistakes in the configuration and regressions in an honest Galaxy, not a breached Galaxy,
which can make a false statement.

## Related issues

This service:

| Issue | Topic | Limitation |
| --- | --- | --- |
| [#6](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/6) | Audit log of recryptions, compared with Galaxy's jobs | B1 |
| [#7](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/7) | Per-job authorisation, signed by Galaxy | B1 |
| [#11](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/11) | Sign-in of the user-side recryptor, and the callback | C2 |
| [#12](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/12) | Lifecycle of keys and credentials; destruction of expired pairs | B5 |
| [#13](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/13) | More than one compute host; one certificate for each host | B6 |
| [#14](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/14) | TLS setup without `mkcert -install` at each start | C3 |
| [#16](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/16) | Compute private keys out of reach of the public listener | B7 |
| [#21](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/21) | Proof of possession of the user private key | B2 |
| [#22](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/22) | Revocation of compute key pairs | B3 |
| [#23](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/23) | Tokens accepted only from the client of the user-side recryptor | B4 |
| [#24](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/24) | Fingerprint of the user key: one user key for each job | A6 |
| [#25](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/25) | Threat review of the service | All |
| [#26](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/26) | Confirmation by the user before each recryption | C1 |
| [#27](https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/27) | Idea: a validating gateway between Galaxy and Pulsar | A1–A11, B1, D3 |

Elsewhere: [galaxyproject/galaxy#23986](https://github.com/galaxyproject/galaxy/pull/23986) (the
Galaxy integration, A1–A11), [galaxyproject/galaxy#25246](https://github.com/galaxyproject/galaxy/pull/25246)
(signed URLs for outputs, A8), and the deployment issues in
[Guidance for deployers](#guidance-for-deployers).
