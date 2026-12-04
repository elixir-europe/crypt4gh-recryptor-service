# User-side key storage: preliminary discussion

**Status:** Historical preliminary discussion. Later decisions and remaining questions are recorded in [the approved design](2026-12-04-user-key-storage-design.md). This record is not an approved design or implementation plan.

## Context and scope

Keep user-side key storage in a separate worktree and eventual PR from the OpenBao and other secure-storage work. The main use case is exporting already encrypted data from the European Genome-phenome Archive (EGA) or Federated EGA instances. In that workflow, the Crypt4GH key pair may already exist and its public key may already be uploaded to the service. The user prefers a solution that is easily compatible with this use case.

Replacing that key pair does not preserve access to data encrypted for the original key. Key generation and recovery choices therefore need to consider existing data and registered public keys.

## Current behavior observed

- `config.py` supplies a known hard-coded default for `private_key_passphrase`. The setting is shared by user and compute modes.
- `setup_files` writes settings to YAML; the passphrase field is not excluded. Existing configuration files may contain a passphrase and need consideration.
- In user mode, `main.py` generates a key pair without prompting if both key files are missing. If only one is missing, it reports the missing file instead.
- The earlier OpenBao discussion reported that an empty passphrase can be configured and that existing tests cover keys generated with empty and non-empty passphrases. Those tests were inspected in that discussion, not run as part of it.

## Proposals from the earlier discussion

These are recommendations for future discussion, not decisions:

- Require a non-empty user-chosen passphrase for newly generated user keys. Remove the known default and avoid writing the passphrase to YAML.
- Support existing user keys, including unencrypted keys, to avoid disrupting EGA workflows. Warn when an unencrypted key is detected; verify detection and supported formats first.
- Prompt securely for the passphrase by default. Consider optional OS key-store storage where supported, and an explicit secure mechanism for unattended use rather than a secret in command arguments.
- Ask before generating a missing pair and warn about compatibility with existing encrypted data and uploaded public keys.

## Open questions for the user

- Should a passphrase be required for new keys? How should existing unencrypted keys and keys protected by an empty passphrase be handled?
- Which existing key formats and file locations must be supported, and how can protection be detected reliably?
- When a pair is missing or incomplete, should the service prompt, fail, or offer another recovery path? What should unattended operation do?
- Should optional OS key-store storage be offered? What secure unattended input mechanism and platform support are needed?
- How should existing YAML files containing passphrases be migrated or handled? How should the shared user/compute setting interact with the separate compute-side storage work?

## Resume point

Discussion has resumed in the draft design. Obtain user review of the written specification before planning or implementation. No implementation is authorized by this preliminary record.
