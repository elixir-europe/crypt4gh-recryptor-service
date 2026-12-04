# Keep recryption headers in memory
## Goal and scope

Stop storing Crypt4GH headers in this service. If the current dependencies allow a simple change, do not write input or output headers to temporary files during recryption either. Deliver this work separately from the planned Crypt4GH library upgrade.

Do not automatically remove files left by earlier runs. An operator can inspect and remove them manually. Changes to Galaxy or Pulsar header storage, persistent key storage, and the dependency upgrade are outside this scope.

## Design

All three recryption routes retain their existing request and response contracts. Pass the input header to the existing short-lived runner through a private pipe and return the recrypted header through a pipe. The pinned wrapper exposes a stream recryption function; use it if a focused feasibility check confirms that it supports this design without substantial work or a dependency upgrade. Temporary public-key files may remain where needed. Do not place headers or passphrases in arguments, environment variables, logs, or errors. Preserve the existing passphrase handling, cancellation behavior, and error mapping for malformed or undecryptable headers. Keep persistent keys and indexes unchanged.

The current request staging directories are temporary, but they contain header files during recryption. If removing these files is not straightforward with the current dependencies, stop and report the finding. Defer temporary header file removal to the separate Crypt4GH upgrade PR; do not upgrade the dependency in this PR. Do not claim that headers are memory-only in that case. Confirm the remaining scope with the user before proceeding.

This design does not establish how operating system memory, swap, crash dumps, or downstream clients handle headers. It does not establish that Galaxy or Pulsar keep headers out of files.

## Verification

Use behavioral tests with synthetic headers and keys. Verify that each route returns a header usable by the intended recipient, and that existing response fields and error behavior remain intact. During processing, check that neither input nor output headers are written to files, including on failure and cancellation. Check concurrent requests for isolation. Verify that headers and passphrases do not appear in process arguments, environment, logs, or errors. Exercise the real runner and current dependency for the recryption path; use controlled failures where needed. Keep key-generation and existing authentication coverage applicable to the change.

## User Check-in

Review and approve this specification before implementation. If feasibility or verification reveals a material scope change, pause for a further user decision. Offer the user the first review and manual testing of the resulting change before automated review.
