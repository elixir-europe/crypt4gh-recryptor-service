# Direct Crypt4GH 1.8.6 support

## Status and dependency

This is follow-up work to the Keycloak authentication changes. The design lane starts from `main`, before those changes. The user intends to merge the Keycloak code before the follow-up implementation continues. Update the follow-up lane from `main` after that merge and reconcile this specification and its plan with the merged behavior before implementation.

The Keycloak specification and plan are not changed by this follow-up. Their security requirements remain applicable after the merge.

## Goal and scope

Remove the service's dependency on `crypt4gh_recryptor`. Use the `crypt4gh` Python package directly, pinned to version `1.8.6` only, for the service's existing key-generation and header-recryption operations. Do not add support for other library versions in this change.

Keep the service HTTP API unchanged, including routes, request and response fields, and existing client-facing behavior. Existing Crypt4GH keys and headers must remain usable without replacement or re-encryption of data. Preserve the existing recipient behavior, including the treatment of packets for other recipients. Re-encrypted bytes need not match when their behavior is equivalent.

This work does not redesign authentication, authorization, key storage, or the Crypt4GH format. It does not implement a general-purpose cryptography service or a new client-facing interface.

## Process and asynchronous boundary

Keep cryptographic operations in a short-lived process per operation. The web service awaits the result without blocking its event loop. The worker calls the Python library directly. Do not retain a service-defined command-line interface for selecting an operation or passing its inputs.

Send a structured request, including any passphrase, through a private inter-process channel. Return a structured success or sanitized failure. The worker must terminate and be reaped on success, failure, and cancellation. Handle partial output and cleanup without affecting another request. Do not put passphrases or plaintext private keys in process arguments, environment variables, temporary files, logs, or error responses. Check the child's inherited environment as well as the explicit request channel. Protect required key and header files under the merged Keycloak requirements; do not treat them as ordinary non-sensitive temporary files.

The mechanism is not yet selected. Compare a spawned `multiprocessing` worker with a private pipe against an asynchronously awaited Python subprocess using structured standard input and output. Neither option requires a service-defined CLI. Assess event-loop integration, secret inheritance, cancellation, worker termination, diagnostics, and complexity before selecting one. Use the simplest mechanism that meets the requirements. A persistent process pool is outside this design; revisit it only if measured startup overhead is material.

The inspected 1.8.6 Python operations are synchronous. Process isolation prevents those calls from blocking the event loop and contains library process-exit behavior. It does not by itself prove a throughput advantage over threads or prevent secret logging.

## Security and error handling

The inspected 1.8.6 source can call `sys.exit(2)` when a private key or passphrase is invalid. It also has debug log statements that can include cryptographic secrets. Prevent those records from reaching logs, including development output. Do not forward unsanitized worker output or exception details to clients or logs.

Preserve the existing client-facing errors for invalid or undecryptable input where applicable. Unexpected worker, startup, and storage failures must remain distinguishable from invalid input and must not be reported as success. Check the merged implementation's error mappings before finalizing the plan. Protect secret-bearing process memory and file permissions at least as well as the merged Keycloak implementation; do not claim that process termination guarantees secure memory erasure.

## Behavioral acceptance tests

1. Install the service with `crypt4gh==1.8.6` and without `crypt4gh_recryptor`. Exercise real key generation and header recryption through the service's existing interfaces.
2. Use representative test keys and headers produced by the previous service and library version. The upgraded service reads them and recrypts headers that the intended recipients can use. Verify both encrypted and unencrypted private keys where the existing service supports them.
3. Generate keys and recrypt headers with the upgraded service. An independently exercised Crypt4GH reader can use the outputs. Verify recipient access, including existing behavior for packets intended for other recipients. Include edit-list packets where supported by the existing flow.
4. Existing clients can use the same routes, request and response fields, and relevant status codes. Malformed or undecryptable input fails without returning a usable header. An unexpected worker failure is not masked as invalid input.
5. Run concurrent operations and verify that the event loop remains responsive, each request receives its own result, and cleanup cannot remove another request's files. Verify worker termination and cleanup on cancellation and failure.
6. With a non-secret marker as passphrase, inspect worker arguments, inherited environment, temporary files, logs, diagnostics, and client errors. The marker must not appear there. Exercise both success and failure, including development logging. Verify that library debug logs do not expose private keys, derived keys, or shared keys.
7. Measure process startup overhead for representative operations. Record the measurement and environment. The result informs later optimization; it does not waive the required isolation or compatibility checks.

## User Check-in

Review and approve this committed specification before the implementation plan is written. After the Keycloak merge, review any material changes needed to reconcile the follow-up artifacts with the merged behavior. Review and approve the committed plan before implementation.
