# Memory-only header recryption implementation plan

**Goal:** Stop this service from writing recryption headers to files when the current dependencies permit a straightforward change.

**Architecture:** Keep the existing short-lived runner and pass header input and output through private pipes. Use the pinned wrapper's stream function if a focused feasibility check confirms the approach. Keep API contracts and persistent key storage unchanged.

**Tech stack:** Python 3.10 or later, FastAPI, the pinned Crypt4GH and crypt4gh-recryptor dependencies, pytest.

**Spec:** [Keep recryption headers in memory](../specs/2026-12-04-header-memory-only-design.md), commit `4f341ce`.

**Status:** The specification has independent reviewer approval. The human requested review of both documents and will approve after the fact. This plan does not authorize implementation before that approval.

## Global constraints

- Do not upgrade the dependencies in this PR or automatically remove old header files. Galaxy and Pulsar storage and persistent key storage are outside scope.
- Do not put headers or passphrases in arguments, environment variables, logs, or errors. Preserve passphrase handling, cancellation, API contracts, and existing error mapping.
- Temporary public-key files may remain where needed. Do not claim protection from swap, crash dumps, or downstream storage.
- If temporary header file removal is not straightforward with current dependencies, stop and report it. Defer that removal to the separate Crypt4GH upgrade PR and confirm remaining scope with the user.

## Work and verification

### 1. Confirm the stream approach

Inspect the locked wrapper's stream and key-loading behavior. If necessary, use a disposable experiment with synthetic keys and header data to check that the current stream function produces a usable header without header files. Remove the experiment before delivery. Report the result and apply the scope stop above if the approach is not straightforward. Do not change dependencies.

### 2. Implement and test the end-to-end slice

**Likely files:** `src/crypt4gh_recryptor_service/{crypt,crypt_runner,user,compute,storage,config}.py`, `tests/{test_user_recryption,test_compute_routes,test_crypt_exit_codes,test_command_diagnostics}.py`, and `README.md` where behavior or operator guidance needs an update. Keep changes limited to files needed by the confirmed approach. Existing request staging may still be needed for public keys.

**Behavioral contract:** The user route and both compute routes accept their existing payloads and return the same response fields. The recipient can recover the expected synthetic session key from each returned header. Headers travel through the runner's private pipes rather than header files; persistent key and index behavior does not change. Malformed or undecryptable input retains its existing 422 mapping, and other command failures retain their distinct behavior.

**User Check-in:** Before implementation, offer the human review of interface-defining tests and wait for the applicable approval. The request to review documents while away does not waive the later test-review check-in.

Write contract tests first and run them against the existing implementation to establish the expected failure. Exercise the real runner and locked dependency for successful recryption and error mapping; use controlled failures or a controlled child only where needed to force cancellation, overlap, or hostile diagnostics. Update tests that currently require header files rather than preserving that implementation detail.

Cover these outcomes:

- All three routes return usable headers for their intended recipients, with unchanged metadata. Keep authentication and key-generation regression coverage.
- Observe the service and runner while requests are active, not only after cleanup. Check input and output header markers in relevant request and temporary storage, including success, failure, cancellation, and overlapping requests. Use synthetic markers in both encoded and decoded forms where applicable. State the observation method and its limits; do not claim that tests prove absence of every possible disk write.
- Check that synthetic header and passphrase markers do not appear in process arguments, inherited environment, captured diagnostics, logs, or rendered errors. Exercise successful and failed calls, including development output. Preserve useful failure status without exposing child output.
- Verify cancellation terminates the child and overlapping requests remain isolated. Check that any remaining public-key staging is cleaned up and does not remove another request's files.

Implement the smallest change that makes the tests pass. Run the tests again, perform a separate refactor checkpoint, record any cleanup or why none was needed, and rerun the relevant tests. Preserve other existing behavior.

### 3. Final verification and review

Run the targeted pytest files above and the full applicable suite, for example `uv run pytest`, in an authorized environment. Run repository hooks and `git diff --check`. Report exact results and any environment restrictions; do not substitute an unavailable runtime check with a claim based on inspection. Review the documentation for the manual removal of old files and for the limits of the memory-only claim.

**User Check-in:** Offer the user first review and manual testing of the resulting change. After the user is content, route the committed change for independent review. This plan itself also needs independent review before the human's after-the-fact document approval.
