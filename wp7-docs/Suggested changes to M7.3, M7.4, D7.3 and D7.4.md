# Suggested changes to M7.3, M7.4, D7.3 and D7.4

Dec 14, 2026 · @Sveinung Gundersen

M7.3 and D7.3 are already submitted, so they get only small corrections, and none of them describes later work. D7.4 is not yet submitted, and its description of the demonstration needs the most change. D7.1 and M7.2 need no changes. The Ansible set-up of the recryptor, Keycloak and OpenBao is described in D7.2, and D7.4 cites it. Statements about the Crypt4GH Recryptor Service are checked against its code and the deployment repository.

## Which recryptor ran where

The recorded demonstration did not run v0.9.0. It ran a later development version, commit 25ed776 (July 2026), which extended the M7.4 proof of concept (May 2026) with compute-side recryption to a job key and back to the user key. Its version number was still 0.2.0, as in M7.4. The deployment pinned that commit from its first commit until 2026-12-04. "Tags for citation" below lists the tags for citing both.

|  | Demonstration (M7.5) | v0.9.0 (D7.2) |
| --- | --- | --- |
| Recryptor | Version 0.2.0, commit 25ed776 | Version 0.9.0; the playbooks pin commit 114fbce, which differs only in the version number and formatting |
| Compute listeners | One listener, port 61358, without authentication; the public proxy forwarded only `/get_compute_key_info` | Public listener (Keycloak token), port 61358; internal listener for Pulsar (pinned client certificate), port 61359 |
| Compute keys | Files on the recryptor host | Encrypted in OpenBao on the recryptor host |
| Keycloak | Galaxy sign-in only | Galaxy sign-in, and sign-in of the user part to the compute part |
| Deployment status | Deployed at BSC | Deployed at BSC with the playbooks, and tested with a shorter scenario: recryptor sign-in through Keycloak, upload of an encrypted dataset, recryption from the Galaxy interface, a simple tool run, and download and local decryption of the output. It runs commit 114fbce until the pin moves to v0.9.0 (see "For the deployment repository"). |

## Tags for citation

The documents should cite code at tags, so that a reader finds the code that was described or demonstrated. The deployment repository was developed in elixir-oslo/ansible\_galaxy\_playbook and moved to elixir-europe with rewritten history, so its commit hashes differ between the two: cite the elixir-europe ones.

| Repository | Tag | Commit | Stands for | Status |
| --- | --- | --- | --- | --- |
| crypt4gh-recryptor-service | `M7.4-crypt4gh-recryptor` | `7c8318b` (2026-05-07), version 0.2.0 | The proof of concept (M7.4) | On GitHub |
| crypt4gh-recryptor-service | `M7.5-crypt4gh-recryptor` | `25ed776` (2026-07-14), version 0.2.0 | The recryptor in the demonstration (M7.5; D7.4, step 2 and footnote \[16\]; D7.2, outcomes) | On GitHub since 2026-12-14 |
| crypt4gh-recryptor-service | `D7.2-crypt4gh-recryptor`, `v0.9.0` | `6768934` | The release (D7.2) | On GitHub |
| hdtr-semsec-galaxy-crypt4gh-deployment | `M7.5-semsec-deployment` | `50b8a08` (2026-11-27), pinning recryptor `25ed776` and Galaxy `0560207d89` | The deployment as demonstrated (M7.5; D7.4, footnote \[4\]) | To be created by Paul (Sveinung has a local tag only) |
| hdtr-semsec-galaxy-crypt4gh-deployment | `D7.2-crypt4gh-recryptor` | `ed39da5`; to be moved to the commit with the v0.9.0 pin and the updated UPSTREAM.md | The automated deployment of v0.9.0 (D7.2, "Automated deployment") | To be created by Paul, after the pin update and UPSTREAM.md |
| davelopez/galaxy | (none) | `0560207d89`, branch `crypt4gh_demo_fixes` | The Galaxy code in the demonstration | No tag. A fork branch can be rebased or deleted: ask David to tag the commit, e.g. `M7.5-semsec-galaxy`, if D7.4 is to cite it |

## For the deployment repository (Paul)

Steps 1 and 2 come before the tags, so that the tagged commit pins v0.9.0 and its notes match it.

1. **Update the recryptor pin to v0.9.0 and redeploy.** BSC runs recryptor commit `114fbce`; the four commits from there to v0.9.0 change only the version number, formatting and CI. Replace `114fbce8b9dcc2acb1dbbde481975235e266755d` with `6768934c09fdf1e2c03a468f01b355fb62e312c8` (tag v0.9.0) in `group_vars/all/semsec.yml` (`semsec_recryptor_revision`) and in the three install commands in `USER-WALKTHROUGH.md`. In `RECRYPTOR-AUTH-OPERATIONS.md`, step 1, replace the sentence that calls the revision "not a deployment-approved release": v0.9.0 is the release of D7.2. Then rerun `recryptor.yml`.
2. **Update the recryptor section of `UPSTREAM.md`.** It describes commit `25ed776`. v0.9.0 fixes four of its items: `/info` reports the mode name; uvicorn and the helpers run without PATH; the user passphrase is passed on. The item on the host as the only certificate name can go too: v0.9.0 reads the certificate paths from its configuration (`tls.cert_path`, `tls.key_path`) and makes a certificate only when the files are missing. One item remains: `mkcert -install` at each start (recryptor issue 14). Add the Chrome private-network preflight, with a link to recryptor issue 15 (https://github.com/elixir-europe/crypt4gh-recryptor-service/issues/15).
3. **Create and push the tags**, the second one at the commit with steps 1 and 2:

```
git fetch origin
git tag M7.5-semsec-deployment 50b8a08
git tag D7.2-crypt4gh-recryptor <commit with steps 1 and 2>
git push origin M7.5-semsec-deployment D7.2-crypt4gh-recryptor
```

## All documents: the term "compute node"

The project plan uses "compute node" for the secure compute environment as a whole, for example "in the context of the compute node" in Activity 3, and "within a Galaxy compute node" in the D7.4 title. D7.1, M7.3 and D7.4 also use it for the host that runs Pulsar, sometimes in the same document. D7.4 uses it only for the Pulsar host.

Add this sentence to the introduction of M7.3, D7.3 and D7.4:

> The project plan uses "compute node" for the secure compute environment as a whole, which it also calls the TRE. In this document, that environment is the Secure Processing Environment (SPE), and "compute node" means only the host that runs the Pulsar job runner.

## M7.3

Submitted: small corrections only. The main ones are where the compute half runs and three specification IDs in the steps table.

| # | Where | Current | Proposed |
| --- | --- | --- | --- |
| 1 | Introduction | (none) | Add the definition sentence above. |
| 2 | Executive summary | "a secure compute node functioning as a SPE/TRE-like environment" | "a Secure Processing Environment (SPE) that resembles a TRE, in which a Pulsar compute node runs the jobs" |
| 3 | Executive summary | "To accommodate for this a re-encryptor service\[6\] is needed, separate from Galaxy, re-wraps the Crypt4GH\[7\] header so that data can be decrypted only on the compute node." | "To accommodate this, a re-encryption service\[6\], separate from Galaxy, re-wraps the Crypt4GH\[7\] header so that the data can be decrypted only in the SPE." |
| 4 | Selected deployment scenario (comment \[c\]) | "The compute half is run once per Galaxy instance, ideally by whoever manages the compute node." | "The compute half runs inside the SPE, beside the Pulsar compute node, and setting it up securely is a requirement for the SPE operator." The next sentence, on short-lived keys, stays. |
| 5 | Selected deployment scenario | "The compute node can be run by another institution … so the user trusts whoever manages the compute node." | "The SPE can be run by another institution … so the user trusts whoever manages the SPE." |
| 6 | Selected deployment scenario, last paragraph | "it shares no storage with the Galaxy server, and files are transferred between them over the network." | Optional: "… over the network. The compute node writes the encrypted outputs straight to the history's S3 storage." Small, and true of the demonstrator; D7.4 describes the storage. |
| 7 | Demonstrator steps, step 7 | S4.4 | S1.4. S4.4 is about checking the integrity of data transferred from EGA. |
| 8 | Demonstrator steps, step 8, and executive summary | S6.1; "S6.1 states that" | S1.4; "D7.1 states that". The quote comes from D7.1's "User Environment" section, and S6.1 is about prerequisites. |
| 9 | Demonstrator steps, steps 5 and 6 | S4.7, S5.1; S5.1 | Add S5.2: the compute half recrypts to the job key and back to the user key. The demonstration version had these routes. |
| 10 | Alignment with GDI, last paragraph | "such as OpenBao (D7.1, S6.3)" | "such as OpenBao". D7.1 does not mention OpenBao. The rest of the paragraph and the S6.3 bullet in "Out of scope" stay: they describe the demonstrator correctly. |
| 11 | Supporting Documents | Galaxy pull request 23986 | Correct as it is. Pull request 23277 ("Add Crypt4GH End-to-End Support for Galaxy"), which D7.3 links, was closed without merging; 23986 ("Add Crypt4GH-encrypted datasets with server-managed compute grants") replaces it and is open. |

## M7.4 and its annex

Submitted: small corrections only. The main one is the author list: the Galaxy code of the proof of concept, at the tag M7.4-crypt4gh-recryptor in hdtr-semsec-galaxy-crypt4gh-support, builds on an earlier Implementation Study branch by Sveinung Gundersen and a first implementation by David López, which Sveinung merged, redesigned and hardened to work end to end. All Galaxy work after M7.4 was done by David López and Wolfgang Maier.

| # | Where | Current | Proposed |
| --- | --- | --- | --- |
| 1 | Author List | Sveinung Gundersen (UiO) only | Add David López (University of Freiburg), for the first implementation of the Galaxy code, marked as an external collaborator if he is not formally a project member, and Dmitry Repchevsky (BSC, 0000-0001-6415-0532), who set up the virtual machines at BSC. Also add Wolfgang Maier (University of Freiburg, 0000-0002-9464-6640), for design discussions and Galaxy development, and María Chavero-Díez (BSC, 0000-0002-2298-1634), for design discussions. |
| 2 | Executive summary | "Milestone M4" (twice) | "Milestone M7.4" |
| 3 | Executive summary | "upcoming backend workflow execution testing (Task 5) and the core Galaxy pull requests scheduled for Month 19" | "(Activity 5)" |
| 4 | Supporting Documents; Dissemination Plans | "Techincal" | "Technical" |
| 5 | Annex, section 2 | "user-side Rectyptor service" | "user-side Recryptor service" |

## D7.3

Submitted: small corrections only. D7.3 describes the pull request as it was opened, so it gets no text on the later recryptor sign-in.

| # | Where | Current | Proposed |
| --- | --- | --- | --- |
| 1 | Author List | Wolfgang Maier (Freiburg), Sveinung Gundersen (UiO), and three empty Belgian rows | Add David López (University of Freiburg), the author of the pull request: all Galaxy work after M7.4 was done by him and Wolfgang Maier. If he is not formally a project member, mark him as an external collaborator, as the template says. Fill in or remove the empty rows, and fill in the dissemination level. |
| 2 | Introduction | (none) | Add the definition sentence above. D7.3 uses "trusted compute environment" and "compute nodes". |
| 3 | Executive summary | "without ever exposing any Crypt4GH public or private keys to Galaxy" | "without ever exposing any Crypt4GH private keys to Galaxy". A Crypt4GH header carries the writer's public key in clear, which is harmless. |
| 4 | User-Triggered Recryption Flow, first mention of the services | "recryptor service A", "recryptor service B" | "recryptor service A (the user part of the Crypt4GH Recryptor Service, D7.2)" and "recryptor service B (its compute part)" |
| 5 | Outcomes and expected impact | "meet the core specifications S1.2–S1.5 established as part of the prior deliverable 7.1" | "meet the core requirements S1.2–S1.4, and partly S1.5, from D7.1 as refined in M7.2". D7.3 itself says interactive exploration is missing. |
| 6 | Introduction and Scope | Galaxy pull request 23277 | 23277 was closed without merging, and 23986, by the same author, replaces it. Add: "The work continues in pull request 23986, which replaces 23277." |
| 7 | Introduction and Scope | "analysis of sensitive genomics encrypted with" | "analysis of sensitive genomics data encrypted with" |
| 8 | Executive summary, last sentence | "code base.." | "code base." |

## D7.4

Not yet submitted. The main change is one paragraph that says which recryptor the demonstration ran (row 2). It lets the sections on the Crypt4GH Recryptor, Keycloak and OpenBao stay as they are, as descriptions of version 0.9.0. The other rows are short fixes.

| # | Where | Current | Proposed |
| --- | --- | --- | --- |
| 1 | Introduction and Scope; Executive summary | "processed on a secure compute node, where decryption and re-encryption take place" | Add the definition sentence above to the introduction, and write in the executive summary: "processed in a Secure Processing Environment (SPE), where decryption and re-encryption take place". |
| 2 | Framework Overview, after "… the associated security infrastructure." (comment \[a\]) | (none) | Add: "The demonstration ran version 0.2.0 of the Crypt4GH Recryptor, which had one compute listener without authentication and kept the compute keys in files; users signed in to Galaxy through Keycloak. The sections below describe version 0.9.0, which adds the recryptor sign-in through Keycloak, OpenBao and a separate listener for Pulsar. Its playbooks are described in D7.2. The public proxy runs on the BSC login node and is not managed by the playbooks." Add: "Version 0.9.0 has been deployed in the same setup and tested with a shorter scenario, from the recryptor sign-in to local decryption of a job output." |
| 3 | S3 storage | "To preserve a history of protected jobs, Galaxy uses S3 storage … they are willing to give to the compute host." | "Protected jobs need the history on S3 storage, because the Pulsar compute node shares no file system with Galaxy: it writes the encrypted outputs straight to the bucket. Galaxy's default storage is an S3 server at BSC; users can also connect their own S3 storage, as the demonstration did with storage at the University of Freiburg. Galaxy sends the storage's configuration, including the access key, to the Pulsar host with each job, so a user should only connect storage with a key they are willing to give to the compute host." |
| 4 | Use Case, step 2 | "(v0.2.0).\[16\]" | "(v0.2.0, commit 25ed776).\[16\]" |
| 5 | Keycloak Identity Provider Server | "… was implemented after the recording of the demonstration and is part of the final deployment architecture." | "… was added after the recording, in version 0.9.0 of the recryptor (D7.2), and is part of the final deployment architecture." |
| 6 | Crypt4GH Recryptor, "Per-job recryption" | "job outputs are encrypted with the temporary private job key" | "job outputs are encrypted for the temporary job key". Crypt4GH encrypts for a recipient's public key. |
| 7 | Footnotes | \[4\] and \[16\] point to the repositories; \[1\], \[2\], \[3\], \[6\], \[7\] and \[13\] to Google Docs | \[4\]: the deployment at the tag `M7.5-semsec-deployment`; \[16\]: the recryptor at the tag `M7.5-crypt4gh-recryptor` (see "Tags for citation"). The others: Zenodo links. |
| 8 | Wording | "a cloud-hosted compute-side Recryptor service"; "Crypt4gh format"; "Cryp4GH key pair"; "Recrytor services"; "Secured Processing Environment" | "a compute-side Recryptor service inside the SPE"; "Crypt4GH format"; "Crypt4GH key pair"; "Recryptor services"; "Secure Processing Environment" |
