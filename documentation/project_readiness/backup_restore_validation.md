# Backup + restore validation

22 October 2026, PeelSight **0.1.1**. **PASS for the supported cold, single-instance
workflow on this macOS/Python 3.14.7 host.** Installation and commands are in the
[deployment runbook](deployment_runbook.md#shutdown-restart-backups-and-recovery).
No online snapshot, encryption service, automatic retention or arbitrary evidence
repair is claimed.

## Implementation and integrity

`peelsight backup --workspace /absolute/source --output /private/backups/snapshot`
requires stopped writers and a nonexistent destination under a private parent.
The existing writer lock now holds a shared directory maintenance lock. Backup
takes that directory lock exclusively, checks legacy/inherited named locks and
does not create lock/configuration files in the original workspace. Current server,
capture, storage and account writers cannot start while it holds maintenance.
Explicitly stop older/uncoordinated trusted tools too.

The full tree is copied into private sibling staging and validated through existing
preflight/recovery/capture/incident/review/recommendation/report checks. Original
inventory is checked again. The manifest records every relative directory/file,
original mode, file size, SHA-256 and mtime, plus runtime code/assets/Python/Scapy,
creation time, counts and schema. A separate checksum protects manifest integrity.
Private payloads contain the actual evidence/accounts; the manifest and output
contain no credential values, per-account password hashes, tokens or raw evidence.
Retain the manifest digest separately: these are damage-detection hashes, not
signatures or protection against an actor rewriting the entire backup.

`peelsight verify-backup --backup /private/backups/snapshot` independently validates
the read-only inventory, all hashes/sizes/mtimes, schema and pinned runtime.
`peelsight restore --backup /private/backups/snapshot --workspace /private/new-root`
checks it before copying, restores bytes/modes/mtimes, validates the staged application
state and rechecks the backup, then atomically publishes the workspace. Native
no-replace rename refuses even an empty directory appearing concurrently. Interrupted
or failed copies retain private hidden staging and publish no partial workspace.
No source/evidence deletion, silent repair, relabeling or credential rotation occurs.

External authoritative account files can be included with backup `--users-file`;
their exact bytes become the restored default private account file. Conflicting
local/external defaults are refused rather than merged/overwritten. Snapshot limits
are 100,000 entries, 32 MiB manifest and copy-size plus 64 MiB destination headroom;
ordinary workspace admission limits still apply. All original files are retained.

## Necessary relocation fixes

Validation exposed absolute paths in immutable incident revisions and saved job
audit metadata. Rewriting those files would break provenance and byte identity.
The minimum compatibility changes instead:

- Resolve evidence in a PeelSight UUID run from its co-located retained store.
  Verify the **original records digest and capture digest**, full revision chain
  and incident relationships. Missing/corrupt local evidence never falls back to
  the historical absolute path. Standalone repositories retain their existing
  reference behavior outside this run layout.
- Keep original report/provenance paths in stored JSON. During recovery, permit
  only the common workspace prefix of report export paths to relocate; UUID,
  reports subdirectory/incident scope, filenames and **every other audit field**
  must match. The recomputed audit reads/verifies actual restored exports.

Tests cover both relocation without the original path present and corrupt local
evidence while the original remains intact. Report content, artifact IDs, source
hashes, reviews and evidence semantics were not rewritten.

## Demonstrated operator round trip

Built wheel SHA-256:
`c0a880080912c80dc2ab19f8a7c152d6e9d5ebf8658ea788e09fd9119a0325d0`.
Installed it offline into `/tmp/peelsight-backup-final-env` with Scapy 2.7.0; commands ran
from `/private/tmp`, outside the checkout. Used the retained P1 test deployment
`/tmp/peelsight-p1-fresh-workspace`, stopped before backup. Its evidence includes
explicit synthetic regression captures and the previously recorded zero-packet
loopback capture; no new detection-performance or ML result is asserted.

| Validation | Result |
| --- | --- |
| Installed backup | `/tmp/peelsight-backup-final-validation/snapshot-001`; 6 runs, 4 incidents. |
| Manifest digest | `d09d4827c3cf85b95b3be7e986c0049b2b2d42d8964572c9c6596aade32bad01` |
| Independent verify | Installed `verify-backup` returned verified. |
| Clean restore | Installed `restore` published a new workspace; existing destinations were not reused. Final retained path: `/tmp/peelsight-backup-final-validation/restored`. |
| Byte identity | All **87 original files** match restored bytes, modes and mtimes, including account/ownership/configuration, raw PCAPs, immutable incident/artifact files, review/recommendation state and saved exports. Original remains unchanged. |
| Preflight/startup | Installed preflight passed required checks; existing boundary WARNs remained explicit. Authenticated server started normally on 127.0.0.1:8768. |
| Persisted workflow | 6 ready runs, 4 incidents, **1 saved report, 1 review, 3 recommendations**, verified evidence and report cross-stage audit; `pcap_unvalidated` unchanged. |
| Accounts/API | Unauthenticated bootstrap 401. Alice sees her one run, Bob enumerates none and receives 404 for Alice's incident/run. Saved report export remains usable. |
| Actual browser | Existing account-isolation smoke passed, trusted reviewer/spoof rejection and account-switch cleanup passed; **0 page errors**. |
| Restart | SIGTERM exited 0. Same installed release restarted; accounts, ready runs and saved report passed again. All 87 original/restored files still identical after restart. |

The first browser smoke wrote its own `identity-browser-result.json` receipt into
the first restored copy, leaving security state and the source unchanged. That
copy was retained. A second restore into a new path was validated with browser
input/receipt files outside the workspace; final byte-identity/restart results above
use this untouched copy. No record was patched to make comparisons pass.

Final local receipts: `/tmp/peelsight-backup-final-validation/validation-result.json`
and `browser-inputs/identity-browser-result.json`; the original inventory remains
at `/tmp/peelsight-backup-operator-validation/original-inventory.json`. These
validation directories contain private data and are not distributable deployment
configuration. OS access times may change on reads; byte/mode/mtime identity is the
verified scope.

## Automated results

- **21 focused backup tests passed**: full authenticated HTTP round trip/restart,
  source immutability, corrupt/incomplete manifests/payloads, wrong runtime,
  traversal/duplicates, extra files, unsafe symlink/hardlink/unreadable entries,
  active/inherited locks, new-process writer exclusion, no-clobber publication
  race, existing empty/nonempty destinations, external accounts, secret-free
  output, space limits and failed/interrupted copy seams. The fault seam raises
  I/O failure/KeyboardInterrupt before publication; this is not a hardware
  power-loss certification.
- **690 Python tests / 46 modules passed**, 0 failures/errors/skips, 392.412 seconds.
  Includes existing capture/intake, locking/recovery, incidents/reporting and
  multi-user suites. Log: `/tmp/peelsight-backup-full-regression-final.log`.
- **10 theme/contrast tests passed**. Existing authenticated browser test passed
  against the installed restored application.
- `git diff --check` and new-file whitespace/JSON checks passed.

As before, `ml/training/test_ddos_generalization.py` is excluded: it runs a full
historical training experiment at import, rather than being a safe unit test.
Existing unit tests can fit disposable tiny estimators; no research/integration
model was trained or replaced. Protected historical/integration RF hashes match;
frozen/raw data size/mtime and all small artifact/source hashes were compared to
the pre-task baseline.

## Scope and remaining limits

Changed existing files: `ml/pipeline/persistence.py`, `ml/incidents/repository.py`,
`ml/demo/service.py`, `ml/peelsight/deployment.py`, `pyproject.toml` (0.1.1) and
`documentation/project_readiness/deployment_runbook.md`.
Added: `ml/peelsight/backup.py`, `ml/peelsight/test_backup.py`, this Markdown report
and `backup_restore_validation.json`. Baseline comparison: **1,142 existing entries
unchanged; only the six intended existing files changed**. No frozen data, model,
research result, dashboard or detection rule was modified.

This cold workflow is ready within its tested single-host scope. It intentionally
refuses non-ready jobs, incomplete captures, unpublished atomic/incident temporary writes, pending admission
state or corrupt committed records; preserve an offline filesystem copy and
investigate those states without deleting evidence to force acceptance. Existing
multi-file review crash recovery remains fail-closed. Restore requires matching
runtime/code/Python/Scapy; no migration is provided. Linux publication is implemented
but untested on a Linux host. Checkout-to-wheel migration/reference availability is not certified. No online snapshot, automated encryption/scheduling,
off-host transfer, retention deletion, backup-disk quota or signing is supplied.
These remain operator responsibilities as documented in the runbook.
