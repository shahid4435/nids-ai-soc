# P1 packaging and deployment validation

22 October 2026. See the [operator runbook](deployment_runbook.md) for the supported
installation/startup path. No SOC engine, evidence schema, model, dataset or
research result was changed. The public legacy server remains the same server
object/handler/CLI implementation.

## Demonstrated results

| Check | Result |
| --- | --- |
| Runtime packaging | `peelsight==0.1.0` wheel built with pinned setuptools; dashboard assets and pinned knowledge included. No PCAP, dataset, model or training directory in the wheel. |
| Fresh installation | New `/tmp/peelsight-p1-clean-venv`; offline wheel installation from `/tmp/peelsight-p1-wheels`, run from `/private/tmp`, outside the checkout. Installed distributions: pip, Scapy 2.7.0, PeelSight only. `pip check` passed. |
| Fresh setup | Private `/tmp/peelsight-p1-fresh-workspace` initialized through installed `peelsight setup`; generated accounts/policy mode 0600, workspace 0700. No secrets printed. |
| Preflight | Human and JSON output verified; focused tests exercise missing/wrong dependencies, permissions/symlinks/relative paths, ports, invalid/missing/disabled-admin accounts, incompatible storage, absent tcpdump and read-only/no-secret behavior. |
| Installed server | `peelsight serve --workspace /tmp/peelsight-p1-fresh-workspace --port 8768`; authenticated page/assets/API from installed code. Unauthenticated bootstrap returns 401. |
| Actual bounded acquisition | Installed `peelsight-capture`, authorized macOS lo0, two seconds, `tcp and host 127.0.0.1 and port 21`. Source `93232fbcf35e4d25984d53ff9339f479`, run `ae07c6fa43af46c7ad85fe737f48d24e`; source digest `8b279f59bc569f5103ef20bef930d7622e8e8bfad56862a92fcc4029ce6cad50`. Complete immutable source automatically processed. **Zero packets/zero incidents**: acquisition/intake proof, not a fresh detection demonstration. Existing OS access was used; no permission changes/root server. |
| Incident regression | Separate explicit synthetic PCAP fixtures submitted through the installed API gave 0, 0, 1 and 2 incidents. They are application test evidence, not live detections or labelled ML samples. |
| Browser | Existing `browser_sources_smoke.mjs`: zero-supported/unsupported outcomes, multiple incidents, provenance, selection, drafts, stale-response guard, scoped review/report and hash reload; **120** desktop/mobile/theme checks, **0** page errors/external page requests. Local active, Live disabled. |
| Shutdown/restart | Verified own validation process received SIGTERM and exited 0; restart used the same installed wheel/workspace. All **69** snapshotted persistent files remained byte-identical. Five prior runs remained ready; saved report export and cross-stage audit passed; authentication and `pcap_unvalidated` preserved. |
| Post-restart access | Existing `browser_access_smoke.mjs`: two private analyst accounts, Alice-owned incident, Bob enumeration/direct-ID denial, immutable reviewer identity/spoof rejection, account-switch draft/evidence clearing; **0** page errors. |
| Recovery/failure | Installed-runtime seam left a running job, restarted it to `interrupted`, then refused a corrupt committed job without rewriting it. Actual occupied-port startup returned 2 with actionable error/no traceback. Existing crash/atomicity/locking suites also passed. |
| Python regression | **669 tests / 45 modules, 0 failures/errors/skips**, 378.790 seconds. Includes all existing safe unit/regression modules plus nine new deployment tests. Focused deployment/server/recovery/intake group: **43 passed**. |
| Frontend checks | **10** theme/contrast tests passed; application/theme JS syntax checks passed. |
| Preservation | Before/after comparison of 1,141 existing source/artifact/data entries: only five intended existing files changed (listed below); 1,136 unchanged. Content hashes for files below 20 MB, size/mtime for larger retained data; no expensive full-capture processing. |

The regression runner intentionally excludes `ml/training/test_ddos_generalization.py`:
it is a historical full-data training experiment executed at import, not a safe
unit test. No historical experiment or integration-model training was run; existing
unit tests can fit disposable tiny estimator fixtures in temporary directories. All other
`ml/**/test_*.py` modules ran, with the existing legacy FTP test import path supplied.
Loopback HTTP/browser tests required sandbox socket permission; that did not grant
the HTTP process root privileges.

The validated wheel SHA-256 is
`46520d69d6bd36be634e353b2493d2bab3d43e39d5a72e2e4c2f893c1fe11d8c`.
Temporary validation artifacts/logs are local receipts, not distributable credentials
or a production workspace. `/tmp/peelsight-p1-full-regression.log` contains the full
test result; `/tmp/peelsight-p1-restart-result.json` records restart checks.

## Change scope

New: `pyproject.toml`; `ml/peelsight/deployment.py`, `__main__.py`,
`operator_log.py`, `test_deployment.py`; this report/JSON companion and runbook.
Updated: `.gitignore` (build outputs), `README.md`, `ml/demo/README.md`,
`ml/demo/server.py` (finite bounds, safe errors/logging, SIGTERM),
`ml/demo/service.py` (operator events only).
Capture CLI behavior/output, persistence primitives, auth/authorization engines,
incident/report/review semantics, frontend and all protected ML work are unchanged.

## Readiness limits

**Packaging/startup is validated for this macOS host and a clean Python 3.14
environment; this is not a clean-OS or remote deployment certification.** Other
declared Python versions/Linux require host validation. Remote transport/TLS or
restricted SSH forwarding, service supervision, secure backups, log rotation and
host access policy must be arranged by the operator before remote users connect.
The wheel intentionally has no raw FTP example; acquired sources work and the
missing fixture remains visibly unavailable. No automatic system dependencies,
capture permissions, upgrades or evidence migrations are installed.

Existing limitations remain: software storage guards can overshoot during a stage;
multi-file review/recommendation crash recovery may refuse restart; trusted
standalone mutating CLIs must not run against the active workspace; reports retain
existing repository-wide invalidation. See controlled-access documentation.
RF remains withheld, external AI and continuous monitoring/response execution are
not enabled. No broader deployment readiness claim is made.
