# Return one sanitized handoff per assignment

- Session, task, unique native worker alias, role and attempt
- Branch, revision, initial dirty-state digest and checked input identity
- Allowed paths, actual reviewed/changed paths and scope comparison
- Exact safe checks, expected and actual results, skipped checks
- Verdict per check and overall (PASS, FAIL, BLOCKED or UNVERIFIED)
- Evidence reference or stable reproducible failure ID, independent reviewer
- Blockers, pending approvals, unfinished work and exact next action

Parent validates every field before recording the compact result. Keep sensitive outputs out of handoffs. The ledger records references, not full transcripts or an identity attestation.
