# PeelSight engineering handover

Integration baseline: `98d2f2739c2c6b45800b5d290eec43448bab4d65` (develop). The existing baseline supports authenticated saved FTP analysis, evidence, analyst review and report exports, plus offline NET-03 review persistence.

| Scope | Disposition |
|---|---|
| L04–L06 | Accepted on the isolated synthetic backend snapshot. Live capture and shared frontend integration remain separate. |
| NET-07 | Accepted for isolated retained TCP reset diagnostics. No operational alerting or dashboard provider. |
| U03 | Blocked and unaccepted. Existing R3 mock review reproduced D09 and D11. Newer frontend handovers still require independent integration acceptance. |
| L02 | Suspended and unaccepted. Both independent harness reviews remain blocked. |
| Analytics and I02 | Private bounded verification or standalone submissions only. Approved HTTP and provider integration remain open. |

The backend and diagnostics handover branches are scoped publication candidates. Run-specific browser verification, actual integration acceptance and deployment require separate approvals. This summary does not change engineering task status or reservations.
