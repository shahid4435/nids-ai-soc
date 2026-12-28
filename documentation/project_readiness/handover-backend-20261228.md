# Verified monitoring and upload backend handover

Baseline: `98d2f2739c2c6b45800b5d290eec43448bab4d65` (develop). The product and test files reproduce the accepted cumulative L04–L06 snapshot.

- L04 implements bounded serial capture/analysis, stop handling, and explicit collection gaps.
- L05 adds authenticated interface and status reads and guarded monitoring lifecycle controls. Monitoring remains unavailable without a configured trusted controller.
- L06 adds bounded authenticated classic-PCAP upload and retained source provenance. Upload does not automatically start a run. Existing run ownership, analyst review and export rules still apply.

Prior independent verification accepted the isolated synthetic snapshot: both L06 reviewers passed 132 regression tests, and Tester passed two additional focused checks. Publication preparation rechecked all 389 snapshot files and passed 52 offline capture, intake and monitoring tests. No live capture, browser verification or HTTP integration run was performed for this publication. The U03 frontend and L02 workflows have separate gates.
