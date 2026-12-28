# Verified retained TCP reset diagnostics handover

Baseline: `98d2f2739c2c6b45800b5d290eec43448bab4d65` (develop). This branch carries the original accepted NET-07 implementation and its source test file, using their reviewed bytes and original line endings. Callers must authorize the workspace and run and hold the required workspace lock. The result is diagnostic evidence, not an operational alert, incident or attribution.

Prior independent retained verification included the exact empty, zero and fragmented coverage fixtures. Their PCAP files and the corresponding archive are excluded. Publication preparation passed 39 portable and generated retained tests from the included source suite, with networking disabled for the test process. No HTTP or dashboard route is added.
