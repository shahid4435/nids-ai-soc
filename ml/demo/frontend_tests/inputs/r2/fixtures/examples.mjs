export default {
  "diagnostics": {
    "after": 0,
    "bucket_ns": "1000000000",
    "capture_id": "capture:sha256:dbd8b0f96185a77703def0989f27e0d37c5701ebbd153ee5103e38323b0bf674",
    "complete_capture": true,
    "coverage": "complete",
    "diagnostics": {
      "dns": {
        "count": 2,
        "coverage": "complete",
        "examined": 2,
        "excluded": 0,
        "exclusions_by_reason": {},
        "input_duplicates": 0
      },
      "icmp": {
        "count": 2,
        "coverage": "complete",
        "examined": 2,
        "excluded": 0,
        "exclusions_by_reason": {},
        "input_duplicates": 0
      }
    },
    "duplicates": 0,
    "evidence": [
      {
        "destination": {
          "ip": "198.51.100.2",
          "port": 51000
        },
        "ordinal": 1,
        "protocol": "UDP",
        "ref": "capture:sha256:dbd8b0f96185a77703def0989f27e0d37c5701ebbd153ee5103e38323b0bf674#packet=1",
        "resolution_ns": 1,
        "source": {
          "ip": "192.0.2.1",
          "port": 53
        },
        "timestamp_ns": "1767225600123456789"
      },
      {
        "destination": {
          "ip": "198.51.100.2",
          "port": 51000
        },
        "ordinal": 2,
        "protocol": "UDP",
        "ref": "capture:sha256:dbd8b0f96185a77703def0989f27e0d37c5701ebbd153ee5103e38323b0bf674#packet=2",
        "resolution_ns": 1,
        "source": {
          "ip": "192.0.2.1",
          "port": 53
        },
        "timestamp_ns": "1767225600123456789"
      },
      {
        "destination": {
          "ip": "2001:db8::2",
          "port": null
        },
        "ordinal": 3,
        "protocol": "ICMPV6",
        "ref": "capture:sha256:dbd8b0f96185a77703def0989f27e0d37c5701ebbd153ee5103e38323b0bf674#packet=3",
        "resolution_ns": 1,
        "source": {
          "ip": "2001:db8::1",
          "port": null
        },
        "timestamp_ns": "1767225600123456789"
      },
      {
        "destination": {
          "ip": "2001:db8::2",
          "port": null
        },
        "ordinal": 4,
        "protocol": "ICMPV6",
        "ref": "capture:sha256:dbd8b0f96185a77703def0989f27e0d37c5701ebbd153ee5103e38323b0bf674#packet=4",
        "resolution_ns": 1,
        "source": {
          "ip": "2001:db8::1",
          "port": null
        },
        "timestamp_ns": "1767225600123456789"
      }
    ],
    "excluded": 0,
    "exclusions_by_reason": {},
    "filtered_out": 0,
    "filters": {
      "end_ns": null,
      "ip": null,
      "port": null,
      "protocol": null,
      "start_ns": null
    },
    "gaps": [],
    "has_more": false,
    "missing_verified_packets": 0,
    "next_after": null,
    "policy": {
      "min_connections": 3,
      "min_packets": 3,
      "min_ports": 3,
      "window_ns": "1000"
    },
    "ranking_omitted": {
      "destinations": 0,
      "ports": 0,
      "sources": 0
    },
    "received": 4,
    "run_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "schema": "network-analytics-bounded-v2",
    "support": [],
    "suspected": {
      "distinct_support": 0,
      "findings": 0,
      "investigations": 0,
      "rules": {
        "CONNECTION_RATE": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 0,
          "excluded": 4,
          "limitations": []
        },
        "N03": {
          "candidates": 0,
          "decision": "no_crossing",
          "evaluated": 2,
          "excluded": 2,
          "limitations": [
            "Excluded duplicates, unsupported traffic or packets lacking eligible evidence."
          ]
        },
        "N04": {
          "candidates": 0,
          "decision": "no_crossing",
          "evaluated": 2,
          "excluded": 2,
          "limitations": [
            "Excluded duplicate or unsupported observations."
          ]
        }
      },
      "status": "inconclusive",
      "support_limited": false
    },
    "traffic": {
      "bytes": 378,
      "destination_ports": [
        {
          "packets": 2,
          "port": 51000,
          "protocol": "UDP"
        }
      ],
      "known_bytes": 378,
      "missing_sizes": 0,
      "packets": 4,
      "protocols": {
        "ICMPV6": 2,
        "UDP": 2
      },
      "top_destinations": [
        {
          "ip": "198.51.100.2",
          "packets": 2
        },
        {
          "ip": "2001:db8::2",
          "packets": 2
        }
      ],
      "top_sources": [
        {
          "ip": "192.0.2.1",
          "packets": 2
        },
        {
          "ip": "2001:db8::1",
          "packets": 2
        }
      ],
      "trends": [
        {
          "bytes": 378,
          "end_ns": "1767225601000000000",
          "known_bytes": 378,
          "missing_sizes": 0,
          "packets": 4,
          "start_ns": "1767225600000000000"
        }
      ]
    },
    "unique": 4
  },
  "empty": {
    "after": 0,
    "bucket_ns": "1000000000",
    "capture_id": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "complete_capture": true,
    "coverage": "complete",
    "diagnostics": {
      "dns": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      },
      "icmp": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      }
    },
    "duplicates": 0,
    "evidence": [],
    "excluded": 0,
    "exclusions_by_reason": {},
    "filtered_out": 0,
    "filters": {
      "end_ns": null,
      "ip": null,
      "port": null,
      "protocol": null,
      "start_ns": null
    },
    "gaps": [],
    "has_more": false,
    "missing_verified_packets": 0,
    "next_after": null,
    "policy": {
      "min_connections": 3,
      "min_packets": 3,
      "min_ports": 3,
      "window_ns": "1000"
    },
    "ranking_omitted": {
      "destinations": 0,
      "ports": 0,
      "sources": 0
    },
    "received": 0,
    "run_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "schema": "network-analytics-bounded-v2",
    "support": [],
    "suspected": {
      "distinct_support": 0,
      "findings": 0,
      "investigations": 0,
      "rules": {
        "CONNECTION_RATE": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 0,
          "excluded": 0,
          "limitations": []
        },
        "N03": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 0,
          "excluded": 0,
          "limitations": []
        },
        "N04": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 0,
          "excluded": 0,
          "limitations": []
        }
      },
      "status": "inconclusive",
      "support_limited": false
    },
    "traffic": {
      "bytes": 0,
      "destination_ports": [],
      "known_bytes": 0,
      "missing_sizes": 0,
      "packets": 0,
      "protocols": {},
      "top_destinations": [],
      "top_sources": [],
      "trends": []
    },
    "unique": 0
  },
  "overlap": {
    "after": 0,
    "bucket_ns": "1000000000",
    "capture_id": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "complete_capture": true,
    "coverage": "complete",
    "diagnostics": {
      "dns": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      },
      "icmp": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      }
    },
    "duplicates": 0,
    "evidence": [
      {
        "destination": {
          "ip": "198.51.100.2",
          "port": 80
        },
        "ordinal": 1,
        "protocol": "TCP",
        "ref": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb#packet=1",
        "resolution_ns": 1,
        "source": {
          "ip": "192.0.2.1",
          "port": 40000
        },
        "timestamp_ns": "1700000000000000001"
      },
      {
        "destination": {
          "ip": "198.51.100.2",
          "port": 80
        },
        "ordinal": 2,
        "protocol": "TCP",
        "ref": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb#packet=2",
        "resolution_ns": 1,
        "source": {
          "ip": "192.0.2.1",
          "port": 40000
        },
        "timestamp_ns": "1700000000000000002"
      }
    ],
    "excluded": 0,
    "exclusions_by_reason": {},
    "filtered_out": 0,
    "filters": {
      "end_ns": null,
      "ip": null,
      "port": null,
      "protocol": null,
      "start_ns": null
    },
    "gaps": [],
    "has_more": true,
    "missing_verified_packets": 0,
    "next_after": 2,
    "policy": {
      "min_connections": 3,
      "min_packets": 3,
      "min_ports": 3,
      "window_ns": "1000"
    },
    "ranking_omitted": {
      "destinations": 0,
      "ports": 0,
      "sources": 0
    },
    "received": 4,
    "run_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "schema": "network-analytics-bounded-v2",
    "support": [
      {
        "destination": {
          "ip": "198.51.100.2",
          "port": 80
        },
        "ordinal": 1,
        "protocol": "TCP",
        "ref": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb#packet=1",
        "resolution_ns": 1,
        "source": {
          "ip": "192.0.2.1",
          "port": 40000
        },
        "timestamp_ns": "1700000000000000001"
      }
    ],
    "suspected": {
      "distinct_support": 4,
      "findings": 2,
      "investigations": 1,
      "rules": {
        "CONNECTION_RATE": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 0,
          "excluded": 4,
          "limitations": [
            "TCP packets and flows cannot establish unique starts."
          ]
        },
        "N03": {
          "candidates": 1,
          "decision": "needs_review",
          "evaluated": 4,
          "excluded": 0,
          "limitations": []
        },
        "N04": {
          "candidates": 1,
          "decision": "needs_review",
          "evaluated": 4,
          "excluded": 0,
          "limitations": []
        }
      },
      "status": "NEEDS_REVIEW",
      "support_limited": true
    },
    "traffic": {
      "bytes": 256,
      "destination_ports": [
        {
          "packets": 2,
          "port": 80,
          "protocol": "TCP"
        },
        {
          "packets": 1,
          "port": 81,
          "protocol": "TCP"
        },
        {
          "packets": 1,
          "port": 82,
          "protocol": "TCP"
        }
      ],
      "known_bytes": 256,
      "missing_sizes": 0,
      "packets": 4,
      "protocols": {
        "TCP": 4
      },
      "top_destinations": [
        {
          "ip": "198.51.100.2",
          "packets": 4
        }
      ],
      "top_sources": [
        {
          "ip": "192.0.2.1",
          "packets": 4
        }
      ],
      "trends": [
        {
          "bytes": 256,
          "end_ns": "1700000001000000000",
          "known_bytes": 256,
          "missing_sizes": 0,
          "packets": 4,
          "start_ns": "1700000000000000000"
        }
      ]
    },
    "unique": 4
  },
  "partial": {
    "after": 0,
    "bucket_ns": "1000000000",
    "capture_id": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "complete_capture": true,
    "coverage": "partial",
    "diagnostics": {
      "dns": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      },
      "icmp": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      }
    },
    "duplicates": 0,
    "evidence": [
      {
        "destination": {
          "ip": "198.51.100.2",
          "port": 80
        },
        "ordinal": 1,
        "protocol": "TCP",
        "ref": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb#packet=1",
        "resolution_ns": 1,
        "source": {
          "ip": "192.0.2.1",
          "port": 40000
        },
        "timestamp_ns": "1700000000000000001"
      }
    ],
    "excluded": 0,
    "exclusions_by_reason": {},
    "filtered_out": 0,
    "filters": {
      "end_ns": null,
      "ip": null,
      "port": null,
      "protocol": null,
      "start_ns": null
    },
    "gaps": [],
    "has_more": false,
    "missing_verified_packets": 3,
    "next_after": null,
    "policy": {
      "min_connections": 3,
      "min_packets": 3,
      "min_ports": 3,
      "window_ns": "1000"
    },
    "ranking_omitted": {
      "destinations": 0,
      "ports": 0,
      "sources": 0
    },
    "received": 1,
    "run_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "schema": "network-analytics-bounded-v2",
    "support": [],
    "suspected": {
      "distinct_support": 0,
      "findings": 0,
      "investigations": 0,
      "rules": {
        "CONNECTION_RATE": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 0,
          "excluded": 1,
          "limitations": [
            "TCP packets and flows cannot establish unique starts.",
            "Incomplete capture. Absence of a finding is inconclusive."
          ]
        },
        "N03": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 1,
          "excluded": 0,
          "limitations": [
            "Incomplete capture. Absence of a finding is inconclusive."
          ]
        },
        "N04": {
          "candidates": null,
          "decision": "inconclusive",
          "evaluated": 1,
          "excluded": 0,
          "limitations": [
            "Incomplete capture. Absence of a finding is inconclusive."
          ]
        }
      },
      "status": "inconclusive",
      "support_limited": false
    },
    "traffic": {
      "bytes": 64,
      "destination_ports": [
        {
          "packets": 1,
          "port": 80,
          "protocol": "TCP"
        }
      ],
      "known_bytes": 64,
      "missing_sizes": 0,
      "packets": 1,
      "protocols": {
        "TCP": 1
      },
      "top_destinations": [
        {
          "ip": "198.51.100.2",
          "packets": 1
        }
      ],
      "top_sources": [
        {
          "ip": "192.0.2.1",
          "packets": 1
        }
      ],
      "trends": [
        {
          "bytes": 64,
          "end_ns": "1700000001000000000",
          "known_bytes": 64,
          "missing_sizes": 0,
          "packets": 1,
          "start_ns": "1700000000000000000"
        }
      ]
    },
    "unique": 1
  },
  "unavailable": {
    "after": 0,
    "bucket_ns": "1000000000",
    "capture_id": "capture:sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "complete_capture": false,
    "coverage": "unavailable",
    "diagnostics": {
      "dns": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      },
      "icmp": {
        "count": null,
        "coverage": "unavailable",
        "reason": "not_supplied"
      }
    },
    "duplicates": null,
    "evidence": [],
    "excluded": null,
    "exclusions_by_reason": {},
    "filtered_out": null,
    "filters": {
      "end_ns": null,
      "ip": null,
      "port": null,
      "protocol": null,
      "start_ns": null
    },
    "gaps": [],
    "has_more": false,
    "missing_verified_packets": 0,
    "next_after": null,
    "policy": {
      "min_connections": 3,
      "min_packets": 3,
      "min_ports": 3,
      "window_ns": "1000"
    },
    "ranking_omitted": null,
    "received": null,
    "run_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "schema": "network-analytics-bounded-v2",
    "support": [],
    "suspected": null,
    "traffic": null,
    "unique": null
  }
};
