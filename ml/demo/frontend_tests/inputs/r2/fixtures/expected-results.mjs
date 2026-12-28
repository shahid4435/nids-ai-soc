export default {
  "boundaries": {
    "100001": "limit:records",
    "1025_selected": "review_limit",
    "5000_distinct_keys_10002": "limit:keys",
    "all_dns_unconfirmed": "unavailable",
    "empty_complete": "zero packets",
    "filtered_empty_complete": "zero packets",
    "foreign_reference": "reject",
    "missing_manifest_packet": "partial",
    "no_rows_unavailable": "null traffic",
    "overlap": {
      "findings": 2,
      "support": 4
    }
  },
  "distinct": {
    "buckets": 5,
    "bytes": 320000,
    "candidate_review": "review_limit",
    "duplicates": 0,
    "endpoints": 5000,
    "packets": 5000,
    "peak_source": 1,
    "port80": 2500,
    "port81": 2500,
    "protocols": {
      "TCP": 5000
    }
  },
  "regular": [
    {
      "buckets": 1,
      "bytes": 6400,
      "candidate_review": "evaluated_slice",
      "duplicates": 0,
      "endpoints": 8,
      "packets": 100,
      "peak_source": 13,
      "port80": 50,
      "port81": 50,
      "protocols": {
        "TCP": 100
      }
    },
    {
      "buckets": 1,
      "bytes": 32000,
      "candidate_review": "evaluated_slice",
      "duplicates": 0,
      "endpoints": 8,
      "packets": 500,
      "peak_source": 63,
      "port80": 250,
      "port81": 250,
      "protocols": {
        "TCP": 500
      }
    },
    {
      "buckets": 2,
      "bytes": 65536,
      "candidate_review": "evaluated_slice",
      "duplicates": 0,
      "endpoints": 8,
      "packets": 1024,
      "peak_source": 128,
      "port80": 512,
      "port81": 512,
      "protocols": {
        "TCP": 1024
      }
    },
    {
      "buckets": 5,
      "bytes": 320000,
      "candidate_review": "review_limit",
      "duplicates": 0,
      "endpoints": 8,
      "packets": 5000,
      "peak_source": 625,
      "port80": 2500,
      "port81": 2500,
      "protocols": {
        "TCP": 5000
      }
    },
    {
      "buckets": 10,
      "bytes": 640000,
      "candidate_review": "review_limit",
      "duplicates": 0,
      "endpoints": 8,
      "packets": 10000,
      "peak_source": 1250,
      "port80": 5000,
      "port81": 5000,
      "protocols": {
        "TCP": 10000
      }
    },
    {
      "buckets": 50,
      "bytes": 3200000,
      "candidate_review": "review_limit",
      "duplicates": 0,
      "endpoints": 8,
      "packets": 50000,
      "peak_source": 6250,
      "port80": 25000,
      "port81": 25000,
      "protocols": {
        "TCP": 50000
      }
    },
    {
      "buckets": 100,
      "bytes": 6400000,
      "candidate_review": "review_limit",
      "duplicates": 0,
      "endpoints": 8,
      "packets": 100000,
      "peak_source": 12500,
      "port80": 50000,
      "port81": 50000,
      "protocols": {
        "TCP": 100000
      }
    }
  ],
  "sparse": {
    "buckets": 3,
    "bytes": 192,
    "candidate_review": "evaluated_slice",
    "duplicates": 0,
    "endpoints": 3,
    "packets": 3,
    "peak_source": 1,
    "port80": 1,
    "port81": 2,
    "protocols": {
      "TCP": 3
    }
  }
};
