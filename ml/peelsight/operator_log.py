"""Small allowlisted operator events; never serialize request bodies or exceptions."""

from datetime import datetime, timezone
import json
import sys


def event(name, **fields):
    allowed = {'status', 'error_type', 'run_id', 'source_id', 'method', 'port', 'count'}
    if set(fields) - allowed:
        raise ValueError('Unsupported operator log field')
    print(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(), event=name, **fields),
                     sort_keys=True, allow_nan=False), file=sys.stderr, flush=True)
