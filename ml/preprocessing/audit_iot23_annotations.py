"""Metadata-only audit of IoT-23's declared tab columns / appended label tail.

The mixed-delimiter layout is inspected, never converted into accepted linkage
records. The existing strict linkage parser remains unchanged and fail-closed.
"""

from collections import Counter
from pathlib import Path

from ml.pipeline.store import file_sha256
from ml.preprocessing.validate_iot23 import epoch_ns, read_labels

TAIL = 'tunnel_parents   label   detailed-label'


def audit_annotations(path):
    path = Path(path)
    try:
        rows, fields, _ = read_labels(path)
    except ValueError as error:
        strict_error = str(error)
    else:
        return dict(layout='declared_tab_columns',strict_linkage_parser_compatible=True,
            records=len(rows),original_label_counts=dict(Counter(r['raw']['label'] for r in rows)),
            original_detail_counts=dict(Counter(r['raw']['det_label'] for r in rows)),
            fields=fields,sha256=file_sha256(path),defensibly_linked_native_flows=None)
    fields, types, separator = None, None, False
    labels, details, protocols, uids = Counter(), Counter(), Counter(), Counter()
    starts, ends = [], []
    for text in path.read_text().splitlines():
        if text == r'#separator \x09':
            separator = True
        elif text.startswith('#fields\t'):
            fields = text.split('\t')[1:]
        elif text.startswith('#types\t'):
            types = text.split('\t')[1:]
        elif not text.startswith('#'):
            if (not separator or not fields or not types or fields[-1]!=TAIL
                    or types[-1]!='set[string]   string   string' or len(fields)!=len(types)):
                raise ValueError('Unsupported appended-label metadata layout')
            values = text.split('\t')
            if len(values)!=len(fields):
                raise ValueError('Metadata tab column count mismatch')
            tail = values[-1].split('   ')
            if len(tail)!=3 or any(not x for x in tail):
                raise ValueError('Metadata appended-label tail mismatch')
            raw = dict(zip(fields[:-1],values[:-1]))
            # Count the explicit publisher label field, never the detailed value.
            labels[tail[1]] += 1
            details[tail[2]] += 1
            protocols[raw['proto']] += 1
            uids[raw['uid']] += 1
            start=epoch_ns(raw['ts'])
            starts.append(start)
            ends.append(start if raw['duration']=='-' else start+epoch_ns(raw['duration']))
    if not starts:
        raise ValueError('Empty candidate annotation file')
    return dict(layout='tab_columns_with_explicit_three_space_label_tail',
        strict_linkage_parser_compatible=False,strict_parser_error=strict_error,
        declared_tab_fields=fields,appended_label_fields=TAIL.split('   '),
        records=sum(labels.values()),original_label_counts=dict(labels),original_detail_counts=dict(details),
        protocols=dict(protocols),duplicate_uid_extras=sum(n-1 for n in uids.values()),
        first_epoch_ns=min(starts),last_known_or_anchor_epoch_ns=max(ends),sha256=file_sha256(path),
        defensibly_linked_native_flows=None,
        limitation='Metadata inspection only; requires reviewed lossless schema adapter before existing linkage validator can consume this layout')
