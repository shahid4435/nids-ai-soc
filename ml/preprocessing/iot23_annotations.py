"""Lossless IoT-23 annotation adapter around the frozen strict linkage parser.

Only declared tabs and the observed three-space appended tail are supported.
Escapes/quotes are preserved lexically, never interpreted as CSV conventions.
"""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import tempfile

from ml.pipeline.schema import encode
from ml.pipeline.store import file_sha256
from ml.preprocessing import validate_iot23 as legacy

VERSION = 'iot23-lossless-annotations-v1'
TAIL = 'tunnel_parents   label   detailed-label'


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _raw_line(raw, line, offset):
    return dict(line_number=line,byte_offset=offset,byte_length=len(raw),
        raw_record_base64=base64.b64encode(raw).decode('ascii'),record_sha256=_sha(raw))


def reconstruct(document):
    """Recover exact source bytes, including comments, invalid rows and endings."""
    lines=sorted(document['comments']+document['records']+document['issues'],key=lambda r:r['line_number'])
    offset=0
    blocks=[]
    for number,row in enumerate(lines,1):
        raw=base64.b64decode(row['raw_record_base64'],validate=True)
        if (row['line_number']!=number or row['byte_offset']!=offset or row['byte_length']!=len(raw)
                or row['record_sha256']!=_sha(raw)):
            raise ValueError('Annotation source record integrity mismatch')
        offset+=len(raw)
        blocks.append(raw)
    data=b''.join(blocks)
    if len(data)!=document['source_bytes'] or _sha(data)!=document['source_sha256']:
        raise ValueError('Annotation source integrity mismatch')
    return data


def _split_tail(text):
    # Quoting is not declared by these Zeek files. Do not guess a CSV dialect
    # when literal delimiters occur between quotes; report the ambiguity.
    if re.search(r'''(["']).*? {3}.*?\1''',text):
        raise ValueError('ambiguous_quoted_delimiter: no quoting dialect declared')
    if any(len(run)%3 for run in re.findall(r' {3,}',text)):
        raise ValueError('ambiguous_tail_spacing: delimiter run is not a multiple of three')
    values=text.split('   ')
    if len(values)!=3:
        raise ValueError('tail_width: exactly three appended fields required')
    return values


def parse_annotations(path):
    """Return ordered original and normalized values plus explicit diagnostics.

    No invalid record is repaired or omitted. A document with any issue cannot
    be consumed for linkage. Field aliasing changes names, never values.
    """
    return _parse_bytes(Path(path).read_bytes(),Path(path).name)


def _parse_bytes(data,source_name):
    doc=dict(schema_version=VERSION,source_name=source_name,source_sha256=_sha(data),
        source_bytes=len(data),comments=[],records=[],issues=[],declared_fields=None,
        declared_types=None,source_fields=None,normalized_fields=None,source_types=None,
        field_aliases={},layout=None,adapter_source_sha256=file_sha256(__file__))
    separator=False
    fields=types=None
    offset=data_row=0
    schema_locked=False
    for number,raw in enumerate(data.splitlines(keepends=True),1):
        identity=_raw_line(raw,number,offset)
        offset+=len(raw)
        is_comment=raw.startswith(b'#')
        if not is_comment:
            data_row+=1
        try:
            text=raw.decode('utf-8').removesuffix('\n').removesuffix('\r')
            if is_comment:
                if text.startswith(('#separator ', '#fields\t', '#types\t')) and schema_locked:
                    raise ValueError('schema_redefinition: declaration after data')
                if text.startswith('#separator '):
                    if separator or text!=r'#separator \x09':
                        raise ValueError('separator: exactly one declared tab separator required')
                    separator=True
                elif text.startswith('#fields\t'):
                    if fields is not None:
                        raise ValueError('schema_redefinition: duplicate fields declaration')
                    fields=text.split('\t')[1:]
                    doc['declared_fields']=fields
                elif text.startswith('#types\t'):
                    if types is not None:
                        raise ValueError('schema_redefinition: duplicate types declaration')
                    types=text.split('\t')[1:]
                    doc['declared_types']=types
                doc['comments'].append(identity)
                continue
            schema_locked=True
            if not separator or not fields or not types or len(fields)!=len(types):
                raise ValueError('schema: missing or inconsistent declarations')
            mixed=fields[-1]==TAIL
            if mixed and types[-1]!='set[string]   string   string':
                raise ValueError('schema: unsupported appended types')
            source_fields=fields[:-1]+TAIL.split('   ') if mixed else fields[:]
            source_types=types[:-1]+types[-1].split('   ') if mixed else types[:]
            normalized=['det_label' if f=='detailed-label' else f for f in source_fields]
            if len(set(source_fields))!=len(source_fields) or len(set(normalized))!=len(normalized):
                raise ValueError('schema: duplicate field or alias collision')
            if any('   ' in f for f in source_fields):
                raise ValueError('schema: unsupported composite header')
            values=text.split('\t')
            if len(values)!=len(fields):
                raise ValueError('record_width: tab column count mismatch')
            original_tab_values=values[:]
            if mixed:
                values=values[:-1]+_split_tail(values[-1])
            doc.update(source_fields=source_fields,source_types=source_types,normalized_fields=normalized,
                field_aliases={'det_label':'detailed-label'} if 'detailed-label' in source_fields else {},
                layout='tabs_with_three_space_tail' if mixed else 'declared_tabs')
            doc['records'].append(dict(identity,data_row=data_row,original_tab_values=original_tab_values,
                source_values=values,normalized_values=values[:],
                source_reference=f"zeek:sha256:{doc['source_sha256']}#data-row={data_row}"))
        except (ValueError,UnicodeError) as error:
            doc['issues'].append(dict(identity,data_row=None if is_comment else data_row,
                code=str(error).split(':',1)[0],message=str(error)))
    doc['valid']=bool(doc['records']) and not doc['issues']
    doc['status']='parsed' if doc['valid'] else 'invalid_or_empty'
    reconstruct(doc)
    return doc


def normalized_bytes(document):
    if not document['valid'] or document['issues']:
        raise ValueError('Annotations contain issues or no data; linkage prohibited')
    fresh=_parse_bytes(reconstruct(document),document['source_name'])
    if any(document.get(k)!=value for k,value in fresh.items()):
        raise ValueError('Annotation document differs from original records/schema')
    fields=document['normalized_fields']
    lines=[r'#separator \x09','#fields\t'+'\t'.join(fields),'#types\t'+'\t'.join(document['source_types'])]
    for row in document['records']:
        if row['source_values']!=row['normalized_values'] or len(row['normalized_values'])!=len(fields):
            raise ValueError('Normalized annotation values changed')
        lines.append('\t'.join(row['normalized_values']))
    return ('\n'.join(lines)+'\n').encode('utf-8')


def read_for_linkage(path):
    """Reuse the existing typed parser, then attach original source provenance."""
    doc=parse_annotations(path)
    content=normalized_bytes(doc)
    with tempfile.TemporaryDirectory(prefix='iot23-schema-') as tmp:
        normalized=Path(tmp)/'normalized.tsv'
        normalized.write_bytes(content)
        try:
            rows,fields,types=legacy.read_labels(normalized)
        except (ValueError,KeyError) as error:
            # Diagnose each bad row using that same parser, never a second set
            # of timestamp/IP/counter semantics. The whole input still fails.
            header=content.split(b'\n',3)[:3]
            errors=[]
            for source in doc['records']:
                normalized.write_bytes(b'\n'.join(header)+b'\n'+('\t'.join(source['normalized_values'])+'\n').encode())
                try:
                    legacy.read_labels(normalized)
                except (ValueError,KeyError) as cause:
                    errors.append(dict(line_number=source['line_number'],data_row=source['data_row'],
                        source_reference=source['source_reference'],message=str(cause)))
            raise ValueError('Typed annotation validation failed: '+json.dumps(errors,sort_keys=True)) from error
    for row,source in zip(rows,doc['records'],strict=True):
        row['line_number']=source['line_number']
        row['annotation_provenance']=dict(source,source_fields=doc['source_fields'],source_sha256=doc['source_sha256'])
    if file_sha256(path)!=doc['source_sha256']:
        raise ValueError('Annotation source changed during parsing')
    return rows,fields,types


def iter_for_linkage(path, batch_size=1000):
    """Bounded-memory version of read_for_linkage with original byte references.

    Each batch uses the same lossless and typed parsers. Comments remain in the
    immutable source; record offsets/lines refer to that source, not batches.
    Exhaust this iterator before accepting its results: final digest verification
    detects source mutation. A malformed record aborts the entire validation.
    """
    if type(batch_size) is not int or batch_size < 1:
        raise ValueError('Positive annotation batch size required')
    source=Path(path)
    expected=file_sha256(source)
    header=[]
    pending=[]
    offset=count=0
    started=False

    def consume():
        data=b''.join(header)+b''.join(item[0] for item in pending)
        doc=_parse_bytes(data,source.name)
        normalized=normalized_bytes(doc)
        with tempfile.TemporaryDirectory(prefix='iot23-annotation-batch-') as tmp:
            target=Path(tmp)/'normalized.tsv'
            target.write_bytes(normalized)
            rows,_,_=legacy.read_labels(target)
        if len(rows)!=len(pending):
            raise ValueError('Annotation batch inventory mismatch')
        for row,record,position in zip(rows,doc['records'],pending,strict=True):
            raw,line,byte_offset,data_row=position
            identity=_raw_line(raw,line,byte_offset)
            provenance=dict(identity,data_row=data_row,
                original_tab_values=record['original_tab_values'],
                source_values=record['source_values'],normalized_values=record['normalized_values'],
                source_reference=f'zeek:sha256:{expected}#data-row={data_row}',
                source_fields=doc['source_fields'],source_sha256=expected)
            row.update(data_row=data_row,line_number=line,annotation_provenance=provenance)
            yield row

    with source.open('rb') as stream:
        for line,raw in enumerate(stream,1):
            position=offset
            offset+=len(raw)
            if raw.startswith(b'#'):
                if started and raw.startswith((b'#separator ',b'#fields\t',b'#types\t')):
                    raise ValueError(f'Schema redefinition after data at original line {line}')
                if not started:header.append(raw)
                # Match the existing adapter's UTF-8 requirement for comments too.
                raw.decode('utf-8')
                continue
            started=True
            count+=1
            pending.append((raw,line,position,count))
            if len(pending)==batch_size:
                yield from consume()
                pending.clear()
        if pending:yield from consume()
    if not count:raise ValueError('Annotations contain no data')
    if file_sha256(source)!=expected:
        raise ValueError('Original annotations changed during streaming parsing')


def export_annotations(source,output):
    """Export a complete lossless document; invalid inputs never get a TSV."""
    output=Path(output)
    if output.exists():
        raise FileExistsError(output)
    doc=parse_annotations(source)
    typed_error=None
    if doc['valid']:
        try:
            read_for_linkage(source)
        except ValueError as error:
            typed_error=str(error)
    doc['typed_validation_error']=typed_error
    doc['linkage_parse_ready']=doc['valid'] and typed_error is None
    if file_sha256(source)!=doc['source_sha256']:
        raise ValueError('Annotation source changed during export')
    output.mkdir(parents=True,exist_ok=False)
    (output/'annotations.json').write_bytes(encode(doc)+b'\n')
    if doc['linkage_parse_ready']:
        (output/'normalized.tsv').write_bytes(normalized_bytes(doc))
    return doc


def validate_with_annotations(pcap,annotations,first_dir,repeat_dir,provenance_path,output_dir,
                              *,execution='memory',reference=None):
    """Bridge to the unchanged full validator with restored original references.

    Verify ORIGINAL annotation authority first. The temporary validator input
    digest is a derived-file integrity check, not a publisher-supplied digest.
    No matching rule or candidate acceptance check is weakened.
    """
    if execution=='disk':
        from ml.preprocessing.validate_iot23_disk import validate
        return validate(pcap,annotations,first_dir,repeat_dir,provenance_path,output_dir,reference=reference)
    if execution!='memory' or reference is not None:
        raise ValueError('Use memory or disk execution; reference comparisons require disk execution')
    output=Path(output_dir)
    if output.exists():
        raise FileExistsError(output)
    provenance_bytes=Path(provenance_path).read_bytes()
    provenance=json.loads(provenance_bytes)
    doc=parse_annotations(annotations)
    if doc['source_sha256']!=provenance['publisher_labels_sha256']:
        raise ValueError('Original publisher annotation digest mismatch')
    read_for_linkage(annotations)
    normalized=normalized_bytes(doc)
    source_by_row={r['data_row']:r for r in doc['records']}
    with tempfile.TemporaryDirectory(prefix='iot23-adapted-validation-') as tmp:
        root=Path(tmp)
        label_file=root/'normalized.tsv'
        label_file.write_bytes(normalized)
        effective=dict(provenance,publisher_labels_sha256=_sha(normalized),
            annotation_digest_basis='adapter-derived TSV; original publisher hash checked separately',
            original_publisher_labels_sha256=doc['source_sha256'])
        effective_path=root/'derived-provenance.json'
        effective_path.write_bytes(encode(effective))
        report=legacy.validate(pcap,label_file,first_dir,repeat_dir,effective_path,root/'validation')
        links=[]
        with (root/'validation/flow_label_links.jsonl').open() as stream:
            for link in map(json.loads,stream):
                for candidate in link['candidates']:
                    number=int(candidate['source_reference'].rsplit('=',1)[1])
                    source=source_by_row[number]
                    candidate['normalized_fields']=candidate['original_fields']
                    candidate['original_fields']=dict(zip(doc['source_fields'],source['source_values']))
                    candidate['line_number']=source['line_number']
                    candidate['source_reference']=source['source_reference']
                    candidate['annotation_provenance']=source
                links.append(encode(link)+b'\n')
    if file_sha256(annotations)!=doc['source_sha256']:
        raise ValueError('Original annotations changed during validation')
    if file_sha256(provenance_path)!=_sha(provenance_bytes):
        raise ValueError('Original provenance changed during validation')
    report.update(schema_version='nids-iot23-adapted-linkage-validation-v1',
        official_label_file_sha256=doc['source_sha256'],official_schema=doc['source_fields'],
        official_types=doc['source_types'],normalized_schema=doc['normalized_fields'],
        annotation_adapter=dict(version=VERSION,source_sha256=file_sha256(__file__),
            original_publisher_digest_verified=True,normalized_sha256=_sha(normalized),
            normalized_digest_basis='deterministically derived, not publisher-supplied',
            derived_validation_provenance_sha256=_sha(encode(effective)),
            original_annotation_source_name=doc['source_name'],field_aliases=doc['field_aliases']),
        group_acceptance='not_assessed',training_ready=False)
    report['source_sha256']['provenance']=file_sha256(provenance_path)
    contents=b''.join(links)
    report['files']['flow_label_links.jsonl']=_sha(contents)
    output.mkdir(parents=True,exist_ok=False)
    (output/'flow_label_links.jsonl').write_bytes(contents)
    (output/'validation.json').write_bytes(encode(report))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    doc=export_annotations(args.source,args.output)
    print(json.dumps(dict(status=doc['status'],records=len(doc['records']),issues=doc['issues'],
        typed_validation_error=doc['typed_validation_error'],linkage_parse_ready=doc['linkage_parse_ready']),indent=2))
    if not doc['linkage_parse_ready']:
        raise SystemExit(2)


if __name__=='__main__':
    main()
