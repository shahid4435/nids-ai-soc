"""Bounded interface capture followed by submission to the existing Local service.

Start ml.peelsight.server first, using the same workspace. Capture permissions
belong to tcpdump, never the web server. No models, labels or new SOC logic.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import signal
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .capture import CaptureError, run_capture, validate_source
from .access import CREDENTIALS_FILE, credentials_header, load_credentials
from ml.pipeline.store import file_sha256


class IntakeError(ValueError):
    """Capture bytes are preserved, but local intake could not be confirmed."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise IntakeError('Local intake redirects are disabled; use the direct loopback server URL')


def _base_url(url):
    parsed = urlsplit(url)
    if (parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost')
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in ('', '/') or parsed.query or parsed.fragment):
        raise IntakeError('Use a loopback PeelSight HTTP URL, for example http://127.0.0.1:8766')
    try:
        port = parsed.port if parsed.port is not None else 80
    except ValueError as exc:
        raise IntakeError('Invalid PeelSight port') from exc
    if not 1 <= port <= 65535:
        raise IntakeError('Invalid PeelSight port')
    return f'http://{parsed.hostname}:{port}'


def _request(url, *, body=None, token=None, credentials=None):
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body, allow_nan=False).encode()
        headers = {'Content-Type': 'application/json', 'X-PeelSight-Token': token or ''}
    authorization = credentials_header(credentials)
    if authorization is not None:
        headers['Authorization'] = authorization
    request = Request(url, data=data, headers=headers)
    try:
        # The existing Local service is the only target; do not route session
        # tokens through environment-configured network proxies.
        with build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=15) as response:
            payload = response.read(8 * 1024 * 1024 + 1)
            if len(payload) > 8 * 1024 * 1024:
                raise IntakeError('Local service response exceeds the bounded intake limit')
            result = json.loads(payload)
            if not isinstance(result, dict):
                raise IntakeError('Unexpected Local service response')
            return result
    except HTTPError as exc:
        # Do not retry a mutation automatically: a disconnected response could
        # follow a successful submission. --submit inspects recorded runs first.
        try:
            detail = json.loads(exc.read(32768)).get('error', 'Request rejected')
        except (ValueError, AttributeError):
            detail = 'Request rejected'
        raise IntakeError(f'Local intake returned HTTP {exc.code}: {detail}') from None
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        if isinstance(exc, IntakeError):
            raise
        raise IntakeError('Cannot confirm Local intake. Start/check PeelSight with the same workspace; '
                          'preserved captures can be submitted with --submit SOURCE_ID.') from None


def _credentials(workspace, credentials):
    if credentials is not None:
        return credentials
    path = Path(workspace) / CREDENTIALS_FILE
    return load_credentials(path) if path.exists() else None


def check_service(workspace, server, *, credentials=None):
    base = _base_url(server)
    bootstrap = _request(base + '/api/bootstrap', credentials=_credentials(workspace, credentials))
    expected = hashlib.sha256(str(Path(workspace).resolve()).encode()).hexdigest()
    if bootstrap.get('workspace_reference') != expected:
        raise IntakeError('PeelSight is using a different workspace, or needs the updated intake server')
    if not isinstance(bootstrap.get('token'), str) or not bootstrap['token']:
        raise IntakeError('PeelSight did not provide a Local submission token')
    return base, bootstrap


def submit_source(workspace, source_id, *, server='http://127.0.0.1:8766', ai_mode='mock', credentials=None):
    """Validate preserved source then submit/reuse its current recorded run.

    This function never constructs another DemoService against an active workspace.
    There is one existing server/worker and the usual review/report routes.
    """
    if not isinstance(source_id, str) or re.fullmatch('[0-9a-f]{32}', source_id) is None:
        raise IntakeError('Source ID must be the 32-character identifier printed after capture')
    if ai_mode not in ('mock', 'unavailable'):
        raise IntakeError('Choose deterministic evidence analysis or unavailable provider')
    source = Path(workspace).resolve() / 'captures' / source_id
    manifest_hash = file_sha256(source / 'manifest.json')
    manifest = validate_source(source)
    if file_sha256(source / 'manifest.json') != manifest_hash:
        raise IntakeError('Source manifest changed during intake validation')
    credentials = _credentials(workspace, credentials)
    base, bootstrap = check_service(workspace, server, credentials=credentials)
    capture_id = 'capture:' + source_id
    matching = [job for job in bootstrap.get('runs', []) if job.get('capture') == capture_id]
    for recorded in matching:
        provenance = recorded.get('source_provenance', {})
        if provenance.get('manifest') != manifest or provenance.get('manifest_sha256') != manifest_hash:
            raise IntakeError('Source identity has changed since recorded intake; acquire a new source identity')
    # Recover safely after an uncertain POST response. Failed/interrupted runs
    # are retained; an explicit --submit permits a fresh analysis of that source.
    existing = next((job for job in matching if job.get('status') in ('running', 'ready')
                     and job.get('ai_mode', 'mock') == ai_mode), None)
    job = existing or _request(base + '/api/runs', body={'capture_id': capture_id, 'ai_mode': ai_mode},
                               token=bootstrap['token'], credentials=credentials)
    provenance = job.get('source_provenance', {})
    if provenance.get('manifest') != manifest or provenance.get('manifest_sha256') != manifest_hash:
        raise IntakeError('The receiving run does not match the verified capture provenance; inspect intake before retrying')
    return dict(source_id=source_id, capture_id=manifest['capture_id'],
                capture_sha256=manifest['sha256'], run_id=job['run_id'], status=job['status'],
                reused_existing_run=existing is not None,
                dashboard_url=base + '/#page=overview&run=' + job['run_id'],
                ml_status='pcap_unvalidated', inference_attempted=False)


def monitoring_bootstrap(workspace, server, *, credentials):
    """Verify that the existing same-workspace session can submit analysis."""
    _, bootstrap = check_service(workspace, server, credentials=credentials)
    account = bootstrap.get('user')
    if (not isinstance(account, dict) or account.get('username') != credentials['username']
            or account.get('role') not in ('admin', 'analyst')):
        raise IntakeError('Monitoring requires an authenticated write-capable account')
    return bootstrap


def monitoring_run_status(server, run_id, *, credentials):
    """Read a previously admitted run through the authenticated status route."""
    if not isinstance(run_id, str) or re.fullmatch('[0-9a-f]{32}', run_id) is None:
        raise IntakeError('Invalid monitoring run identity')
    return _request(_base_url(server) + '/api/runs/' + run_id + '/status',
                    credentials=credentials)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=Path('/tmp/peelsight-workspace'))
    parser.add_argument('--server', default='http://127.0.0.1:8766', help='Running Local PeelSight URL')
    parser.add_argument('--interface', help='Authorized tcpdump interface, e.g. en0, eth0, lo0 or lo')
    parser.add_argument('--duration', type=float, default=15, help='Capture seconds (bounded; default 15)')
    parser.add_argument('--packet-limit', type=int, default=100000)
    parser.add_argument('--byte-limit', type=int, default=16 * 1024 * 1024)
    parser.add_argument('--filter', default='tcp port 21', dest='bpf_filter', help='Explicit authorized BPF scope')
    parser.add_argument('--tcpdump', default='tcpdump', help='tcpdump executable')
    parser.add_argument('--submit', metavar='SOURCE_ID', help='Submit an already completed source without recapture')
    parser.add_argument('--ai-mode', choices=('mock', 'unavailable'), default='mock')
    parser.add_argument('--credentials-file', type=Path, help='Private JSON username/password file; defaults to generated local operator credentials')
    args = parser.parse_args(argv)
    if bool(args.submit) == bool(args.interface):
        parser.error('Choose --interface for a new capture, or --submit SOURCE_ID for a completed capture')
    source_id = args.submit
    previous_term = None
    try:
        # Fail before capture if the receiving application is absent/misconfigured.
        credentials = load_credentials(args.credentials_file) if args.credentials_file else None
        _, bootstrap = check_service(args.workspace, args.server, credentials=credentials)
        if bootstrap.get('user', {}).get('role') not in ('admin', 'analyst'):
            raise IntakeError('Capture intake requires an analyst or administrator account')
        if source_id is None:
            def interrupted(signum, frame):
                raise KeyboardInterrupt
            def ready(directory):
                print(f'Capture ready on {args.interface}; source {directory.name}. '
                      'Generate only the authorized scoped traffic now.', file=sys.stderr, flush=True)
            previous_term = signal.signal(signal.SIGTERM, interrupted)
            directory, manifest = run_capture(args.workspace, interface=args.interface, duration=args.duration,
                packet_limit=args.packet_limit, byte_limit=args.byte_limit,
                bpf_filter=args.bpf_filter, tcpdump=args.tcpdump, ready_callback=ready,
                owner=bootstrap['user']['username'])
            source_id = manifest['source_id']
        result = submit_source(args.workspace, source_id, server=args.server, ai_mode=args.ai_mode, credentials=credentials)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (CaptureError, IntakeError, OSError, ValueError) as exc:
        error = dict(status='failed', error=str(exc), source_id=source_id,
                     ml_status='pcap_unvalidated', inference_attempted=False)
        directory = getattr(exc, 'directory', None)
        if directory is not None:
            error['preserved_source_directory'] = str(directory)
        if source_id:
            error['retry'] = 'Use --submit ' + source_id + ' after checking the running Local service'
        print(json.dumps(error, indent=2, allow_nan=False), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(json.dumps(dict(status='interrupted', source_id=source_id,
                              error='Capture/intake interrupted; inspect preserved artifacts before resubmitting.')),
              file=sys.stderr)
        return 130
    finally:
        if previous_term is not None:
            signal.signal(signal.SIGTERM, previous_term)


if __name__ == '__main__':
    raise SystemExit(main())
