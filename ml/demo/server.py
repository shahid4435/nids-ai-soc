"""Loopback-only HTTP adapter and bundled, dependency-free dashboard.

Start: python -m ml.peelsight.server --workspace /tmp/peelsight-workspace --port 8766
"""

import argparse
from collections import deque
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import secrets
import signal
import socket
import threading
import time
from urllib.parse import parse_qs, urlsplit

from .service import DemoService, Conflict, MonitoringRequest, UploadRequest, public_run
from ml.peelsight.capture import MAX_BYTES
from ml.peelsight.access import Accounts, credentials_header, load_credentials
from ml.peelsight.storage import StorageLimit
from ml.peelsight.operator_log import event

STATIC = Path(__file__).with_name('static')
ASSETS = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'),
          '/style.css': ('style.css', 'text/css'), '/theme.js': ('theme.js', 'text/javascript')}
RATE_WINDOW_SECONDS = 60
UPLOAD_PATH = '/api/pcap/uploads'


class DemoHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, port, service, *, users_file=None, max_connections=16,
                 input_timeout=10, operation_timeout=15, rate_limit=300,
                 max_response_bytes=32 * 1024**2, web_auth_session=None):
        self.service = service
        self.auth = Accounts(service.directory, users_file)
        from ml.peelsight.browser_auth import BrowserAuth
        self.browser_auth = BrowserAuth(self.auth, service, web_auth_session)
        self.token = secrets.token_urlsafe(32)  # Compatibility for trusted local test clients.
        if users_file is None and self.auth.local_credentials.exists():
            principal = self.auth.authenticate(credentials_header(load_credentials(self.auth.local_credentials)))
            if principal is not None:
                self.token = self.auth.csrf(principal)
        if (type(max_connections) is not int or not 1 <= max_connections <= 32
                or any(type(v) not in (int, float) or not math.isfinite(v) or v <= 0
                       for v in (input_timeout, operation_timeout))
                or type(rate_limit) is not int or rate_limit < 1
                or type(max_response_bytes) is not int or max_response_bytes < 1024):
            raise ValueError('Invalid finite HTTP resource bounds')
        self.max_connections = max_connections
        self.slots = threading.BoundedSemaphore(max_connections)
        self.input_timeout, self.operation_timeout = input_timeout, operation_timeout
        self.max_response_bytes, self.rate_limit = max_response_bytes, rate_limit
        self.rates, self.rate_lock = {}, threading.Lock()
        super().__init__(('127.0.0.1', port), Handler)

    def monitoring_receiver_ready(self, controller, *, requests_required=2):
        # Check the receiver's own account locally without nested HTTP or
        # charging browser polls for rejected receiver credentials.
        host, port = self.server_address
        if (self.max_connections < 2
                or controller.workspace != self.service.directory
                or getattr(controller, 'server', None) != f'http://{host}:{port}'):
            return False
        principal = self.auth.authenticate(credentials_header(getattr(controller, 'credentials', None)))
        return (principal is not None and principal.username == controller.owner
                and principal.role in ('analyst', 'admin')
                and self.monitoring_rate_available(principal.username, requests_required))

    def monitoring_rate_available(self, username, requests_required):
        # This is a snapshot. The bootstrap request still uses normal HTTP
        # connection admission and charges the usual account rate counter.
        with self.rate_lock:
            cutoff = time.monotonic() - RATE_WINDOW_SECONDS
            queue = self.rates.get(('user', username), ())
            used = sum(timestamp > cutoff for timestamp in queue)
            return used + requests_required <= self.rate_limit

    def limited(self, key, limit, *, consume=True):
        with self.rate_lock:
            now = time.monotonic()
            if key not in self.rates and len(self.rates) >= 128:
                return True
            queue = self.rates.setdefault(key, deque())
            while queue and queue[0] <= now - RATE_WINDOW_SECONDS:
                queue.popleft()
            if len(queue) >= limit:
                return True
            if consume:
                queue.append(now)
            return False

    def server_close(self):
        super().server_close()
        if hasattr(self,'browser_auth'):
            self.browser_auth.close()

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(.25)
                body = b'{"error":"Connection capacity reached; retry later"}'
                request.sendall((f'HTTP/1.0 503 Service Unavailable\r\nConnection: close\r\n'
                                 f'Content-Length: {len(body)}\r\nContent-Type: application/json\r\n'
                                 'Cache-Control: no-store\r\nRetry-After: 1\r\n\r\n').encode() + body)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            request.settimeout(self.input_timeout)
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, *args):
        try:
            super().process_request_thread(*args)
        finally:
            self.slots.release()


class LoginRequired(PermissionError):
    pass


class CsrfRejected(PermissionError):
    pass


class RequestBusy(ValueError):
    pass


class RateLimited(ValueError):
    pass


class Handler(BaseHTTPRequestHandler):
    server_version = 'PeelSight/1'

    def log_request(self, code='-', size='-'):
        # Never log the target/query, credentials, reviewer text or raw evidence.
        event('http_response', status=code,
              method=self.command if self.command in ('GET', 'POST') else 'OTHER')

    def log_error(self, format, *args):
        event('http_protocol_error', status='failed')

    def setup(self):
        super().setup()
        self._input_timer = threading.Timer(self.server.input_timeout, self._abort_input)
        self._input_timer.daemon = True
        self._input_timer.start()

    def _abort_input(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _finish_input(self):
        self._input_timer.cancel()

    def finish(self):
        self._finish_input()
        super().finish()

    def _send(self, status, data, kind='application/json', *, filename=None, challenge=True, cookie=None):
        self._finish_input()
        body = (json.dumps(data, allow_nan=False).encode() if kind == 'application/json'
                and not isinstance(data, bytes) else data)
        if len(body) > self.server.max_response_bytes:
            status, kind, filename = 503, 'application/json', None
            body = b'{"error":"Response exceeds the configured resource limit; evidence was preserved"}'
        self.send_response(status)
        self.send_header('Content-Type', kind + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header('Referrer-Policy', 'no-referrer')
        if status == 401 and challenge:
            self.send_header('WWW-Authenticate', 'Basic realm="PeelSight", charset="UTF-8"')
        if cookie:
            self.send_header('Set-Cookie', cookie)
        if status in (429, 503):
            self.send_header('Retry-After', '60' if status == 429 else '1')
        if filename:
            self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        try:
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def _local(self):
        if sum(len(k) + len(v) + 4 for k, v in self.headers.raw_items()) > 16384:
            raise ValueError('Request headers exceed 16 KiB')
        if self.headers.get('Transfer-Encoding') is not None:
            raise ValueError('Transfer-Encoding is unsupported; send one explicit Content-Length')
        port = self.server.server_port
        allowed = (f'127.0.0.1:{port}', f'localhost:{port}')
        if self.headers.get('Host') not in allowed:
            raise PermissionError('Use the local dashboard address printed at startup')
        origin = self.headers.get('Origin')
        if origin is not None and origin not in tuple('http://' + h for h in allowed):
            raise PermissionError('Cross-origin access is disabled')

    def _csrf(self):
        current = self.headers.get('X-PeelSight-Token')
        legacy = self.headers.get('X-Demo-Token')
        if current is not None and legacy is not None and current != legacy:
            raise CsrfRejected('Conflicting session tokens; refresh the workspace')
        if not secrets.compare_digest(current if current is not None else legacy or '', self.server.auth.csrf(self.principal)):
            raise CsrfRejected('Refresh the dashboard session before submitting')

    def _json(self, *, strict=False):
        self._csrf()
        if self.headers.get_content_type() != 'application/json':
            raise ValueError('Expected application/json')
        if len(self.headers.get_all('Content-Length', [])) != 1:
            raise ValueError('Exactly one Content-Length is required')
        try:
            size = int(self.headers.get('Content-Length', '0'))
        except ValueError as exc:
            raise ValueError('Invalid request length') from exc
        if not 0 < size <= 32768:
            raise ValueError('JSON request must be between 1 and 32768 bytes')
        def invalid(value):
            raise ValueError('Non-finite JSON value')
        payload = self.rfile.read(size)
        self._finish_input()
        if len(payload) != size:
            raise ValueError('Incomplete request body')
        def pairs(items):
            result = dict(items)
            if strict and len(result) != len(items):
                raise ValueError('Duplicate JSON field')
            return result
        value = json.loads(payload, parse_constant=invalid, object_pairs_hook=pairs)
        if not isinstance(value, dict):
            raise ValueError('Expected a JSON object')
        return value

    def _upload(self, method, url, service):
        if method != 'POST':
            raise UploadRequest(405, 'method_not_allowed', 'Use POST to upload a PCAP.')
        if url.query or url.fragment or url.scheme or url.netloc:
            raise UploadRequest(400, 'invalid_request', 'The upload route accepts no query.')
        self.principal.require_write()
        self._csrf()
        if (len(self.headers.get_all('Content-Type', [])) != 1
                or self.headers.get_content_type() != 'application/octet-stream'
                or self.headers.get('Content-Encoding') is not None):
            raise UploadRequest(415, 'unsupported_media_type', 'Send raw PCAP bytes as application/octet-stream.')
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
            raise UploadRequest(400, 'invalid_request', 'Send one explicit decimal Content-Length.')
        digits = lengths[0].lstrip('0') or '0'
        if len(digits) > len(str(MAX_BYTES)) or int(digits) > MAX_BYTES:
            raise UploadRequest(413, 'upload_too_large', 'The upload exceeds the 16 MiB limit.')
        result = self._call(service.upload_pcap, self.rfile, int(digits), finish_input=self._finish_input)
        return self._send(201, result)

    def _authenticate(self):
        key = ('login', self.client_address[0])
        if self.server.limited(key, 30, consume=False):
            raise RateLimited('Too many failed authentication attempts; retry later')
        if len(self.headers.get_all('Authorization', [])) > 1:
            raise LoginRequired('Authentication required')
        header = self.headers.get('Authorization')
        principal = (self.server.auth.authenticate(header) if header is not None
                     else self.server.browser_auth.authenticate(self.headers.get('Cookie')))
        if principal is None:
            self.server.limited(key, 30)
            raise LoginRequired('Authentication required')
        if self.server.limited(('user', principal.username), self.server.rate_limit):
            raise RateLimited('Account request rate exceeded; retry later')
        self.principal = principal

    def _call(self, method, *args, **kwargs):
        if not self.server.service.lock.acquire(timeout=self.server.operation_timeout):
            raise RequestBusy('Workspace is busy; retry after the current operation')
        try:
            return method(*args, **kwargs, principal=self.principal)
        finally:
            self.server.service.lock.release()

    def _monitoring(self, method, url, service):
        if url.query or url.fragment or url.scheme or url.netloc:
            raise MonitoringRequest(400, 'invalid_request', 'Monitoring routes accept no query.')
        path = url.path
        principal = self.principal
        receiver_ready = self.server.monitoring_receiver_ready
        if method == 'GET' and path == '/api/monitoring/interfaces':
            return self._send(200, service.list_interfaces(principal=principal))
        if method == 'GET' and path == '/api/monitoring/status':
            return self._send(200, service.status(principal=principal, receiver_ready=receiver_ready))
        if method == 'POST' and path == '/api/monitoring/sessions':
            body = self._json(strict=True)
            if set(body) != {'interface_id', 'request_id'}:
                raise MonitoringRequest(400, 'invalid_request', 'Expected interface ID and request ID.')
            # This POST has already consumed its account request. Only the
            # receiver bootstrap needs another charge for this Start.
            def bootstrap_ready(controller):
                return receiver_ready(controller, requests_required=1)

            code, payload = service.start(**body, principal=principal, receiver_ready=bootstrap_ready)
            if payload['can_start']:
                # A replay can return a stopped session. Its can_start is
                # prospective, so budget for the next Start and bootstrap.
                payload['can_start'] = self.server.monitoring_rate_available(principal.username, 2)
            return self._send(code, payload)
        prefix, suffix = '/api/monitoring/sessions/', '/stop'
        if method == 'POST' and path.startswith(prefix) and path.endswith(suffix):
            session_id = path[len(prefix):-len(suffix)]
            if len(session_id) != 32 or any(c not in '0123456789abcdef' for c in session_id):
                raise MonitoringRequest(404, 'not_found', 'Monitoring session not found.')
            if self._json(strict=True):
                raise MonitoringRequest(400, 'invalid_request', 'Expected an empty JSON object.')
            return self._send(*service.stop(session_id, principal=principal, receiver_ready=receiver_ready))
        raise MonitoringRequest(404, 'not_found', 'Monitoring route not found.')

    def _dispatch(self, method):
        monitoring = upload = False

        def error(status, message, code):
            body = dict(error=message)
            if monitoring or upload:
                body['code'] = code
            self._send(status, body)

        try:
            url = urlsplit(self.path)
            monitoring = url.path.startswith('/api/monitoring/')
            upload = url.path == UPLOAD_PATH
            self._local()
            if method == 'GET' and url.path in ('/signin','/signin.js','/signin.css'):
                requested = parse_qs(url.query).get('session',[None])[0]
                capture = self.server.browser_auth.capture
                if requested and (capture is None or requested != capture.directory.name):
                    raise Conflict('This sign-in address belongs to an older session; use the current launcher window.')
                name = {'/signin':'signin.html','/signin.js':'signin.js','/signin.css':'signin.css'}[url.path]
                body = (STATIC / name).read_bytes()
                kind = 'text/javascript' if name.endswith('.js') else 'text/css' if name.endswith('.css') else 'text/html'
                if name.endswith('.html'):
                    body = body.replace(b'LOGIN_CSRF', self.server.browser_auth.csrf.encode())
                return self._send(200, body, kind)
            if method == 'POST' and url.path == '/api/auth/login':
                return self._browser_login()
            self._authenticate()
            if method == 'GET':
                if self.headers.get('Content-Length') not in (None, '0') or (
                        monitoring and len(self.headers.get_all('Content-Length', [])) > 1):
                    raise ValueError('GET request bodies are unsupported')
                self._finish_input()
            service = self.server.service
            if upload:
                return self._upload(method, url, service)
            if monitoring:
                return self._monitoring(method, url, service.monitoring)
            if method == 'GET' and url.path in ASSETS:
                name, kind = ASSETS[url.path]
                return self._send(200, (STATIC / name).read_bytes(), kind)
            if method == 'GET' and url.path == '/api/bootstrap':
                return self._send(200, dict(token=self.server.auth.csrf(self.principal),
                    user=dict(username=self.principal.username, role=self.principal.role),
                    captures=self._call(service.catalog), runs=public_run(self._call(service.list_runs)),
                    workspace_reference=hashlib.sha256(str(service.directory).encode()).hexdigest()))
            if url.path == '/api/runs' and method == 'POST':
                data = self._json()
                if set(data) - {'capture_id', 'ai_mode'}:
                    raise ValueError('Unknown analysis option')
                return self._send(202, self._call(service.start, **data))
            pieces = url.path.strip('/').split('/')
            if len(pieces) not in (3, 4) or pieces[:2] != ['api', 'runs']:
                raise KeyError('Unknown route')
            identity = pieces[2]
            action = pieces[3] if len(pieces) == 4 else 'view'
            query = parse_qs(url.query, keep_blank_values=True)
            if set(query) - {'incident_id', 'format'} or any(len(values) != 1 for values in query.values()):
                raise ValueError('Unknown or repeated query option')
            incident_id = query.get('incident_id', [None])[0]
            if incident_id is not None and (not incident_id or len(incident_id) > 100):
                raise ValueError('Invalid incident reference')
            if method == 'GET':
                if action == 'status':
                    job = self._call(service.status, identity)
                    service.monitoring.observe_run_status(job, principal=self.principal)
                    return self._send(200, public_run(job))
                if action == 'view':
                    return self._send(200, self._call(service.view, identity, incident_id=incident_id))
                if action == 'report':
                    format = query.get('format', ['json'])[0]
                    text = self._call(service.export, identity, format, incident_id=incident_id)
                    kind = 'application/json' if format == 'json' else 'text/markdown'
                    suffix = 'json' if format == 'json' else 'md'
                    return self._send(200, text.encode(), kind, filename='incident-report.' + suffix)
            if method == 'POST':
                data = self._json()
                if action == 'review':
                    fields = {'decision', 'reviewer', 'rationale', 'expected_target_sha256', 'mapping_id', 'expected_latest_review_id'}
                    if set(data) != fields:
                        raise ValueError('Incomplete or unknown review fields')
                    return self._send(201, self._call(service.review, identity, incident_id=incident_id, **data))
                if action == 'report':
                    if data:
                        raise ValueError('Report generation takes no options')
                    return self._send(200, public_run(self._call(service.report, identity, incident_id=incident_id)))
            raise KeyError('Unknown route')
        except (TimeoutError, ConnectionResetError, BrokenPipeError):
            error(408, 'Request input timed out or disconnected; no partial input was accepted', 'incomplete_request')
        except (MonitoringRequest, UploadRequest) as exc:
            error(exc.status, str(exc), exc.code)
        except LoginRequired as exc:
            error(401, str(exc), 'authentication_required')
        except RateLimited as exc:
            error(429, str(exc), 'rate_limited')
        except RequestBusy as exc:
            error(503, str(exc), 'workspace_busy')
        except StorageLimit as exc:
            error(507, str(exc), 'storage_pressure')
        except CsrfRejected as exc:
            error(403, str(exc), 'csrf_invalid')
        except PermissionError as exc:
            error(403, str(exc), 'forbidden')
        except KeyError:
            self._send(404, dict(error='Unknown analysis or route'))
        except Conflict as exc:
            self._send(409, dict(error=str(exc)))
        except (ValueError, TypeError, UnicodeError) as exc:
            if upload:
                error(400, 'Invalid upload request.', 'invalid_request')
            else:
                error(400, 'Invalid monitoring request.' if monitoring else str(exc), 'invalid_request')
        except Exception as exc:
            event('request_storage_or_validation_failed', status='failed', error_type=type(exc).__name__)
            error(500, 'Source validation or local storage failed. Preserved artifacts were not repaired; inspect the workspace.', 'storage_failed')

    def do_GET(self):
        self._dispatch('GET')

    def do_POST(self):
        self._dispatch('POST')

    def _browser_login(self):
        key=('login',self.client_address[0])
        if self.server.limited(key,30,consume=False):
            raise RateLimited('Too many failed authentication attempts; retry later')
        if not secrets.compare_digest(self.headers.get('X-PeelSight-Login',''), self.server.browser_auth.csrf):
            raise PermissionError('Reload the sign-in page before submitting')
        if self.headers.get_content_type() != 'application/json':
            raise ValueError('Expected application/json')
        lengths=self.headers.get_all('Content-Length',[])
        if len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=8192:
            raise ValueError('Invalid sign-in request length')
        raw=self.rfile.read(int(lengths[0]))
        self._finish_input()
        if len(raw)!=int(lengths[0]):
            raise ValueError('Incomplete sign-in request')
        data=json.loads(raw)
        if not isinstance(data,dict) or set(data)!={'username','password'}:
            raise ValueError('Invalid sign-in request')
        def permit(principal):
            if self.server.limited(('user',principal.username),self.server.rate_limit):
                raise RateLimited('Account request rate exceeded; retry later')
        result=self.server.browser_auth.login(data['username'],data['password'],
                    self.client_address,self.server.server_port,self.headers.get('Cookie'),permit=permit)
        if result is None:
            self.server.limited(key,30)
            return self._send(401,dict(error='Sign-in failed. Check your username and password.'),challenge=False)
        return self._send(200,dict(redirect=result['redirect']),cookie=result['cookie'])


def main(argv=None):
    parser = argparse.ArgumentParser(prog='peelsight', description='PeelSight — network detection and investigation in Local mode.')
    parser.add_argument('--workspace', type=Path, default=Path('/tmp/peelsight-workspace'),
                        help='Evidence workspace (default: /tmp/peelsight-workspace)')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--users-file', type=Path, help='Private hashed account configuration; defaults to workspace-managed accounts')
    parser.add_argument('--web-auth-session', help='Capture bounded server authentication events for this local session')
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error('Port must be between 1 and 65535')
    try:
        service = DemoService(args.workspace)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    try:
        try:
            options = {'users_file': args.users_file} if args.users_file else {}
            if args.web_auth_session:
                options['web_auth_session'] = args.web_auth_session
            server = DemoHTTPServer(args.port, service, **options)
            service.budget.check()
        except (OSError, ValueError) as exc:
            if 'server' in locals():
                server.server_close()
            event('startup_failed', status='failed', error_type=type(exc).__name__)
            parser.error(f'Startup refused: {exc}. Check the private account/storage configuration and whether the loopback port is already in use.')
        print(f'PeelSight: http://127.0.0.1:{server.server_port}', flush=True)
        print(f'Mode: Local · workspace: {service.directory}', flush=True)
        print('Authentication required. Use your configured account; initial local credentials, if generated, '
              'are in the private workspace .peelsight-local-credentials.json file.', flush=True)
        previous_signals = {}
        if threading.current_thread() is threading.main_thread():
            def terminate(signum, frame):
                raise KeyboardInterrupt
            # launchd/noninteractive parents may inherit SIGINT as ignored.
            # Explicitly handle both stop signals, then restore their disposition.
            for stop_signal in (signal.SIGTERM, signal.SIGINT):
                previous_signals[stop_signal] = signal.signal(stop_signal, terminate)
        event('server_started', status='ready', port=server.server_port)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print('\nPeelSight is stopping after active analysis finishes.', flush=True)
        finally:
            for stop_signal, previous in previous_signals.items():
                signal.signal(stop_signal, previous)
            server.server_close()
    finally:
        service.close()
        event('server_stopped', status='complete')


if __name__ == '__main__':
    main()
