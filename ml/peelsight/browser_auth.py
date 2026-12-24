"""Browser sign-in using the existing account verifier and revocable sessions.

HTTP Basic clients remain supported. No plaintext password is retained in a
browser session, cookie, journal or server session table.
"""

import hashlib
from http.cookies import SimpleCookie, CookieError
import json
import secrets
import threading
import time

from .access import credentials_header, Principal
from .web_auth_evidence import AuthenticationCapture

COOKIE = 'peelsight_session'


class BrowserAuth:
    def __init__(self, accounts, service, session_id=None):
        self.accounts, self.service = accounts, service
        self.csrf = secrets.token_urlsafe(32)
        self.lock = threading.RLock()
        self.sessions = {}
        self.reservation = service.budget.reserve(amount=1024*1024+65536,resource='captures') if session_id else None
        try:
            self.capture = AuthenticationCapture(service.directory, session_id) if session_id else None
        except BaseException:
            if self.reservation:
                self.reservation.close()
            raise

    def token(self, cookies):
        try:
            cookie = SimpleCookie()
            cookie.load(cookies or '')
            token = cookie[COOKIE].value if COOKIE in cookie else ''
            return hashlib.sha256(token.encode()).hexdigest() if len(token) <= 256 else ''
        except (ValueError, KeyError, CookieError):
            return ''

    def authenticate(self, cookies):
        with self.lock:
            key = self.token(cookies)
            row = self.sessions.get(key)
            if row is None:
                return None
            principal, expires = row
            users = self.accounts._read()
            current = users.get(principal.username)
            fingerprint = hashlib.sha256(json.dumps(current,sort_keys=True).encode()).hexdigest()
            if (time.monotonic() >= expires or not current or not current['enabled']
                    or fingerprint != principal.fingerprint):
                self.sessions.pop(key,None)
                return None
            return principal

    def login(self, name, password, peer, port, cookies=None, permit=None):
        principal = self.accounts.authenticate(credentials_header(dict(username=name,password=password)))
        with self.lock:
            if principal is not None and permit is not None:
                permit(principal)
            if self.capture:
                # Browser preparation/idle time must not consume the collection
                # window before the first real account-verification result.
                if self.capture.count == 0 and not self.capture.sealed:
                    self.capture.started=time.monotonic()
                self.capture.observe(name,principal is not None,peer,port)
            if principal is None:
                return None
            redirect = '/#page=overview'
            if self.capture and principal.role in ('admin','analyst'):
                self.capture.seal(principal.username)
                if self.reservation:
                    self.reservation.close()
                    self.reservation=None
                redirect='/#page=overview'
            token=secrets.token_urlsafe(32)
            key=hashlib.sha256(token.encode()).hexdigest()
            self.sessions.pop(self.token(cookies),None)
            self.sessions={k:v for k,v in self.sessions.items() if v[1]>time.monotonic()}
            if len(self.sessions)>=64:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[key]=(principal,time.monotonic()+900)
            return dict(redirect=redirect,cookie=f'{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900')

    def close(self):
        with self.lock:
            if self.capture:
                self.capture.sealed=True
            if self.reservation:
                self.reservation.close()
                self.reservation=None
            self.sessions.clear()
