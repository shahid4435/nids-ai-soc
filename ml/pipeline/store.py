"""Source-specific dispatch; original FTP v1 implementation retained byte-for-byte."""

from . import _ftp_store_v1 as _legacy
globals().update({name: value for name, value in vars(_legacy).items() if not name.startswith("__")})

class DirectoryStore(_legacy.DirectoryStore):
    def __new__(cls, directory):
        from ml.peelsight.web_auth_evidence import is_web_store, WebAuthStore
        if cls is DirectoryStore and is_web_store(directory):
            return WebAuthStore(directory)
        return super().__new__(cls)
