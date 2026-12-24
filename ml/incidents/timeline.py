"""Source-specific dispatch; original FTP v1 implementation retained byte-for-byte."""

from . import _ftp_timeline_v1 as _legacy
globals().update({name: value for name, value in vars(_legacy).items() if not name.startswith("__")})

class TimelineGenerator(_legacy.TimelineGenerator):
    def __new__(cls, repository):
        from ml.peelsight.web_auth_evidence import is_web_repository
        if cls is TimelineGenerator and is_web_repository(repository):
            from ml.peelsight import web_auth_adapters
            return web_auth_adapters.TimelineGenerator(repository)
        return super().__new__(cls)
