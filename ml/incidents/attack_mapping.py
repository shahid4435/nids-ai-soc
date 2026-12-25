"""Source-specific dispatch; original FTP v1 implementation retained byte-for-byte."""

from . import _ftp_attack_mapping_v1 as _legacy
globals().update({name: value for name, value in vars(_legacy).items() if not name.startswith("__")})

class AttackMapper(_legacy.AttackMapper):
    def __new__(cls, repository):
        from ml.peelsight.web_auth_evidence import is_web_repository
        if cls is AttackMapper and is_web_repository(repository):
            from ml.peelsight import web_auth_adapters
            return web_auth_adapters.AttackMapper(repository)
        return super().__new__(cls)
