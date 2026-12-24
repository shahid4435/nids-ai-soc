"""Source-specific dispatch; original FTP v1 implementation retained byte-for-byte."""

from . import _ftp_analysis_v1 as _legacy
globals().update({name: value for name, value in vars(_legacy).items() if not name.startswith("__")})

class AnalysisEngine(_legacy.AnalysisEngine):
    def __new__(cls, repository):
        from ml.peelsight.web_auth_evidence import is_web_repository
        if cls is AnalysisEngine and is_web_repository(repository):
            from ml.peelsight import web_auth_adapters
            return web_auth_adapters.AnalysisEngine(repository)
        return super().__new__(cls)

def validate_citations(analysis, context):
    if context.get("source_kind") == "web_auth":
        from ml.peelsight.web_auth_adapters import validate_citations as validate_web
        return validate_web(analysis, context)
    return _legacy.validate_citations(analysis, context)
