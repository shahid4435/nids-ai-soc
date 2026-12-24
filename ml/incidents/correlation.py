"""Source-specific dispatch; original FTP v1 implementation retained byte-for-byte."""

from . import _ftp_correlation_v1 as _legacy
globals().update({name: value for name, value in vars(_legacy).items() if not name.startswith("__")})

def correlate(bundle):
    if bundle.get("pipeline_version") == "web-auth-evidence-v1":
        from ml.peelsight.web_auth_evidence import correlate_web
        return correlate_web(bundle)
    return _legacy.correlate(bundle)

def _sessions(event, by_id):
    if event.get("event_type") == "web_auth_session":
        return {event["event_id"]}
    if event.get("protocol") == "HTTP":
        result = set()
        for ref in event["evidence_refs"]:
            if ref in by_id:
                result.update(_sessions(by_id[ref], by_id))
        return result
    return _legacy._sessions(event, by_id)
