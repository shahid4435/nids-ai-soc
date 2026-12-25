"""Single-writer local demo orchestration; security semantics live in ml.incidents.

Run metadata is navigation/progress only. Evidence and derived artifacts are
always loaded through their existing validators, never trusted from UI metadata.
"""

from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import re
import threading
import uuid
from datetime import datetime

from ml.pipeline.offline import ROOT, run as evidence_run
from ml.pipeline.store import DirectoryStore, file_sha256
from ml.pipeline.persistence import WorkspaceLock, atomic_write, sync_directory, private_directory
from ml.peelsight.access import source_owner, username
from ml.peelsight.storage import WorkspaceBudget
from ml.peelsight.operator_log import event
from ml.incidents.repository import IncidentRepository, now
from ml.incidents.investigation import Investigator
from ml.incidents.ai_analysis import MockProvider
from ml.incidents.reporting import IncidentReporter
from ml.integration.offline_soc import audit_chain as ftp_audit_chain


def public_run(value):
    """Project run data without local paths, including nested evidence and report audits."""
    if isinstance(value, dict):
        return {key: public_run(item) for key, item in value.items()
                if key not in ('original_path', 'report_paths', 'stored_capture_path',
                               'stored_capture_reference')}
    if isinstance(value, (list, tuple)):
        return [public_run(item) for item in value]
    return value


def _network_download(repo, model, format):
    """Project a verified private snapshot without changing its source identity."""
    notice = ('Path-redacted presentation. The report ID and digests refer to the '
              'private source report and its artifacts, not this download.')
    presentation = public_run(model)
    presentation['download_notice'] = notice
    payload = json.dumps(presentation, indent=2, allow_nan=False)
    if format == 'json':
        return payload + '\n'

    # The reporter validates the full model. Keep its escaped narrative, then
    # replace the private appendix in full. Fail closed if its layout changes.
    markdown = IncidentReporter(repo).markdown(model)
    body, marker, _ = markdown.partition('\n## Validated JSON appendix\n')
    if not marker:
        raise ValueError('Missing report appendix')
    body = body.replace('validated JSON appendix', 'path-redacted JSON appendix')
    fence = '`' * max(3, 1 + max((len(r) for r in re.findall(r'`+', payload)), default=0))
    return f'{notice}\n\n{body}\n## Path-redacted JSON appendix\n\n{fence}json\n{payload}\n{fence}\n'


def audit_chain(root, *args, **kwargs):
    from ml.peelsight.web_auth_evidence import is_web_store
    if is_web_store(Path(root) / 'evidence'):
        from ml.peelsight.web_auth_adapters import audit_chain as web_audit_chain
        return web_audit_chain(root, *args, **kwargs)
    return ftp_audit_chain(root, *args, **kwargs)

SCHEMA = 'nids-demo-workspace-v1'
FIXTURE = ROOT / 'data/pcap/bruteforce.pcap'
FIXTURE_SHA256 = 'd06135c0405803a0a6fbf0b595ba6e2b9264a9cbea4f012b6fbb9b6ee596e402'
STAGES = ('capture', 'incidents', 'observables', 'timeline', 'analysis', 'ai', 'attack')


class Conflict(ValueError):
    """An operation needs refreshed context or a completed analysis."""


class DemoService:
    def __init__(self, directory, *, storage_limits=None):
        self.directory = private_directory(directory).resolve()
        self.lock = threading.RLock()
        # Own the workspace before inspecting or changing recovery metadata.
        self._writer = WorkspaceLock(self.directory)
        self._closed = False
        self.active = None
        self._reservations = {}
        try:
            self._recover()
            self.budget = WorkspaceBudget(self.directory, storage_limits)
            self.budget.reset('server')
            self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='offline-soc')
        except BaseException as exc:
            event('workspace_startup_refused', status='failed', error_type=type(exc).__name__)
            self._writer.close()
            raise

    def close(self):
        if self._closed:
            return
        self.executor.shutdown(wait=True)
        with self.lock:
            self._closed = True
            self._writer.close()

    def _ensure_writer(self):
        if self._closed:
            raise Conflict('Workspace writer is closed')

    def _recover(self):
        """Validate committed runs first; never promote partial output to ready.

        Corruption/orphan run directories stop startup with all bytes retained.
        Interrupted jobs keep evidence and become explicitly interrupted. Unfinished
        capture directories remain unavailable in the catalog; a live acquisition
        uses its own lock and is never rewritten by server recovery.
        """
        jobs = []
        for directory in sorted(self.directory.iterdir()):
            if re.fullmatch(r'[0-9a-f]{32}', directory.name) is None:
                continue
            try:
                if directory.is_symlink() or not directory.is_dir():
                    raise ValueError('Run must be a directory')
                job = self._read(directory.name)
                if job['status'] == 'ready':
                    _, repo, incidents, _ = self._context(job['run_id'])
                    for incident in incidents:
                        identity = incident['incident_id']
                        for load in (repo.load_observables, repo.load_timeline, repo.load_analysis,
                                     repo.load_ai_analysis, repo.load_attack_mappings):
                            load(identity)
                        for review in repo.load_reviews(identity):
                            repo.load_response_recommendations(identity, review['review_id'])
                        report = self._project(job, identity)
                        if report['report_id'] is not None:
                            repo.load_report(identity, report['report_id'])
                            exports = directory / 'reports'
                            if len(incidents) > 1:
                                exports /= identity.split(':')[1]
                            reviews = repo.load_reviews(identity)
                            if not reviews or not self._same_report_audit(directory, report['audit'],
                                    audit_chain(directory, identity, report['report_id'],
                                                reviews[-1]['review_id'], report_directory=exports)):
                                raise ValueError('Saved report audit/exports are inconsistent')
                jobs.append(job)
            except Exception as exc:
                raise ValueError(f'Workspace recovery refused run {directory.name}: incomplete or corrupt records; '
                                 'all artifacts preserved for inspection') from exc
        for job in jobs:
            if job['status'] == 'running' and not job['capture'].startswith('auth:'):
                job.update(status='interrupted', error='Server stopped before completion. Start a new analysis; artifacts were preserved.')
                self._write(job)
                event('run_recovered_interrupted', status='interrupted', run_id=job['run_id'])

    @staticmethod
    def _same_report_audit(directory, recorded, current):
        """Permit workspace-prefix relocation only; all audit content still matches.

        Saved paths remain immutable historical references. The current audit
        reads and validates actual run-local exports, never those old paths.
        """
        try:
            paths = recorded['report_paths']
            if set(paths) != set(current['report_paths']):
                return False
            prefixes = set()
            for kind, value in current['report_paths'].items():
                relative = Path(value).relative_to(directory.parent)
                saved = Path(paths[kind])
                if not saved.is_absolute() or '..' in saved.parts or saved.parts[-len(relative.parts):] != relative.parts:
                    return False
                prefixes.add(saved.parents[len(relative.parts)-1])
            normalized = dict(recorded, report_paths=current['report_paths'])
            return len(prefixes) == 1 and normalized == current
        except (KeyError, ValueError, TypeError):
            return False

    def _path(self, run_id):
        if not isinstance(run_id, str) or re.fullmatch(r'[0-9a-f]{32}', run_id) is None:
            raise KeyError('Unknown analysis')
        return self.directory / run_id

    def _read(self, run_id):
        try:
            job = json.loads((self._path(run_id) / 'job.json').read_bytes())
        except FileNotFoundError as exc:
            raise KeyError('Unknown analysis') from exc
        if not isinstance(job, dict) or job['schema_version'] != SCHEMA or job['run_id'] != run_id:
            raise ValueError('Invalid workspace metadata')
        if (job['status'] not in ('running', 'ready', 'failed', 'interrupted')
                or job['ai_mode'] not in ('mock', 'unavailable')
                or not isinstance(job['capture'], str)
                or (job['capture'] != 'ftp-validation' and re.fullmatch(r'(?:capture|auth):[0-9a-f]{32}', job['capture']) is None)
                or not isinstance(job['stages'], list) or job['stages'] != list(STAGES[:len(job['stages'])])
                or not isinstance(job['incident_ids'], list)
                or any(not isinstance(i, str) or re.fullmatch(r'incident:[0-9a-f]{64}', i) is None for i in job['incident_ids'])
                or len(set(job['incident_ids'])) != len(job['incident_ids'])
                or datetime.fromisoformat(job['created_at']).tzinfo is None
                or not isinstance(job.get('reports', {}), dict)
                or (job['report_id'] is not None and not isinstance(job['report_id'], str))
                or (job['audit'] is not None and not isinstance(job['audit'], dict))
                or (job['error'] is not None and not isinstance(job['error'], str))):
            raise ValueError('Invalid workspace metadata fields')
        for identity, record in job.get('reports', {}).items():
            if (identity not in job['incident_ids'] or not isinstance(record, dict)
                    or not isinstance(record.get('report_id'), str) or not isinstance(record.get('audit'), dict)):
                raise ValueError('Invalid workspace report metadata')
        if 'owner' in job:
            username(job['owner'])
        return job

    def _write(self, job):
        self._ensure_writer()
        root = self._path(job['run_id'])
        if (root / 'job.json').exists():
            IncidentRepository(root / 'incidents').require_writable()
        atomic_write(root / 'job.json',
                     (json.dumps(job, indent=2, allow_nan=False) + '\n').encode())

    def catalog(self, *, principal=None):
        captures = [dict(id='ftp-validation', name='FTP authentication · validated capture',
                     description='A small, existing capture with reconstructable FTP sessions and authentication-rule evidence.',
                     available=FIXTURE.is_file(), bytes=FIXTURE.stat().st_size if FIXTURE.is_file() else None,
                     sha256=FIXTURE_SHA256)]
        for directory in sorted((self.directory / 'captures').glob('*')):
            if not directory.is_dir() or re.fullmatch(r'[0-9a-f]{32}', directory.name) is None:
                continue
            if principal is not None and principal.role != 'admin':
                try:
                    if not principal.owns(source_owner(directory)):
                        continue
                except (ValueError, OSError, KeyError, TypeError):
                    continue
            identity = 'capture:' + directory.name
            entry = dict(id=identity, name='Acquired network capture · ' + directory.name[:8],
                         description='A bounded acquired capture; supported FTP evidence is evaluated without ML inference.',
                         available=False, bytes=None, sha256=None, source_id=directory.name)
            try:
                _, provenance = self._source(identity, principal=principal)
                manifest = provenance['manifest']
                entry.update(available=True, bytes=manifest['bytes'], sha256=manifest['sha256'],
                             capture_id=manifest['capture_id'], provenance=provenance)
            except (ValueError, OSError, KeyError, TypeError) as exc:
                # Failed/incomplete acquisition is visible but never admitted as evidence.
                entry['error'] = f'{type(exc).__name__}: {exc}'
            captures.append(entry)
        return captures

    def _source(self, capture_id, *, principal=None):
        if re.fullmatch(r'auth:[0-9a-f]{32}', capture_id):
            from ml.peelsight.web_auth_evidence import validate_source
            directory = self.directory / 'auth-captures' / capture_id.split(':')[1]
            if principal is not None and not principal.owns(source_owner(directory)):
                raise KeyError('Unknown authentication source')
            manifest = validate_source(directory)
            return directory / 'authentication.jsonl', dict(
                manifest=manifest, manifest_sha256=file_sha256(directory / 'manifest.json'))
        if capture_id == 'ftp-validation':
            if not FIXTURE.is_file() or file_sha256(FIXTURE) != FIXTURE_SHA256:
                raise ValueError('The available capture is missing or its digest has changed')
            return FIXTURE, None
        if not isinstance(capture_id, str) or re.fullmatch(r'capture:[0-9a-f]{32}', capture_id) is None:
            raise ValueError('Choose a supported capture and AI presentation mode')
        from ml.peelsight.capture import validate_source
        directory = self.directory / 'captures' / capture_id.split(':')[1]
        if principal is not None and not principal.owns(source_owner(directory)):
            raise KeyError('Unknown capture')
        # Hash before and after validation so a manifest edit cannot race its binding.
        path = directory / 'manifest.json'
        try:
            checksum = file_sha256(path)
            manifest = validate_source(directory)
        except OSError as exc:
            raise ValueError('Acquired capture is incomplete or unavailable') from exc
        if file_sha256(path) != checksum:
            raise ValueError('Acquisition manifest changed during validation')
        if manifest['source_id'] != directory.name:
            raise ValueError('Acquisition source identity mismatch')
        return directory / 'capture.pcap', dict(manifest=manifest, manifest_sha256=checksum)

    def list_runs(self, *, principal=None):
        with self.lock:
            jobs = [self._read(p.parent.name) for p in self.directory.glob('*/job.json')]
            if principal is not None:
                jobs = [job for job in jobs if principal.owns(job.get('owner'))]
            return sorted(jobs, key=lambda j: (j['created_at'], j['run_id']), reverse=True)

    def _authorize_run(self, run_id, principal, *, write=False):
        job = self._read(run_id)
        if principal is not None:
            if not principal.owns(job.get('owner')):
                raise KeyError('Unknown analysis')
            if write:
                principal.require_write()
        if write:
            if job['capture'].startswith('auth:'):
                raise PermissionError('Historical Platform Authentication Audit is read-only')
            IncidentRepository(self._path(run_id) / 'incidents').require_writable()
        return job

    def status(self, run_id, *, principal=None):
        with self.lock:
            return self._authorize_run(run_id, principal)

    def start(self, capture_id='ftp-validation', ai_mode='mock', *, principal=None):
        if principal is not None:
            principal.require_write()
        if isinstance(capture_id, str) and capture_id.startswith('auth:'):
            raise ValueError('Platform authentication records cannot start NIDS analysis')
        if ai_mode not in ('mock', 'unavailable'):
            raise ValueError('Choose a supported capture and AI presentation mode')
        _, provenance = self._source(capture_id, principal=principal)
        with self.lock:
            self._ensure_writer()
            if self.active is not None:
                raise Conflict('An analysis is already running')
            reservation = self.budget.reserve(resource='runs')
            try:
                identity = uuid.uuid4().hex
                self._path(identity).mkdir(exist_ok=False, mode=0o700)
                sync_directory(self.directory)
                job = dict(schema_version=SCHEMA, run_id=identity, created_at=now(), status='running',
                           capture=capture_id, ai_mode=ai_mode, stages=[], incident_ids=[],
                           report_id=None, audit=None, error=None)
                if provenance is not None:
                    job['source_provenance'] = provenance
                if principal is not None:
                    job['owner'] = principal.username
                job['reports'] = {}
                self._write(job)
                self.active = identity
                self._reservations[identity] = reservation
                self.executor.submit(self._process, identity)
                return job
            except BaseException:
                self._reservations.pop(locals().get('identity'), None)
                self.active = None
                reservation.close()
                raise

    def _completed(self, run_id, stage):
        with self.lock:
            self.budget.check()
            job = self._read(run_id)
            job['stages'].append(stage)
            self._write(job)

    def _process(self, run_id):
        try:
            self._process_network(run_id)
        finally:
            with self.lock:
                try:
                    reservation = self._reservations.pop(run_id, None)
                    if reservation is not None:
                        reservation.close()
                finally:
                    if self.active == run_id:
                        self.active = None

    def _process_network(self, run_id):
        root = self._path(run_id)
        started = self._authorize_run(run_id, None, write=True)
        try:
            source, provenance = self._source(started['capture'])
            if provenance != started.get('source_provenance'):
                raise ValueError('Acquisition source changed after analysis was requested')
            if provenance is not None:
                receipt = root / 'source-manifest.json'
                atomic_write(receipt, (source.parent / 'manifest.json').read_bytes(), replace=False, mode=0o444)
                if file_sha256(receipt) != provenance['manifest_sha256']:
                    raise ValueError('Acquisition manifest changed while retaining provenance')
            evidence_run(source, root / 'evidence')
            _, verified = self._source(started['capture'])
            if verified != provenance:
                raise ValueError('Acquisition source changed during evidence processing')
            self._completed(run_id, 'capture')
            repo = IncidentRepository.create(root / 'evidence', root / 'incidents')
            incidents = repo.list_incidents()
            self._completed(run_id, 'incidents')
            for stage, action in (
                ('observables', repo.save_observables), ('timeline', repo.save_timeline),
                ('analysis', repo.save_analysis),
            ):
                for incident in incidents:
                    action(incident['incident_id'])
                self._completed(run_id, stage)
            mode = self.status(run_id)['ai_mode']
            for incident in incidents:
                repo.save_ai_analysis(incident['incident_id'], MockProvider() if mode == 'mock' else None,
                    provider_name='offline-mock' if mode == 'mock' else 'unconfigured',
                    model_name='deterministic-fixture-v1' if mode == 'mock' else 'unspecified')
            self._completed(run_id, 'ai')
            for incident in incidents:
                repo.save_attack_mappings(incident['incident_id'])
            self._completed(run_id, 'attack')
            bundle = DirectoryStore(root / 'evidence').load()
            sync_directory(root / 'incidents')
            _, verified = self._source(started['capture'])
            if verified != provenance:
                raise ValueError('Acquisition source changed during analysis')
            with self.lock:
                job = self._read(run_id)
                job.update(status='ready', incident_ids=[i['incident_id'] for i in incidents],
                           capture_summary=bundle['summary'], ml=bundle['ml'])
                self._write(job)
                event('intake_complete', status='ready', run_id=run_id, count=len(incidents))
        except Exception as exc:
            event('intake_failed', status='failed', run_id=run_id, error_type=type(exc).__name__)
            # Persist failure, never a completion marker for partial artifacts.
            with self.lock:
                job = self._read(run_id)
                job.update(status='failed', error=f'{type(exc).__name__}: {exc}')
                self._write(job)

    def _context(self, run_id, incident_id=None):
        job = self._read(run_id)
        if job['status'] != 'ready':
            raise Conflict('Analysis is not complete')
        repo = IncidentRepository(self._path(run_id) / 'incidents')
        incidents = repo.list_incidents()
        bundle = DirectoryStore(self._path(run_id) / 'evidence').load()
        self._verify_receipt(job, bundle)
        if (job['stages'] != list(STAGES) or job['incident_ids'] != [i['incident_id'] for i in incidents]
                or job.get('ml') != bundle['ml'] or job.get('capture_summary') != bundle['summary']):
            raise ValueError('Run completion metadata does not match verified evidence/incident stages')
        if incident_id is not None and incident_id not in {i['incident_id'] for i in incidents}:
            raise KeyError('Unknown incident for this analysis')
        selected = incident_id if incident_id is not None else (incidents[0]['incident_id'] if incidents else None)
        return job, repo, incidents, selected

    def _verify_receipt(self, job, bundle):
        """Bind navigation provenance to retained receipt and verified raw evidence.

        Completed analysis remains usable if the original acquired source is no
        longer present: its byte-identical receipt and raw PCAP copy are retained.
        These are local integrity checks, not protection from rewriting all files.
        """
        if job['capture'].startswith('auth:') != (bundle.get('source_kind') == 'web_auth'):
            raise ValueError('Run source kind does not match retained evidence')
        provenance = job.get('source_provenance')
        if job['capture'] == 'ftp-validation':
            if provenance is not None or bundle['capture']['sha256'] != FIXTURE_SHA256:
                raise ValueError('Fixture evidence/provenance mismatch')
            return
        if not isinstance(job['capture'], str) or re.fullmatch(r'(?:capture|auth):[0-9a-f]{32}', job['capture']) is None:
            raise ValueError('Invalid acquired source reference')
        if not isinstance(provenance, dict):
            raise ValueError('Acquired evidence requires retained source provenance')
        manifest = provenance['manifest']
        receipt = self._path(job['run_id']) / 'source-manifest.json'
        if (file_sha256(receipt) != provenance['manifest_sha256']
                or json.loads(receipt.read_bytes()) != manifest
                or manifest['source_id'] != job['capture'].split(':')[1]
                or manifest['status'] != 'complete'
                or manifest['capture_id'] != bundle['capture']['capture_id']
                or manifest['sha256'] != bundle['capture']['sha256']
                or manifest['bytes'] != bundle['capture']['size_bytes']):
            raise ValueError('Acquisition receipt/evidence provenance mismatch')

    @staticmethod
    def _project(job, incident_id):
        result = copy.deepcopy(job)
        if 'reports' in result:
            report = result['reports'].get(incident_id, {})
            result.update(report_id=report.get('report_id'), audit=report.get('audit'))
        return result

    @staticmethod
    def _require_incident(incident_id):
        if incident_id is None:
            raise Conflict('No rule-seeded incident is available; retained observations are not a benign classification')

    def view(self, run_id, incident_id=None, *, principal=None):
        with self.lock:
            self._authorize_run(run_id, principal)
            job, repo, incidents, incident_id = self._context(run_id, incident_id)
            bundle = DirectoryStore(self._path(run_id) / 'evidence').load()
            response = dict(job=self._project(job, incident_id), incidents=incidents,
                            selected_incident_id=incident_id, capture_evidence=bundle,
                            source_provenance=copy.deepcopy(job.get('source_provenance')),
                            investigation=None, presentation=None, review_target=None, latest_review_id=None)
            if job['capture'].startswith('auth:'):
                response['label'] = 'Historical Platform Authentication Audit'
                if incident_id is not None:
                    response['investigation'] = Investigator(repo).investigate(incident_id)
                    response['reviews'] = repo.load_reviews(incident_id)
                    response['responses'] = [
                        repo.load_response_recommendations(incident_id, review['review_id'])
                        for review in response['reviews']
                    ]
                    response['sidecars'] = {
                        name: getattr(repo, 'load_' + name)(incident_id)
                        for name in ('observables', 'timeline', 'analysis', 'ai_analysis', 'attack_mappings')
                    }
                return public_run(response)
            if incident_id is None:
                return public_run(response)
            investigation = Investigator(repo).investigate(incident_id)
            report = IncidentReporter(repo).generate(incident_id)
            mappings = report['sections']['attack_mappings']['data']['mappings']
            mapping_id = mappings[0]['mapping_id'] if mappings else None
            response.update(investigation=investigation, presentation=report,
                            review_target=repo.review_target(incident_id, mapping_id),
                            latest_review_id=report['sections']['analyst_reviews']['data']['latest_review_id'])
            return public_run(response)

    def review(self, run_id, *, decision, reviewer, rationale, expected_target_sha256,
               mapping_id, expected_latest_review_id, incident_id=None, principal=None):
        with self.lock:
            self._ensure_writer()
            self._authorize_run(run_id, principal, write=True)
            if principal is not None and reviewer != principal.username:
                raise PermissionError('Reviewer must match the authenticated account')
            job, repo, _, incident_id = self._context(run_id, incident_id)
            self._require_incident(incident_id)
            history = repo.load_reviews(incident_id)
            if expected_latest_review_id != (history[-1]['review_id'] if history else None):
                raise Conflict('Review history changed; refresh before submitting')
            # The existing workflow validates identity, decision, text and target.
            with self.budget.reserve(amount=16 * 1024**2):
                return self._review_commit(job, repo, incident_id, decision=decision,
                    reviewer=reviewer, rationale=rationale, expected_target_sha256=expected_target_sha256,
                    mapping_id=mapping_id)

    def _review_commit(self, job, repo, incident_id, **decision):
        review = repo.submit_review(incident_id, **decision)
        # Invalidate navigation to prior reports immediately after a new review.
        # Old immutable report records/evidence stay untouched.
        # Reporter inventories the complete repository. Any review therefore
        # invalidates every saved report navigation entry, including other incidents.
        job.update(report_id=None, audit=None, reports={})
        self._write(job)
        repo.save_response_recommendations(incident_id, review['review_id'])
        sync_directory(self._path(job['run_id']) / 'incidents')
        self.budget.check()
        return review

    def report(self, run_id, *, incident_id=None, principal=None):
        with self.lock:
            self._ensure_writer()
            self._authorize_run(run_id, principal, write=True)
            job, repo, incidents, incident_id = self._context(run_id, incident_id)
            self._require_incident(incident_id)
            reviews = repo.load_reviews(incident_id)
            if not reviews:
                raise Conflict('Record an analyst review before generating the final report')
            selected = self._project(job, incident_id)
            if selected['report_id'] is not None:
                # Repeated clicks do not create another snapshot.
                repo.load_report(incident_id, selected['report_id'])
                return selected
            with self.budget.reserve(amount=32 * 1024**2):
                return self._report_commit(job, repo, incidents, incident_id, reviews)

    def _report_commit(self, job, repo, incidents, incident_id, reviews):
        run_id = job['run_id']
        model = repo.save_report(incident_id)
        sync_directory(self._path(run_id) / 'incidents')
        exports = self._path(run_id) / 'reports'
        if len(incidents) > 1:
            exports /= incident_id.split(':')[1]
        exports.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write(exports / 'incident-report.json', (json.dumps(model, indent=2, allow_nan=False) + '\n').encode())
        atomic_write(exports / 'incident-report.md', IncidentReporter(repo).markdown(model).encode())
        audit = audit_chain(self._path(run_id), incident_id, model['report_id'], reviews[-1]['review_id'],
                            report_directory=exports)
        job.setdefault('reports', {})[incident_id] = dict(report_id=model['report_id'], audit=audit)
        # Preserve the legacy fields as the default (first) incident projection.
        job.update(report_id=job['reports'].get(incidents[0]['incident_id'], {}).get('report_id'),
                   audit=job['reports'].get(incidents[0]['incident_id'], {}).get('audit'))
        self._write(job)
        self.budget.check()
        return self._project(job, incident_id)

    def export(self, run_id, format, *, incident_id=None, principal=None):
        if format not in ('json', 'markdown'):
            raise ValueError('Supported report formats: json, markdown')
        with self.lock:
            self._authorize_run(run_id, principal)
            job, repo, _, incident_id = self._context(run_id, incident_id)
            self._require_incident(incident_id)
            selected = self._project(job, incident_id)
            if selected['report_id'] is None:
                raise Conflict('Generate the current incident report first')
            model = repo.load_report(incident_id, selected['report_id'])
            if not job['capture'].startswith('auth:'):
                return _network_download(repo, model, format)
            return (json.dumps(model, indent=2, allow_nan=False) + '\n' if format == 'json'
                    else IncidentReporter(repo).markdown(model))
