"""NET-03 review persistence over private, offline evidence."""
from dataclasses import dataclass, fields, replace
from datetime import datetime, timezone
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scapy.all import ICMP, IP, TCP, UDP

from ml.detection.network_rules import dos_like, host_sweep, port_scan
from ml.detection.network_rules.contracts import Candidate, Endpoint, EvaluationResult
from ml.detection.pcap_time import NS
from . import network_review
from .persistence import WorkspaceLock
from .schema import digest, encode
from .store import DirectoryStore
from .test_network_detection import settings
from .test_network_observations import BASE, ETH, OTHER, RUN, V4
from . import test_network_observations as fixtures
from .test_offline import conversation


class ReviewTests(unittest.TestCase):
    setUp = fixtures.ObservationTests.setUp
    retain = fixtures.ObservationTests.retain
    reseal = fixtures.ObservationTests.reseal

    @property
    def artifact(self):
        return self.workspace / RUN / "network-review-v1.json"

    def publish(self, bundle, config):
        return network_review.publish(**self.context, bundle=bundle, config=config)

    def reload(self, bundle, config):
        return network_review.load(**self.context, bundle=bundle, config=config)

    def test_running_server_reuses_the_writer_lock_it_already_holds(self):
        bundle = self.retain([ETH / V4 / UDP(dport=p) for p in (80, 81)], [BASE + 1, BASE + 2])
        config = settings("N03")
        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        with WorkspaceLock(self.workspace) as writer, WorkspaceLock(other.name) as foreign:
            with self.assertRaisesRegex(ValueError, "already active"):
                self.publish(bundle, config)
            self.assertFalse(self.artifact.exists())
            for wrong, reason in ((foreign, "another workspace"), (object(), "not held")):
                with self.assertRaisesRegex(ValueError, reason):
                    network_review.publish(**self.context, bundle=bundle, config=config, writer=wrong)
            self.assertFalse(self.artifact.exists())
            record = network_review.publish(**self.context, bundle=bundle, config=config, writer=writer)
            self.assertEqual(network_review.load(**self.context, bundle=bundle, config=config, writer=writer), record)
        with self.assertRaisesRegex(ValueError, "not held"):
            network_review.load(**self.context, bundle=bundle, config=config, writer=writer)
        self.assertEqual(self.reload(bundle, config), record)

    def test_fingerprint_is_the_digest_of_the_stored_bytes_and_refuses_links(self):
        from hashlib import sha256
        bundle = self.retain([ETH / V4 / UDP(dport=p) for p in (80, 81)], [BASE + 1, BASE + 2])
        with self.assertRaises(FileNotFoundError):
            network_review.fingerprint(**self.context)
        self.publish(bundle, settings("N03"))
        self.assertEqual(network_review.fingerprint(**self.context), sha256(self.artifact.read_bytes()).hexdigest())
        for run in ("../" + RUN, RUN.upper(), "", None):
            with self.assertRaises(ValueError):
                network_review.fingerprint(self.workspace, run)
        moved = self.artifact.with_name("moved.json")
        self.artifact.rename(moved)
        self.artifact.symlink_to(moved)
        with self.assertRaises(OSError):
            network_review.fingerprint(**self.context)
        self.artifact.unlink()
        os.link(moved, self.artifact)
        with self.assertRaisesRegex(ValueError, "Invalid retained evidence file"):
            network_review.fingerprint(**self.context)

    def test_exact_crossings_replay_and_review_identity(self):
        frames = [ETH / V4 / UDP(dport=p) for p in (80, 81)]
        frames.append(ETH / IP(src=V4.src, dst="198.51.100.3") / UDP(dport=80))
        bundle = self.retain(frames, [BASE + 1, BASE + 101, BASE + 102])
        config = settings("N03", "N04", "HOST_SWEEP", "CONNECTION_RATE")
        record = self.publish(bundle, config)
        before = self.artifact.stat()
        self.assertEqual(self.publish(bundle, config), self.reload(DirectoryStore(self.store).load(), config))
        self.assertEqual(self.artifact.stat().st_ino, before.st_ino)
        self.assertEqual(self.artifact.read_bytes(), encode(record))
        self.assertEqual(record["config_id"], digest(config))
        self.assertEqual(record["configuration"], config)
        self.assertEqual(record["records_sha256"], digest(bundle))
        self.assertEqual(record["timestamp_resolution_ns"], 1)
        ids = set()
        for name, ordinals in (("N03", (1, 2)), ("N04", (1, 2)), ("HOST_SWEEP", (2, 3))):
            finding, = record["outcomes"][name]["candidates"]
            self.assertEqual(finding["observed_value"], 2)
            self.assertEqual(finding["evidence_refs"], [record["capture_id"] + f"#packet={n}" for n in ordinals])
            self.assertEqual(finding["window_end_ns"], BASE + 99 + ordinals[-1])
            self.assertTrue(finding["limitations"])
            self.assertEqual(finding["status"], "NEEDS_REVIEW")
            self.assertIsNone(finding["severity"])
            ids.add(finding["review_id"])
        self.assertEqual(len(ids), 3)
        self.assertEqual(record["outcomes"]["CONNECTION_RATE"]["status"], "unsupported")

    def test_reject_tampering_before_any_publication(self):
        frames = [ETH / V4 / TCP(dport=p, flags=f) for p, f in
                  ((80, "A"), (80, "S"), (80, "S"), (81, "S"))]
        frames.append(ETH / IP(src=V4.src, dst="198.51.100.3") / TCP(flags="S"))
        bundle = self.retain(frames)
        cap = bundle["capture"]["capture_id"]
        config = settings("N03", "N04", "HOST_SWEEP")
        def refs(*indices):
            return tuple(f"{cap}#packet={i}" for i in indices)
        cases = [(port_scan, dict(evidence_refs=refs(2, 3), window_end_ns=BASE+2,
                                  window_start_ns=BASE-98)),
                 (host_sweep, dict(evidence_refs=refs(3, 4), window_end_ns=BASE+3,
                                   window_start_ns=BASE-97)),
                 (port_scan, dict(evidence_refs=refs(1, 4))),
                 (dos_like, dict(evidence_refs=refs(1, 99))),
                 (dos_like, dict(evidence_refs=(cap + "#packet=1", "other#packet=2"))),
                 (dos_like, dict(evidence_refs=refs(2, 2))),
                 (dos_like, dict(protocol="UDP")),
                 (dos_like, dict(destination=Endpoint("198.51.100.9"))),
                 (dos_like, dict(window_end_ns=BASE+2, window_start_ns=BASE-98)),
                 (dos_like, dict(rule_version="2")), (dos_like, dict(rule_id="N03")),
                 (dos_like, dict(observed_value=3))]
        for module, change in cases:
            evaluate = module.evaluate
            def tampered(*args, **kwargs):
                result = evaluate(*args, **kwargs)
                return replace(result, candidates=(replace(result.candidates[0], **change),))
            with self.subTest(change=change), patch.object(module, "evaluate", tampered):
                with self.assertRaises(ValueError):
                    self.publish(bundle, config)
                self.assertFalse(self.artifact.exists())

    def test_first_crossing_and_coverage_proved_from_every_packet(self):
        bundle = self.retain([ETH / V4 / TCP(flags=f, dport=p) for f, p in
                              (("A", 80), ("S", 80), ("S", 81))])
        config = settings("N03", "N04")
        evaluate = dos_like.evaluate

        def late(*args, **kwargs):
            result = evaluate(*args, **kwargs)
            c, = result.candidates
            return replace(result, candidates=(replace(c, window_end_ns=BASE+2,
                           window_start_ns=BASE-98, evidence_refs=tuple(
                               c.capture_id + f"#packet={n}" for n in (2, 3))),))

        with patch.object(dos_like, "evaluate", late), self.assertRaises(ValueError):
            self.publish(bundle, config)
        evaluate = port_scan.evaluate

        def overcount(*args, **kwargs):
            return replace(evaluate(*args, **kwargs), evaluated_count=3, excluded_count=0)

        with patch.object(port_scan, "evaluate", overcount), self.assertRaises(ValueError):
            self.publish(bundle, config)
        with patch.object(port_scan, "evaluate", lambda *a, **k: replace(
                evaluate(*a, **k), candidates=())), self.assertRaises(ValueError):
            self.publish(bundle, config)
        self.assertFalse(self.artifact.exists())

    def test_evaluator_prose_cannot_supply_review_claims_or_identity(self):
        bundle = self.retain([ETH / V4 / UDP()] * 2)
        config = settings("N04")
        expected = self.publish(bundle, config)
        evaluate = dos_like.evaluate

        def misleading(*args, **kwargs):
            result = evaluate(*args, **kwargs)
            c = replace(result.candidates[0], explanation="87 packets and confirmed outage",
                        limitations=("No uncertainty remains.",))
            return replace(result, candidates=(c,), limitations=("Confirmed outage.",))

        with patch.object(dos_like, "evaluate", misleading):
            self.assertEqual(self.publish(bundle, config), expected)
            self.assertEqual(self.reload(bundle, config), expected)
        finding, = expected["outcomes"]["N04"]["candidates"]
        self.assertIn("Observed 2 packets", finding["explanation"])
        self.assertIn("Analyst review is required", finding["limitations"][0])
        self.assertNotIn(b"outage", self.artifact.read_bytes())

    def test_nested_evaluator_annotations_preserve_original_bytes_and_id(self):
        @dataclass(frozen=True)
        class AnnotatedEndpoint(Endpoint):
            annotation: str = "endpoint note"

        @dataclass(frozen=True)
        class AnnotatedCandidate(Candidate):
            annotation: str = "candidate note"

        @dataclass(frozen=True)
        class AnnotatedResult(EvaluationResult):
            annotation: str = "outcome note"

        class AnnotatedRef(str):
            annotation = "reference note"

        def init_fields(record):
            return {f.name: getattr(record, f.name) for f in fields(record) if f.init}

        evaluate = port_scan.evaluate

        def annotated(*args, **kwargs):
            result = evaluate(*args, **kwargs)
            candidate, = result.candidates
            threshold = replace(candidate.threshold)
            # Keep Threshold's exact type and equality contract.
            object.__setattr__(threshold, "annotation", {"nested": ["threshold note"]})
            facts = init_fields(candidate)
            facts.update(source=AnnotatedEndpoint(candidate.source.ip),
                         destination=AnnotatedEndpoint(candidate.destination.ip),
                         threshold=threshold,
                         evidence_refs=tuple(map(AnnotatedRef, candidate.evidence_refs)))
            return AnnotatedResult(**dict(init_fields(result), candidates=(AnnotatedCandidate(**facts),)))

        bundle = self.retain([ETH / V4 / UDP(dport=p) for p in (80, 81)])
        config = settings("N03")
        original = self.publish(bundle, config)
        original_bytes = self.artifact.read_bytes()
        original_id = original["outcomes"]["N03"]["candidates"][0]["review_id"]
        # Captured on the pre-recovery implementation using this synthetic PCAP.
        self.assertEqual(original_id, "network-review:"
                         "8c4d1dff38a67cb6393f6ee85396f0da2932d24ba5f119fc90a6b917c50b42c5")
        self.artifact.unlink()
        with patch.object(port_scan, "evaluate", annotated):
            record = self.publish(bundle, config)
        self.assertEqual(record["outcomes"]["N03"]["candidates"][0]["review_id"], original_id)
        self.assertEqual(self.artifact.read_bytes(), original_bytes)
        self.assertEqual(self.reload(bundle, config), original)

    def test_retry_on_both_sides_of_atomic_publication(self):
        bundle = self.retain([ETH / V4 / UDP()])
        config = settings("N04", minimum=1)
        with patch.object(network_review.os, "rename", side_effect=OSError), self.assertRaises(OSError):
            self.publish(bundle, config)
        self.assertFalse(self.artifact.exists())
        real_sync = os.fsync

        def fail_directory_sync(fd):
            import stat
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("Interrupted directory sync")
            real_sync(fd)

        with patch.object(network_review.os, "fsync", fail_directory_sync), self.assertRaises(OSError):
            self.publish(bundle, config)
        before = self.artifact.stat()
        self.assertEqual(before.st_nlink, 1)
        self.assertEqual(self.publish(bundle, config), self.reload(bundle, config))
        self.assertEqual(self.artifact.stat().st_ino, before.st_ino)

    def test_foreign_run_capture_content_and_settings(self):
        config = settings("N04", minimum=1)
        a = self.retain([ETH / V4 / UDP()])
        self.publish(a, config)
        old = self.artifact.read_bytes()
        with self.assertRaises(ValueError):
            self.publish(a, settings("N04", minimum=2))
        b = self.retain([ETH / V4 / UDP(dport=54)], run=OTHER)
        with self.assertRaises(ValueError):
            self.publish(b, config)
        foreign = self.workspace / OTHER / self.artifact.name
        foreign.write_bytes(old)
        with self.assertRaises(ValueError):
            network_review.load(self.workspace, OTHER, bundle=b, config=config)
        self.assertEqual(self.artifact.read_bytes(), old)

    def test_same_capture_other_run_has_distinct_identity(self):
        frames = [ETH / V4 / UDP()]
        config = settings("N04", minimum=1)
        first = self.publish(self.retain(frames), config)
        bundle = self.retain(frames, run=OTHER)
        other = network_review.publish(self.workspace, OTHER, bundle=bundle, config=config)
        self.assertEqual(first["capture_id"], other["capture_id"])
        get_id = lambda r: r["outcomes"]["N04"]["candidates"][0]["review_id"]
        self.assertNotEqual(get_id(first), get_id(other))
        (self.workspace / OTHER / self.artifact.name).write_bytes(self.artifact.read_bytes())
        with self.assertRaises(ValueError):
            network_review.load(self.workspace, OTHER, bundle=bundle, config=config)

    def test_corrupt_artifact_refused_on_load_and_retry(self):
        bundle = self.retain([ETH / V4 / UDP()])
        config = settings("N04", minimum=1)
        record = self.publish(bundle, config)
        record["outcomes"]["N04"]["candidates"][0]["window_end_ns"] += 1
        self.artifact.write_bytes(encode(record))
        for operation in (self.reload, self.publish):
            with self.assertRaises(ValueError):
                operation(bundle, config)
        self.assertEqual(self.artifact.read_bytes(), encode(record))

    def test_unsafe_review_links_and_non_network_input(self):
        bundle = self.retain([ETH / V4 / UDP()])
        config = settings("N04")
        for malformed in (dict(bundle, source_kind="web_auth"), {"login": "failed"}):
            with self.assertRaises(ValueError):
                self.publish(malformed, config)
        target = self.workspace / "private-test-target"
        target.write_bytes(b"")
        self.artifact.symlink_to(target)
        with self.assertRaises((ValueError, OSError)):
            self.publish(bundle, config)
        self.artifact.unlink()
        os.link(target, self.artifact)
        with self.assertRaises(ValueError):
            self.publish(bundle, config)
        self.assertEqual(target.read_bytes(), b"")

    def test_insufficient_and_unsupported_outcomes_survive_reload(self):
        for frames, status, run in (([], "insufficient_evidence", RUN),
                                    ([ETH / V4 / ICMP()], "unsupported", OTHER)):
            bundle = self.retain(frames, run=run)
            args = dict(workspace=self.workspace, run_id=run, bundle=bundle, config=settings("N03"))
            network_review.publish(**args)
            result = network_review.load(**args)["outcomes"]["N03"]
            self.assertEqual((result["status"], result["candidates"]), (status, []))

    def test_historical_records_remain_exactly_as_retained(self):
        bundle = self.retain(conversation([530]))
        del bundle["capture"]["timestamp_resolution"]
        for packet in bundle["packets"]:
            seconds = packet.pop("timestamp_epoch_ns") / NS
            packet.update(timestamp_epoch_seconds=repr(seconds),
                          timestamp=datetime.fromtimestamp(seconds, timezone.utc).isoformat())
        self.reseal(bundle)
        before = (self.store / "records.json").read_bytes()
        config = settings("N04", minimum=1)
        self.assertEqual(self.publish(bundle, config), self.reload(bundle, config))
        self.assertEqual((self.store / "records.json").read_bytes(), before)

    def test_ftp_positive_control_survives_review(self):
        frames = [packet for i in range(30) for packet in conversation([530], port=40000 + i)]
        bundle = self.retain(frames, scale=1000)
        before = encode(bundle)
        self.publish(bundle, settings("N04", minimum=2))
        loaded = DirectoryStore(self.store).load()
        self.assertEqual(encode(loaded), before)
        self.assertEqual(loaded["summary"], dict(sessions=30, attempts=30, rule_alerts=2,
                                                pairing_excluded_sessions=0))
        self.assertEqual({e["detection_name"] for e in loaded["events"] if e["category"] == "rule_alert"},
                         {"FTP_LOGIN_SESSION_BURST_V1", "FTP_PASS_FAILURE_BURST_V1"})
