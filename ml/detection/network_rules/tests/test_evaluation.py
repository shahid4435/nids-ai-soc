import unittest
from dataclasses import replace
from unittest.mock import patch

from .. import evaluation as ev
from .evaluation_cases import DESIGN, RULES, batches


class EvaluationTests(unittest.TestCase):
    def test_confusion_matrix(self):
        rows = [dict(id=str(i), positive=truth, candidate=found, status="evaluated")
                for i, (truth, found) in enumerate([(True, True)]*2 + [(False, False)]*3
                                                   + [(True, False)] + [(False, True)]*2)]
        stats = ev.summarize(rows)
        self.assertEqual(stats["matrix"], dict(tp=2, tn=3, fp=2, fn=1))
        for field, value in dict(precision=1/2, recall=2/3, specificity=3/5, fpr=2/5,
                                 fnr=1/3, accuracy=5/8, f1=4/7).items():
            self.assertEqual(stats[field], value)
        self.assertEqual(stats["errors"], {"fp": ["6", "7"], "fn": ["5"]})

    def test_exclusions_and_undefined(self):
        statuses = ["invalid_input", "unsupported", "insufficient_evidence", "invalid_configuration"]
        rows = [dict(id=s, positive=False, status=s, reason=s, candidate=False) for s in statuses]
        stats = ev.summarize(rows)
        self.assertEqual(stats["coverage"], 0)
        self.assertEqual(stats["matrix"]["tn"], 0)
        self.assertEqual(set(stats["excluded"]), set(statuses))
        for key in ("precision", "recall", "specificity", "accuracy", "f1", "fpr", "fnr"):
            self.assertIsNone(stats[key])
        self.assertIsNone(ev.summarize([])["coverage"])

    def test_labels_are_fixed(self):
        self.assertFalse({s[1] for s in DESIGN if s[0] == "held"} &
                         {s[1] for s in DESIGN if s[0] == "explore"})
        for rule in RULES:
            units = [u for batch in batches(rule, "held") for u in batch]
            labels = {u.name: u.suspicious for u in units}
            self.assertEqual(len(labels), 10)
            self.assertFalse(labels[rule+"/authorized"])
            self.assertTrue(labels[rule+"/interrupted"])
            for n in (1, 100):
                rows = ev.measure(rule, "held", n, ev.SECOND)["outcomes"]
                self.assertEqual(labels, {r["id"]: r["positive"] for r in rows})

    def test_group_and_capture_matching(self):
        mixed = next(b for b in batches("N03", "held") if len(b) == 2)
        for order in (mixed, mixed[::-1]):
            rows = ev.score_batch("N03", order, 4, ev.SECOND)
            self.assertEqual({r["id"]: r["candidate"] for r in rows},
                             {"N03/mixed-normal": False, "N03/mixed-suspect": True})
        normal, suspect = [b[0] for b in batches("N03", "held")
                           if b[0].name in ("N03/workstation", "N03/burst")]
        rows = ev.score_batch("N03", (normal, suspect), 4, ev.SECOND)
        self.assertNotEqual(rows[0]["group"][0], rows[1]["group"][0])
        self.assertEqual([r["candidate"] for r in rows], [False, True])

    def test_duplicate_candidates(self):
        detector, param, n = ev.SETTINGS["N03"]
        def doubled(*args, **kwargs):
            result = detector(*args, **kwargs)
            return replace(result, candidates=result.candidates*2)
        with patch.dict(ev.SETTINGS, {"N03": (doubled, param, n)}):
            batch = next(b for b in batches("N03", "held") if len(b) == 2)
            stats = ev.summarize(ev.score_batch("N03", batch, n, ev.SECOND))
            self.assertEqual(stats["matrix"]["tp"], 1)

    def test_synthetic_only(self):
        unit = next(batches("N03", "held"))[0]
        bad = replace(unit.rows[0], capture_id="unlabelled")
        with self.assertRaises(ValueError):
            ev.score_batch("N03", (replace(unit, rows=(bad,)),), 4, ev.SECOND)

    def test_reproducibility_and_scope(self):
        data = ev.report()
        self.assertEqual(data, ev.report())
        self.assertEqual(set(data), {"N03", "N04", "HOST_SWEEP", "CONNECTION_RATE"})
        for results in data.values():
            self.assertEqual(len(results["explore"]), 5)
            stats = results["held"]["summary"]
            self.assertEqual((stats["positive"], stats["benign"], stats["evaluated"]), (5, 5, 8))
            self.assertEqual(stats["coverage"], 0.8)
            self.assertEqual({v[0] for v in stats["excluded"].values()},
                             {"unsupported", "insufficient_evidence"})

    def test_mapped_ip_candidate_matching(self):
        import json
        for rule, (_, _, minimum) in ev.SETTINGS.items():
            with self.subTest(rule=rule):
                unit = next(
                    u for batch in batches(rule, "held")
                    for u in batch
                    if u.name == rule + "/burst"
                )
                baseline = ev.score_batch(
                    rule, (unit,), minimum, ev.SECOND
                )
                self.assertTrue(baseline[0]["candidate"])

                for fields in (
                    ("source",),
                    ("destination",),
                    ("source", "destination"),
                ):
                    rows = []
                    for row in unit.rows:
                        changes = {}
                        for field in fields:
                            endpoint = getattr(row, field)
                            changes[field] = replace(
                                endpoint,
                                ip="::ffff:" + endpoint.ip
                            )
                        rows.append(replace(row, **changes))

                    mapped = replace(unit, rows=tuple(rows))
                    result = ev.score_batch(
                        rule, (mapped,), minimum, ev.SECOND
                    )
                    self.assertEqual(result, baseline)
                    json.dumps(result)

    def test_mixed_ip_representations(self):
        unit = next(
            u for batch in batches("N03", "held")
            for u in batch if u.name == "N03/burst"
        )
        first = unit.rows[0]
        mapped = replace(
            first,
            source=replace(
                first.source,
                ip="::ffff:" + first.source.ip
            ),
            destination=replace(
                first.destination,
                ip="::ffff:" + first.destination.ip
            )
        )
        mixed = replace(
            unit, rows=(mapped,) + tuple(unit.rows[1:])
        )
        self.assertEqual(
            ev.score_batch("N03", (mixed,), 4, ev.SECOND),
            ev.score_batch("N03", (unit,), 4, ev.SECOND)
        )

    def test_equivalent_labeled_groups_rejected(self):
        unit = next(
            u for batch in batches("N03", "held")
            for u in batch if u.name == "N03/burst"
        )
        rows = tuple(
            replace(
                row,
                source=replace(
                    row.source,
                    ip="::ffff:" + row.source.ip
                )
            )
            for row in unit.rows
        )
        alias = replace(unit, rows=rows)
        with self.assertRaisesRegex(
            ValueError, "Expected one unique labeled group"
        ):
            ev.score_batch(
                "N03", (unit, alias), 4, ev.SECOND
            )
