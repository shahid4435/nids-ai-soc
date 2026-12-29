"""Tests for the parts of check_install.py that decide pass or fail. Nothing is installed here."""
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest import mock

from tools.ci import check_install

NUMPY = "ModuleNotFoundError: No module named 'numpy'"


def paths(*names):
    return [PurePosixPath(name) for name in names]


class PackageFilesTests(unittest.TestCase):
    def test_metadata_bytecode_and_command_scripts_are_left_out(self):
        dist = SimpleNamespace(files=paths(
            "../../../bin/peelsight", "peelsight-0.1.2.dist-info/RECORD",
            "ml/demo/__pycache__/server.cpython-313.pyc", "ml/demo/static/app.js", "ml/demo/server.py"))
        self.assertEqual(check_install.package_files(dist), paths("ml/demo/server.py", "ml/demo/static/app.js"))

    def test_a_package_without_a_file_list_gives_nothing(self):
        self.assertEqual(check_install.package_files(SimpleNamespace(files=None)), [])


class ModulesToImportTests(unittest.TestCase):
    def test_module_names_and_the_files_that_are_not_imported(self):
        names, left_out = check_install.modules_to_import(paths(
            "ml/demo/__init__.py", "ml/demo/server.py", "ml/demo/static/app.js", "ml/demo/test_demo.py",
            "ml/detection/network_rules/tests/fixtures.py", "ml/peelsight/__main__.py"))
        self.assertEqual(names, ["ml.demo", "ml.demo.server"])
        self.assertEqual(left_out, 3)


class ExpectedListTests(unittest.TestCase):
    def test_comments_and_empty_lines_are_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "gaps.txt"
            file.write_text(f"# why it is here\n\nml.a :: {NUMPY}\n", encoding="utf-8")
            self.assertEqual(check_install.load_expected(file), {"ml.a": NUMPY})

    def test_the_real_list_gives_every_module_once_with_a_reason(self):
        lines = check_install.EXPECTED_FILE.read_text(encoding="utf-8").splitlines()
        entries = [line for line in lines if line.strip() and not line.startswith("#")]
        expected = check_install.load_expected()
        self.assertEqual(len(entries), len(expected))
        for module, reason in expected.items():
            self.assertRegex(reason, r"^\w+: .+", module)


class ImportProblemsTests(unittest.TestCase):
    def problems(self, failures, expected):
        return check_install.import_problems(failures, ["ml.a", "ml.b"], expected)

    def test_all_modules_import_and_the_list_is_empty(self):
        self.assertEqual(self.problems({}, {}), [])

    def test_a_listed_failure_with_the_listed_reason_is_accepted(self):
        self.assertEqual(self.problems({"ml.a": NUMPY}, {"ml.a": NUMPY}), [])

    def test_a_failure_outside_the_list_is_a_problem(self):
        self.assertEqual(self.problems({"ml.b": NUMPY}, {"ml.a": NUMPY})[0], f"ml.b cannot be imported: {NUMPY}")

    def test_a_listed_module_failing_for_another_reason_is_a_problem(self):
        other = "ModuleNotFoundError: No module named 'ml.detection.network_rules'"
        self.assertEqual(self.problems({"ml.a": other}, {"ml.a": NUMPY}),
                         [f"ml.a fails for a new reason: {other} (the list says: {NUMPY})"])

    def test_a_listed_module_that_imports_is_a_problem(self):
        self.assertEqual(self.problems({}, {"ml.a": NUMPY}),
                         ["ml.a is listed in expected_install_gaps.txt but imports here. Remove its line."])

    def test_a_listed_module_that_is_not_packaged_is_a_problem(self):
        self.assertEqual(self.problems({}, {"ml.gone": NUMPY}),
                         ["ml.gone is listed in expected_install_gaps.txt but is not in the package. Remove its line."])


class FileProblemsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.checkout, self.site = Path(folder.name) / "checkout", Path(folder.name) / "site"
        patcher = mock.patch.object(check_install, "ROOT", self.checkout)
        patcher.start()
        self.addCleanup(patcher.stop)

    def put(self, base, name, text="same"):
        file = base / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def packaged(self, *names):
        for name in names:
            self.put(self.checkout, name)
            self.put(self.site, name)
        return paths(*names)

    def test_equal_files_and_a_complete_data_folder_pass(self):
        shipped = self.packaged("ml/demo/server.py", "ml/demo/static/app.js", "ml/demo/static/index.html")
        self.put(self.checkout, "ml/demo/README.md")  # beside code, so not part of a data folder
        self.put(self.checkout, "ml/demo/static/.DS_Store")  # hidden files are ignored
        self.assertEqual(check_install.file_problems(shipped, self.site), (2, []))

    def test_a_file_missing_from_a_data_folder_is_a_problem(self):
        shipped = self.packaged("ml/demo/server.py", "ml/demo/static/app.js")
        self.put(self.checkout, "ml/demo/static/icons/logo.css")
        self.assertEqual(check_install.file_problems(shipped, self.site)[1],
                         ["ml/demo/static/icons/logo.css is in the checkout but not in the package"])

    def test_a_packaged_file_that_differs_from_the_checkout_is_a_problem(self):
        shipped = self.packaged("ml/demo/server.py", "ml/demo/static/app.js")
        self.put(self.site, "ml/demo/server.py", "older build")
        self.assertEqual(check_install.file_problems(shipped, self.site)[1],
                         ["ml/demo/server.py is not the same in the package as in the checkout"])

    def test_a_packaged_file_that_the_checkout_does_not_have_is_a_problem(self):
        shipped = self.packaged("ml/demo/server.py")
        self.put(self.site, "ml/demo/removed.py")
        self.assertEqual(check_install.file_problems(shipped + paths("ml/demo/removed.py"), self.site)[1],
                         ["ml/demo/removed.py is in the package but not in the checkout"])

    def test_a_file_type_other_than_code_dashboard_or_json_is_a_problem(self):
        shipped = self.packaged("ml/demo/server.py", "ml/demo/samples/capture.pcap")
        self.assertEqual(check_install.file_problems(shipped, self.site)[1],
                         ["ml/demo/samples/capture.pcap is in the package but is not code, a dashboard file or JSON data"])


if __name__ == "__main__":
    unittest.main()
