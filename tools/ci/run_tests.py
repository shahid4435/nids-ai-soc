"""Run the Python test files and fail only on failures a clean checkout does not explain.

Some tests need inputs that are deliberately kept out of Git: the hash-pinned FTP
capture (data/pcap/bruteforce.pcap) and the machine-learning packages used by the
research code. One launcher test only passes on macOS. Those tests fail on every
clean Linux checkout, so they are listed in expected_env_failures.txt.

This script runs each test file in its own process, compares the failing tests with
that list, and exits non-zero only when a test outside the list fails.

Run from anywhere:  python -B tools/ci/run_tests.py [folder ...]
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
EXPECTED_FILE = pathlib.Path(__file__).with_name("expected_env_failures.txt")
# The research folders (ml/training, ml/preprocessing) need datasets and ML packages, so they are not run here.
DEFAULT_FOLDERS = (
    "ml/peelsight",
    "ml/demo",
    "ml/pipeline",
    "ml/incidents",
    "ml/integration",
    "ml/inference",
    "ml/detection",
    "tools/coordination",
    "tools/ci",
)
TIMEOUT_SECONDS = 900
FAILED_TEST = re.compile(r"^(?:ERROR|FAIL): (.+)$", re.M)
TESTS_RUN = re.compile(r"^Ran (\d+) tests? in", re.M)
NOT_IMPORTED = "unittest.loader._FailedTest"


def unittest_run(arguments):
    """Run unittest in a child process. Return (exit code, output), or (None, "") on timeout."""
    try:
        done = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", *arguments],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return None, ""
    return done.returncode, done.stdout + done.stderr


def run_file(rel):
    """Return (number of tests run, names of failing tests, raw output) for one test file."""
    code, output = unittest_run([".".join(rel.with_suffix("").parts)])
    if code is not None and NOT_IMPORTED in output:
        # A few files import their neighbours as top-level modules and only load this way.
        retry_code, retry_output = unittest_run(["discover", "-s", rel.parent.as_posix(), "-p", rel.name])
        if retry_code is None or NOT_IMPORTED not in retry_output:
            code, output = retry_code, retry_output
    if code is None:
        return 0, ["TIMEOUT"], output
    failing = FAILED_TEST.findall(output)
    if code != 0 and not failing:
        failing = ["CRASH"]
    ran = TESTS_RUN.search(output)
    return (int(ran.group(1)) if ran else 0), failing, output


def load_expected():
    lines = EXPECTED_FILE.read_text(encoding="utf-8").splitlines()
    return {line.strip() for line in lines if line.strip() and not line.startswith("#")}


def main(folders):
    expected = load_expected()
    failing_keys, files_run, total, outputs = set(), set(), 0, {}
    for folder in folders:
        for path in sorted((ROOT / folder).rglob("test_*.py")):
            rel = path.relative_to(ROOT)
            ran, failing, output = run_file(rel)
            name = rel.as_posix()
            keys = {f"{name} :: {test}" for test in failing}
            unexpected_here = keys - expected
            if unexpected_here:
                outputs[name] = output
            files_run.add(name)
            failing_keys |= keys
            total += ran
            print(
                f"{'FAIL' if unexpected_here else 'ok  '} {ran:4d} tests, "
                f"{len(keys - unexpected_here):2d} expected failures, {len(unexpected_here):2d} unexpected  {name}",
                flush=True,
            )

    unexpected = sorted(failing_keys - expected)
    no_longer_failing = sorted(
        key for key in expected - failing_keys if key.split(" :: ")[0] in files_run
    )
    print(
        f"\n{total} tests run in {len(files_run)} files, "
        f"{len(failing_keys & expected)} expected failures, {len(unexpected)} unexpected failures"
    )
    if no_longer_failing:
        print("\nListed as expected but passing here (normal when the private capture or ML packages are present):")
        for key in no_longer_failing:
            print(f"  {key}")
    if unexpected:
        print("\nUnexpected failures:")
        for key in unexpected:
            print(f"  {key}")
        for name, output in outputs.items():
            print(f"\n----- output of {name} -----\n{output}")
        return 1
    if not files_run:
        print("\nNo test files were found. Check the folder names.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or DEFAULT_FOLDERS))
