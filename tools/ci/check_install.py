"""Check an installed copy of PeelSight: the copy a user gets, not this checkout.

Build and install the way the deployment runbook says, then run this file with the
Python of the new environment, from a folder outside the checkout:

    python3 -m venv /tmp/build-env
    /tmp/build-env/bin/python -m pip wheel --wheel-dir /tmp/release .
    python3 -m venv /tmp/peelsight-env
    /tmp/peelsight-env/bin/python -m pip install --no-index --find-links /tmp/release peelsight
    cd /tmp && /tmp/peelsight-env/bin/python /path/to/checkout/tools/ci/check_install.py

Four checks, each on the installed files:

imports   every module of the package imports in a process that cannot see the checkout
files     every packaged file equals the checkout's, the dashboard and knowledge folders
          are complete, and the package holds nothing but code and those files
commands  each installed command answers --help
startup   setup and preflight pass on a new private workspace, then the server answers
          on loopback and stops cleanly

Some modules are shipped but cannot be imported with the runtime dependency alone.
They are listed with the reason in expected_install_gaps.txt. The check fails when a
module outside the list cannot be imported, when a listed module fails for another
reason, and when a listed module imports after all.
"""
import base64
import json
import os
import signal
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
import urllib.error
import urllib.request
from importlib import metadata
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]  # the checkout: its files are compared, its code is never imported
EXPECTED_FILE = Path(__file__).with_name("expected_install_gaps.txt")
DISTRIBUTION = "peelsight"
ALLOWED_SUFFIXES = {".py", ".html", ".js", ".css", ".json"}  # code, dashboard files, JSON data
CREDENTIALS_FILE = ".peelsight-local-credentials.json"  # written by setup, see ml/peelsight/access.py
TIMEOUT_SECONDS = 60
# PYTHONPATH and friends could point a command back at the checkout.
CLEAN_ENV = {name: value for name, value in os.environ.items() if not name.startswith("PYTHON")}
LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy
IMPORT_ONE = """
import importlib, sys
try:
    importlib.import_module(sys.argv[1])
except BaseException as error:
    print(f"{type(error).__name__}: {error}")
    sys.exit(1)
"""


def run(arguments, folder):
    """Run a command of the installed copy. Return the finished process, or None when it ran out of time."""
    try:
        return subprocess.run(arguments, cwd=folder, env=CLEAN_ENV, capture_output=True, text=True,
                              timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return None


def said(done):
    return f"no result after {TIMEOUT_SECONDS} seconds" if done is None else (
        f"exit code {done.returncode}\n{done.stdout}{done.stderr}".rstrip())


def package_files(dist):
    """Installed paths relative to site-packages, without metadata, bytecode and the command scripts."""
    paths = []
    for item in dist.files or []:
        path = PurePosixPath(item.as_posix())
        if path.parts[0] == ".." or path.parts[0].endswith(".dist-info") or "__pycache__" in path.parts:
            continue
        paths.append(path)
    return sorted(paths)


def modules_to_import(paths):
    """Return (module names, number of files left out). Test files and __main__ files are not imported."""
    names, left_out = [], 0
    for path in paths:
        if path.suffix != ".py":
            continue
        if path.name.startswith("test_") or path.name == "__main__.py" or "tests" in path.parts:
            left_out += 1
            continue
        parts = path.with_suffix("").parts
        names.append(".".join(parts[:-1] if parts[-1] == "__init__" else parts))
    return names, left_out


def import_failure(module, folder):
    """Import one module in a new isolated process. Return None when it imports, else the reason."""
    done = run([sys.executable, "-I", "-c", IMPORT_ONE, module], folder)
    if done is None:
        return f"no result after {TIMEOUT_SECONDS} seconds"
    if done.returncode == 0:
        return None
    lines = done.stdout.strip().splitlines()
    return lines[-1] if lines else f"exit code {done.returncode}"


def load_expected(path=EXPECTED_FILE):
    """Read the `module :: reason` lines into a dictionary."""
    expected = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            module, _, reason = line.partition(" :: ")
            expected[module.strip()] = reason.strip()
    return expected


def import_problems(failures, modules, expected):
    """Compare the modules that cannot be imported with the written list."""
    problems = []
    for module, reason in sorted(failures.items()):
        if module not in expected:
            problems.append(f"{module} cannot be imported: {reason}")
        elif expected[module] != reason:
            problems.append(f"{module} fails for a new reason: {reason} (the list says: {expected[module]})")
    for module in sorted(set(expected) - set(failures)):
        state = "imports here" if module in modules else "is not in the package"
        problems.append(f"{module} is listed in {EXPECTED_FILE.name} but {state}. Remove its line.")
    return problems


def file_problems(paths, site):
    """Compare the packaged files with the checkout. Return (number of data files, problems)."""
    problems = [f"{path} is in the package but is not code, a dashboard file or JSON data"
                for path in paths if path.suffix not in ALLOWED_SUFFIXES]
    shipped = set(paths)
    data = {path for path in shipped if path.suffix != ".py"}
    code_folders = {path.parent for path in shipped if path.suffix == ".py"}
    wanted = set(shipped)
    # A packaged folder without Python code is a data folder: it must hold all that the checkout has there.
    for folder in sorted({path.parent for path in data} - code_folders):
        for file in ROOT.joinpath(*folder.parts).rglob("*"):
            parts = file.relative_to(ROOT).parts
            if file.is_file() and not any(part.startswith(".") or part == "__pycache__" for part in parts):
                wanted.add(PurePosixPath(*parts))
    for path in sorted(wanted):
        source, installed = ROOT.joinpath(*path.parts), site.joinpath(*path.parts)
        if path not in shipped:
            problems.append(f"{path} is in the checkout but not in the package")
        elif not source.is_file():
            problems.append(f"{path} is in the package but not in the checkout")
        elif installed.read_bytes() != source.read_bytes():
            problems.append(f"{path} is not the same in the package as in the checkout")
    return len(data), problems


def command_problems(names, scripts, folder):
    problems = [] if names else ["the package installs no commands"]
    for name in names:
        done = run([str(scripts / name), "--help"], folder)
        if done is None or done.returncode != 0 or "usage:" not in done.stdout:
            problems.append(f"`{name} --help` did not answer: {said(done)}")
    return problems


def fetch(port, authorization=None):
    """GET the dashboard page from the local server. Return (status, body)."""
    request = urllib.request.Request(f"http://127.0.0.1:{port}/")
    if authorization:
        request.add_header("Authorization", authorization)
    try:
        with LOCAL.open(request, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def startup_problems(scripts, work):
    """First setup, preflight, then one start and stop of the server, all on a new private workspace."""
    peelsight, workspace = str(scripts / "peelsight"), work / "workspace"
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    where = ["--workspace", str(workspace), "--port", str(port)]
    done = run([peelsight, "setup", *where], work)
    if done is None or done.returncode != 0:
        return [f"`peelsight setup` failed: {said(done)}"]
    done = run([peelsight, "preflight", *where, "--json"], work)
    try:
        failed = [row for row in json.loads(done.stdout)["checks"] if row["status"] == "FAIL"]
    except (AttributeError, KeyError, TypeError, ValueError):
        return [f"`peelsight preflight --json` gave no result: {said(done)}"]
    if failed or done.returncode != 0:
        return [f"preflight {row['check']}: {row['detail']}" for row in failed] or [
            f"`peelsight preflight` failed: {said(done)}"]

    problems, log = [], work / "server.log"
    with open(log, "w", encoding="utf-8") as output:
        server = subprocess.Popen([peelsight, "serve", *where], cwd=work, env=CLEAN_ENV,
                                  stdout=output, stderr=subprocess.STDOUT)
    try:
        status, deadline = None, time.monotonic() + 30
        while status is None and server.poll() is None and time.monotonic() < deadline:
            try:
                status, _ = fetch(port)
            except OSError:
                time.sleep(0.2)
        if status is None:
            problems.append("the server did not answer on loopback within 30 seconds")
        else:
            if status != 401:
                problems.append(f"the dashboard answered {status} without a sign-in, 401 expected")
            # The password that setup just made for this throwaway workspace. It is never printed.
            account = json.loads((workspace / CREDENTIALS_FILE).read_text(encoding="utf-8"))
            token = base64.b64encode(f"{account['username']}:{account['password']}".encode()).decode("ascii")
            status, body = fetch(port, f"Basic {token}")
            if status != 200:
                problems.append(f"the dashboard answered {status} to the operator account, 200 expected")
            elif body != (ROOT / "ml" / "demo" / "static" / "index.html").read_bytes():
                problems.append("the served dashboard page is not the checkout's index.html")
    except (OSError, KeyError, TypeError, ValueError) as error:
        problems.append(f"the sign-in check could not finish: {type(error).__name__}")
    finally:
        if server.poll() is not None:
            problems.append(f"the server stopped by itself with exit code {server.returncode}")
        else:
            server.send_signal(signal.SIGTERM)
            try:
                if server.wait(20) != 0:
                    problems.append(f"the server ended with exit code {server.returncode} on SIGTERM, 0 expected")
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                problems.append("the server did not stop within 20 seconds of SIGTERM and was killed")
    if problems:
        problems[-1] += "\nserver output:\n" + log.read_text(encoding="utf-8", errors="replace").rstrip()
    return problems


def main():
    if os.name != "posix":
        print("PeelSight runs on POSIX systems only. Run this check on Linux or macOS.")
        return 1
    try:
        dist = metadata.distribution(DISTRIBUTION)
    except metadata.PackageNotFoundError:
        print(f"{DISTRIBUTION} is not installed in this Python environment ({sys.executable}).")
        print("Install the built wheel first, then run this file with that environment's Python.")
        return 1
    site = Path(dist.locate_file("")).resolve()
    paths = package_files(dist)
    modules, left_out = modules_to_import(paths)
    if not modules or any(path.name.startswith("__editable__") for path in paths):
        print("The installed package holds no copy of the code. An editable install (pip install -e) is not a real install.")
        return 1
    print(f"PeelSight {dist.version}, installed copy in {site}\n")
    scripts = Path(sysconfig.get_path("scripts"))
    commands = sorted(entry.name for entry in dist.entry_points if entry.group == "console_scripts")
    results = []
    with tempfile.TemporaryDirectory(prefix="peelsight-install-check-") as temporary:
        work = Path(temporary)
        failures = {}
        for module in modules:
            reason = import_failure(module, work)
            if reason:
                failures[module] = reason
        expected = load_expected()
        problems = import_problems(failures, modules, expected)
        listed = sum(1 for module, reason in failures.items() if expected.get(module) == reason)
        results.append(("imports", f"{len(modules) - len(failures)} modules import, {listed} cannot and are listed "
                        f"({left_out} test and __main__ files are not imported)", problems))
        count, problems = file_problems(paths, site)
        results.append(("files", f"{len(paths)} packaged files equal the checkout, {count} of them dashboard "
                        "and knowledge files", problems))
        results.append(("commands", f"{', '.join(commands)} answer --help", command_problems(commands, scripts, work)))
        results.append(("startup", "setup and preflight pass, the server answers on loopback and stops cleanly",
                        startup_problems(scripts, work)))

    for name, summary, problems in results:
        print(f"{'FAIL' if problems else 'ok  '} {name:9}{f'{len(problems)} problems' if problems else summary}")
    total = sum(len(problems) for _name, _summary, problems in results)
    print(f"\n{len(results)} checks, {total} problems")
    for name, _summary, problems in results:
        for problem in problems:
            print(f"\n{name}: {problem}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
