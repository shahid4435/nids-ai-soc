"""Small directory-backed store: raw capture + JSON records + digest manifest."""

import hashlib
import json
import os
from pathlib import Path
import shutil

from .persistence import atomic_write, sync_directory

from .schema import SCHEMA, encode, validate


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class DirectoryStore:
    """Refuse overwrite. Manifest written last marks a complete saved capture.

    Digests detect accidental alteration, not adversarial rewriting of an entire
    store. The original source is untouched; the stored raw copy retains payloads.
    """

    def __init__(self, directory):
        self.directory = Path(directory)

    def save(self, bundle, source):
        validate(bundle)
        if file_sha256(source) != bundle["capture"]["sha256"]:
            raise ValueError("Capture changed before persistence")
        self.directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        sync_directory(self.directory.parent)
        raw = self.directory / "capture.pcap"
        descriptor = os.open(raw, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as stream, Path(source).open('rb') as original:
            shutil.copyfileobj(original, stream)
            stream.flush()
            os.fsync(stream.fileno())
        if file_sha256(raw) != bundle["capture"]["sha256"]:
            raise ValueError("Capture changed during persistence; store is incomplete")
        records = self.directory / "records.json"
        atomic_write(records, encode(bundle), replace=False)
        manifest = dict(schema_version=SCHEMA, records_sha256=file_sha256(records),
                        capture_sha256=file_sha256(raw), capture_id=bundle["capture"]["capture_id"])
        atomic_write(self.directory / "manifest.json", encode(manifest), replace=False)

    def load(self):
        manifest = json.loads((self.directory / "manifest.json").read_bytes())
        if manifest["schema_version"] != SCHEMA:
            raise ValueError("Unsupported storage schema")
        if file_sha256(self.directory / "records.json") != manifest["records_sha256"]:
            raise ValueError("Stored records digest mismatch")
        if file_sha256(self.directory / "capture.pcap") != manifest["capture_sha256"]:
            raise ValueError("Stored raw capture digest mismatch")
        bundle = validate(json.loads((self.directory / "records.json").read_bytes()))
        if (bundle["capture"]["sha256"] != manifest["capture_sha256"]
                or bundle["capture"]["capture_id"] != manifest["capture_id"]):
            raise ValueError("Manifest provenance mismatch")
        return bundle
