"""Compatibility entry point for strict benchmark inference; PCAP is unvalidated."""

from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.inference.predict import main


if __name__ == "__main__":
    main()
