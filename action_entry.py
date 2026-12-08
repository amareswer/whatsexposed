"""Trusted launcher for the GitHub Action.

Run as `python3 -I action_entry.py`. Isolated mode (-I) ignores PYTHON* variables and does not put the current directory
(the repository being scanned) or this script's directory on sys.path, so a file such as whatsexposed.py or json.py in the scanned
workspace can never be imported in place of the scanner or the standard library. The pinned source directory is added explicitly.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from whatsexposed.cli import main  # noqa: E402

sys.exit(main())
