"""Vercel serverless entrypoint.

The real application stays in app.py so it can also run locally with:
    py app.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import Handler as handler  # noqa: E402,F401
