"""
conftest.py — project root
Ensures the workspace root is on sys.path so that the `lambdas` package
is importable by pytest without requiring an editable install.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
