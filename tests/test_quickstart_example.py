"""The quickstart shows the raw minor-unit integer beside its human-readable amount."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_quickstart_shows_one_raw_atto_beside_exact_approval_text():
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "quickstart.py")],
        capture_output=True, text=True, env=env, cwd=str(ROOT), timeout=60,
    )
    assert p.returncode == 0, p.stderr
    lines = p.stdout.splitlines()
    text_i = next(i for i, line in enumerate(lines) if "Approve #" in line)
    human_i = next(i for i, line in enumerate(lines) if "1 raw = 0.000000001 ATTO" in line)
    verdict_i = next(i for i, line in enumerate(lines) if "honest charge" in line and "ALLOW" in line)
    assert "pay 1 ATTO to vendor-1" in lines[text_i]
    assert human_i == text_i + 1, lines
    assert text_i < verdict_i
    assert "1 raw = 0.000000001 ATTO" in lines[human_i]
    assert "human" in lines[human_i].lower()
