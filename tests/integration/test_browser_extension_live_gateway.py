import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXTENSION_DIR = ROOT / "apps" / "browser extension"


@pytest.mark.skipif(
    shutil.which("npm") is None
    or shutil.which("node") is None
    or not EXTENSION_DIR.is_dir(),
    reason="Node.js, npm, and the browser extension project are required",
)

def test_browser_extension_suite_against_live_gateway(live_gateway_url):
    env = os.environ.copy()
    env["FIREWAML_TEST_GATEWAY_URL"] = live_gateway_url

    result = subprocess.run(
        ["npm", "test"],
        cwd=EXTENSION_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        shell=os.name == "nt",
    )

    combined = f"{result.stdout}\n{result.stderr}"
    assert result.returncode == 0, combined
    assert "fail 0" in combined
    assert "skipped 0" in combined
    assert "extension gateway client works against the live local FirewaML gateway" in combined
