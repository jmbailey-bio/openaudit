from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import pytest
import yaml

from openaudit import _issuer, __version__
from openaudit.cli import main

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME",str(tmp_path))
    monkeypatch.delenv("OPENAUDIT_LICENSE_KEY",raising=False)


def test_distribution_identity(capsys):
    assert __version__ == "1.0.0"
    pub = bytes.fromhex(_issuer.OA1_PUBLIC_KEY_HEX)
    assert hashlib.sha256(pub).hexdigest() == "cd20f0f13de7929027296298e10cd7983d00cee3ba8efd8c56156b7dfdd4862d"
    Ed25519PublicKey.from_public_bytes(pub).verify(
        bytes.fromhex("0b308f443a96dacc4c0c5a71a9f842d72feb93ee8b3d7d3dbbb6bf2220df04c03845db885e595d31092c7644f5ddc5cb8f4619ac2f90c7801fd6d7721a94fb05"),
        bytes.fromhex("4f70656e4175646974206c6f63616c20706f7373657373696f6e20636865636b206f6e6c793a20b831ce360c6a94149598a99c5a0c600bda4a654a9a08e1b0a565260a3243ccfd"),
    )
    assert main(["--license-status"]) == 0
    assert json.loads(capsys.readouterr().out) == dict(tier="free",valid=False,paid_modules=False,expires_at=None)


def test_local_reports_and_baseline(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src/"app.py").write_text("import tempfile\ntempfile.mktemp()\nraise SystemExit(77)\n")
    sarif = tmp_path / "results.sarif"
    evidence = tmp_path / "evidence.json"
    assert main([str(src),"--sarif",str(sarif),"--json",str(evidence)]) == 1
    assert main(["--verify",str(sarif)]) == 0
    assert json.loads(sarif.read_bytes())["version"] == "2.1.0"
    assert main([str(src),"--baseline",str(evidence)]) == 0
    sarif.write_bytes(b"changed")
    assert main(["--verify",str(sarif)]) == 2


def test_synthetic_clean(tmp_path):
    (tmp_path/"app.py").write_text("def add(a, b):\n    return a+b\n")
    assert main([str(tmp_path)]) == 0


def test_release_is_explicit():
    flow = yaml.load((ROOT/".github/workflows/release.yml").read_bytes(), Loader=yaml.BaseLoader)
    assert set(flow["on"]) == {"workflow_dispatch"}
    publisher = flow["jobs"]["pypi-publish"]
    assert publisher["environment"] == "pypi" and publisher["permissions"] == {"id-token":"write"}
    assert "APPROVED_FREE_SHA" in flow["jobs"]["build"]["if"] and "owner-cleared" in publisher["if"]
    uses = [step["uses"] for job in flow["jobs"].values() for step in job["steps"] if "uses" in step]
    assert len(uses) == 5 and all(re.fullmatch("[a-z0-9/-]+@[a-f0-9]{40}",x) for x in uses)


def test_public_action():
    action = yaml.load((ROOT/"action.yml").read_bytes(), Loader=yaml.BaseLoader)
    assert action["runs"]["using"] == "composite"
    assert set(action["inputs"]) == {"baseline","target","fail-on-findings","sarif-output","fail-on"}
    assert "--no-index" in action["runs"]["steps"][1]["run"]
    for step in action["runs"]["steps"]:
        assert "uses" not in step and "OPENAUDIT_LICENSE_KEY" not in step["run"]
        subprocess.run(["bash","-n"], input=step["run"], text=True, check=True)


@pytest.mark.parametrize("path",["unexpected", "../escape", "openaudit/extra.py"])
def test_unknown_file_blocked(path):
    spec = importlib.util.spec_from_file_location("check_free", ROOT/"tools/check_free.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    with pytest.raises(RuntimeError):
        audit.member(path,b"",set(),audit.WHEEL,root=ROOT)
