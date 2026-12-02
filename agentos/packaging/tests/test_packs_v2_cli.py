"""5.3 Part A (MOCK, temp dirs only): `agentos pack build|sign|verify|inspect|keygen` for v2; v1 stays readable."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from agentos.cli.main import app
from agentos.packaging.tests import pack_fixtures as pf

runner = CliRunner()


def _src(tmp_path):
    src = tmp_path / "src"
    for name, data in pf.files().items():
        p = src.joinpath(*name.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    (src / "manifest.json").write_text(json.dumps(pf.manifest()), encoding="utf-8")
    return src


def test_build_sign_verify_inspect_round_trip(tmp_path):
    src = _src(tmp_path)
    out = tmp_path / "support.agentpack"
    r = runner.invoke(app, ["pack", "build", str(src), "--output", str(out)])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["pack", "verify", str(out)])
    assert r.exit_code == 0 and "UNSIGNED" in r.output
    keys = tmp_path / "keys"
    r = runner.invoke(app, ["pack", "keygen", "--out", str(keys)])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["pack", "sign", str(out), "--key", str(keys / "pack_signing_key.pem")])
    assert r.exit_code == 0, r.output
    r = runner.invoke(app, ["pack", "verify", str(out)])
    assert r.exit_code == 0 and "SIGNED BY UNKNOWN KEY" in r.output
    r = runner.invoke(app, ["pack", "verify", str(out), "--trusted-key", str(keys / "pack_signing_key.pub")])
    assert r.exit_code == 0 and "SIGNED BY TRUSTED PUBLISHER" in r.output
    r = runner.invoke(app, ["pack", "inspect", str(out)])
    assert r.exit_code == 0 and '"agentpack/2"' in r.output and '"signed": true' in r.output
    # tampering after signing is refused
    tampered = tmp_path / "t.agentpack"
    tampered.write_bytes(pf.rewrite(out.read_bytes(), {"kb/faq.md": b"changed"}))
    r = runner.invoke(app, ["pack", "verify", str(tampered)])
    assert r.exit_code == 1 and "hash_mismatch" in r.output


def test_build_refuses_executables(tmp_path):
    src = _src(tmp_path)
    (src / "tools").mkdir()
    (src / "tools" / "x.py").write_text("print(1)", encoding="utf-8")
    m = pf.manifest(templates=["templates/summary.md", "tools/x.py"])
    (src / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    r = runner.invoke(app, ["pack", "build", str(src), "--output", str(tmp_path / "x.agentpack")])
    assert r.exit_code == 1 and "executable_file" in r.output


def test_keygen_refuses_repo(tmp_path):
    from agentos.packs.signing import repo_root

    r = runner.invoke(app, ["pack", "keygen", "--out", str(repo_root() / "keys-should-not-exist")])
    assert r.exit_code == 1 and "REFUSED" in r.output
    assert not (repo_root() / "keys-should-not-exist").exists()


def test_v1_pack_inspect_is_read_only_with_warning(tmp_path):
    v1 = tmp_path / "old.agentpack"
    v1.write_bytes(pf.raw_zip([("manifest.json", json.dumps({"name": "old", "version": "1.0.0",
                                                             "contents": {"agents": ["a"]}}).encode())]))
    r = runner.invoke(app, ["pack", "inspect", str(v1)])
    assert r.exit_code == 0 and "DEPRECATED" in r.output and "v1" in r.output
