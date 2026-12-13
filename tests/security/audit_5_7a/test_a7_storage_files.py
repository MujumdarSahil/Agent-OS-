"""5.7a area 7: storage & files: path traversal, upload limits, hostile zips/tars, atomic writes, audit chain
truncation / rollback (MOCK, temp home)."""

from __future__ import annotations

import io
import json
import shutil
import tarfile
import zipfile

import pytest
from httpx import ASGITransport, AsyncClient

from .conftest import PASSWORD, accepted


def client(app, **headers) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://localhost",
                       headers={"Host": "localhost", **headers})


async def admin_pat(app):
    await app.state.access.create_user("root", None, "admin", PASSWORD)
    u = await app.state.access.find_user("root")
    raw, _ = await app.state.access.create_token(u["id"], "t", 1)
    return raw


def _zip(entries: dict[str, bytes], symlink: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in entries.items():
            z.writestr(n, d)
        if symlink:
            zi = zipfile.ZipInfo(symlink)
            zi.external_attr = (0o120777 << 16)
            z.writestr(zi, "/etc/passwd")
    return buf.getvalue()


MANIFEST = json.dumps({"schema": 2, "id": "evil", "name": "Evil", "version": "1.0.0", "publisher": "x",
                       "flows": []}).encode()


@pytest.mark.parametrize("entries,sym", [
    ({"manifest.json": MANIFEST, "../../outside.txt": b"x"}, None),
    ({"manifest.json": MANIFEST, "/abs/outside.txt": b"x"}, None),
    ({"manifest.json": MANIFEST, "C:\\Windows\\x.txt": b"x"}, None),
    ({"manifest.json": MANIFEST}, "flows/link.json"),
    ({"manifest.json": MANIFEST, "flows/a.json": b"{}", "FLOWS/A.json": b"{}"}, None),
    ({"manifest.json": MANIFEST, "kb/bomb.md": b"A" * (200 * 1024 * 1024)}, None),
])
def test_f1_pack_zip_hostile_entries_refused(entries, sym):
    from agentos.packs.reader import PackReadError, read_zip

    with pytest.raises(PackReadError):
        read_zip(_zip(entries, sym))


@pytest.mark.parametrize("name", ["../../../etc/evil", "/abs/evil", "C:/evil", "a/../../evil", "..\\..\\evil",
                                  "evil\x00.json"])
def test_f2_backup_archive_member_names_validated(name):
    from agentos.storage.backup import archive

    with pytest.raises(Exception):
        archive._validate_arcname(name)


def test_f3_backup_restore_refuses_traversal_tar(tmp_path):
    """A forged backup (no valid manifest HMAC, traversal member) must not write outside the target."""
    from agentos.storage.backup import archive

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"pwned"
        ti = tarfile.TarInfo("../../escaped.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        m = json.dumps({"format": "agentos-backup", "files": {}}).encode()
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(m)
        tf.addfile(ti, io.BytesIO(m))
    with pytest.raises(Exception):
        archive._parse_and_verify_archive(buf.getvalue(), None)
    assert not (tmp_path.parent / "escaped.txt").exists()


@pytest.mark.asyncio
async def test_f4_kb_upload_filename_traversal_and_size(project, tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTOS_DATA_DIR", str(tmp_path / "data"))
    from agentos_server.app import create_app

    app = create_app(str(project))
    tok = await admin_pat(app)
    async with app.router.lifespan_context(app):
        async with client(app, Authorization=f"Bearer {tok}") as c:
            r = await c.post("/api/v2/knowledge", json={"name": "kb1", "description": "d"})
            assert r.status_code in (200, 201), r.text
            kb_id = r.json().get("id") or r.json().get("kb", {}).get("id")
            for name in ("../../../../escape57a.md", "..\\..\\escape57a.md", "/escape57a.md", "C:/escape57a.md"):
                await c.post(f"/api/v2/knowledge/{kb_id}/documents", params={"filename": name},
                             content=b"# hello\nsome text")

            async def chunked():
                for _ in range(22):
                    yield b"A" * (1024 * 1024)

            r = await c.post(f"/api/v2/knowledge/{kb_id}/documents", params={"filename": "big.md"}, content=chunked())
            assert r.status_code == 413
    escaped = [p for p in tmp_path.parent.rglob("escape57a.md")]
    assert all(str(tmp_path / "data") in str(p) or str(project) in str(p) for p in escaped), escaped


def test_f5_atomic_write_never_leaves_a_torn_file(tmp_path, monkeypatch):
    from agentos.storage import atomic

    target = tmp_path / "state.json"
    atomic.atomic_write_text(target, '{"v": 1}\n')

    def boom(*a, **k):
        raise OSError("disk full during replace")

    monkeypatch.setattr(atomic, "replace_with_retry", boom)
    with pytest.raises(OSError):
        atomic.atomic_write_text(target, '{"v": 2, "big": "' + "x" * 100000 + '"}\n')
    assert json.loads(target.read_text()) == {"v": 1}
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"], "temp file left behind"


async def _audit_app(project):
    from agentos_server.app import create_app

    app = create_app(str(project))
    for i in range(5):
        await app.state.audit.record("test.event", "thing", f"t{i}")
    assert _ok(await app.state.audit.verify())
    return app


def _ok(res: dict) -> bool:
    return res.get("status") == "ok"


@pytest.mark.asyncio
async def test_f6_audit_truncation_and_edit_detected(project):
    app = await _audit_app(project)
    log = project / ".agentos" / "audit" / "audit.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines()
    log.write_text("\n".join(lines[:-2]) + "\n", encoding="utf-8")  # truncate the tail
    assert not _ok(await app.state.audit.verify())
    log.write_text("\n".join(lines).replace('"t1"', '"tX"') + "\n", encoding="utf-8")  # edit an entry
    assert not _ok(await app.state.audit.verify())


@pytest.mark.asyncio
@accepted("F06", "restoring an older copy of BOTH the audit folder and the anchor file rolls the audit log back "
                "undetected (no external monotonic counter)")
async def test_f7_audit_full_rollback_detected(project, tmp_path):
    app = await _audit_app(project)
    audit_dir = project / ".agentos" / "audit"
    anchor = project / ".agentos" / "state" / "audit_anchor.json"
    snap = tmp_path / "snap"
    shutil.copytree(audit_dir, snap / "audit")
    shutil.copy2(anchor, snap / "anchor.json")
    for i in range(3):
        await app.state.audit.record("secret.action", "thing", f"later{i}")
    shutil.rmtree(audit_dir)
    shutil.copytree(snap / "audit", audit_dir)
    shutil.copy2(snap / "anchor.json", anchor)
    app2 = (await _fresh(project))
    assert not _ok(await app2.state.audit.verify()), "rollback of audit + anchor was not detected"


async def _fresh(project):
    from agentos_server.app import create_app

    return create_app(str(project))
