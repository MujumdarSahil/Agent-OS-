"""Part 0 (5.5): killable child-process parser tests (MOCK, no network).

Covers:
- fake parser looping forever + spawning a grandchild -> killed at timeout, no orphan left;
- memory-hungry fake parser -> stopped by OS memory cap;
- concurrency limit (default 2) -> excess parses queue;
- minimal child environment (no secrets / AGENTOS_* leaked);
- stdout JSON size cap enforced;
- normal documents parse identically to in-process parsers.parse;
- zero child/orphan processes left after tests.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

import psutil
import pytest
import pytest_asyncio

from agentos.integrations.knowledge import parse_runner, parsers
from agentos.integrations.knowledge.service import KnowledgeService
from tests.unit.agentos.test_knowledge_4_5 import make_docx, make_pdf


def _wait_gone(pids: list[int], timeout: float = 2.0) -> list[int]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive = []
        for pid in pids:
            try:
                p = psutil.Process(pid)
                if p.is_running() and p.status() != psutil.STATUS_ZOMBIE:
                    alive.append(pid)
            except psutil.NoSuchProcess:
                pass
        if not alive:
            return []
        time.sleep(0.05)
    alive = []
    for pid in pids:
        try:
            p = psutil.Process(pid)
            if p.is_running() and p.status() != psutil.STATUS_ZOMBIE:
                alive.append(pid)
        except psutil.NoSuchProcess:
            pass
    return alive


@pytest_asyncio.fixture
async def storage(tmp_path, monkeypatch):
    from agentos.storage import open_storage

    monkeypatch.setenv("AGENTOS_MOCK_LLM", "1")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "agentos.config.yaml").write_text("preferred_tags: []\n", encoding="utf-8")
    s = await open_storage(str(proj), backend="file", vault_path=str(tmp_path / "vault.json"))
    yield s
    await s.close()


@pytest.mark.asyncio
async def test_loop_forever_fake_parser_killed_and_no_orphans(storage, tmp_path, monkeypatch):
    pid_file = tmp_path / "pids.json"
    fake_child = tmp_path / "fake_loop.py"
    fake_child.write_text(
        f"""
import json, os, subprocess, sys, time
_ = sys.stdin.buffer.read()
gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
with open({str(pid_file)!r}, "w", encoding="utf-8") as fh:
    json.dump([os.getpid(), gc.pid], fh)
    fh.flush()
while True:
    time.sleep(0.05)
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(parse_runner, "_CHILD_SCRIPT", fake_child)

    svc = KnowledgeService.for_storage(storage)
    await svc.create_kb(name="LoopKB")
    doc = await svc.upload("loopkb", "stuck.txt", b"hello", timeout_s=0.3)

    assert doc.status == "failed"
    assert "longer than 0.3 s" in (doc.error or "")
    assert pid_file.exists()
    pids = json.loads(pid_file.read_text(encoding="utf-8"))
    assert len(pids) == 2
    assert _wait_gone(pids, timeout=3.0) == []
    assert not psutil.Process().children(recursive=True)


@pytest.mark.asyncio
async def test_memory_hungry_fake_parser_stopped(storage, tmp_path, monkeypatch):
    fake_child = tmp_path / "fake_oom.py"
    fake_child.write_text(
        """
import json, sys
req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
mem = req.get("memory_bytes")
try:
    import resource
    if mem:
        _s, hard = resource.getrlimit(resource.RLIMIT_AS)
        target = int(mem) if hard == resource.RLIM_INFINITY else min(int(mem), hard)
        resource.setrlimit(resource.RLIMIT_AS, (target, hard))
except Exception:
    pass
chunks = []
try:
    for _ in range(32):
        chunks.append(bytearray(16 * 1024 * 1024))
    sys.stdout.buffer.write(json.dumps({"ok": True, "type": "txt", "pages": [[None, "ok"]], "page_count": None, "hidden": [], "exfil": []}).encode() + b"\\n")
except MemoryError:
    sys.stdout.buffer.write(json.dumps({"ok": False, "error_type": "ParseError", "error": "parsing exceeded the memory limit"}).encode() + b"\\n")
sys.stdout.buffer.flush()
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(parse_runner, "_CHILD_SCRIPT", fake_child)
    monkeypatch.setenv("AGENTOS_KB_PARSE_MEMORY_MB", "64")

    svc = KnowledgeService.for_storage(storage)
    await svc.create_kb(name="MemKB")
    doc = await svc.upload("memkb", "big.txt", b"data", timeout_s=5.0)
    assert doc.status == "failed"
    assert doc.chunk_count == 0
    assert not psutil.Process().children(recursive=True)


@pytest.mark.asyncio
async def test_concurrency_limit_holds(storage, tmp_path, monkeypatch):
    state_file = tmp_path / "conc.json"
    state_file.write_text(json.dumps({"active": 0, "max_active": 0}), encoding="utf-8")
    lock_file = tmp_path / "conc.lock"
    fake_child = tmp_path / "fake_conc.py"
    fake_child.write_text(
        f"""
import json, os, sys, time
req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
def with_lock(delta):
    while True:
        try:
            fd = os.open({str(lock_file)!r}, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            break
        except FileExistsError:
            time.sleep(0.005)
    try:
        st = json.load(open({str(state_file)!r}, encoding="utf-8"))
        st["active"] += delta
        if st["active"] > st["max_active"]:
            st["max_active"] = st["active"]
        with open({str(state_file)!r}, "w", encoding="utf-8") as fh:
            json.dump(st, fh)
    finally:
        os.unlink({str(lock_file)!r})

with_lock(1)
try:
    time.sleep(0.25)
finally:
    with_lock(-1)
out = {{"ok": True, "type": "txt", "pages": [[None, req["filename"]]], "page_count": None, "hidden": [], "exfil": []}}
sys.stdout.buffer.write((json.dumps(out) + "\\n").encode("utf-8"))
sys.stdout.buffer.flush()
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(parse_runner, "_CHILD_SCRIPT", fake_child)
    monkeypatch.setenv("AGENTOS_KB_PARSE_CONCURRENCY", "2")

    svc = KnowledgeService.for_storage(storage)
    await svc.create_kb(name="ConcKB")
    docs = await asyncio.gather(*[
        svc.upload("conckb", f"f{i}.txt", f"content {i}".encode("utf-8"), timeout_s=10.0)
        for i in range(4)
    ])
    assert all(d.status == "ready" for d in docs)
    st = json.loads(state_file.read_text(encoding="utf-8"))
    assert st["active"] == 0
    assert st["max_active"] <= 2
    assert not psutil.Process().children(recursive=True)


@pytest.mark.asyncio
async def test_minimal_env_no_secrets_leaked(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-canary-never-inherit")
    monkeypatch.setenv("AGENTOS_MASTER_KEY", "secret-master-key-never-inherit")
    monkeypatch.setenv("AGENTOS_API_TOKEN", "secret-api-token-never-inherit")

    fake_child = tmp_path / "fake_env.py"
    fake_child.write_text(
        """
import json, os, sys
_ = sys.stdin.buffer.read()
keys = sorted(os.environ.keys())
sys.stdout.buffer.write((json.dumps({"ok": True, "type": "txt", "pages": [[None, ",".join(keys)]], "page_count": None, "hidden": [], "exfil": []}) + "\\n").encode("utf-8"))
sys.stdout.buffer.flush()
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(parse_runner, "_CHILD_SCRIPT", fake_child)
    doc = await parse_runner.parse_in_subprocess("env.txt", b"hi", timeout_s=5.0)
    keys = set(doc.text.split(","))
    assert "OPENAI_API_KEY" not in keys
    assert "AGENTOS_MASTER_KEY" not in keys
    assert "AGENTOS_API_TOKEN" not in keys
    assert not any(k.startswith("AGENTOS_") for k in keys)


@pytest.mark.asyncio
async def test_stdout_size_cap_enforced(tmp_path, monkeypatch):
    fake_child = tmp_path / "fake_big_out.py"
    fake_child.write_text(
        """
import json, sys
_ = sys.stdin.buffer.read()
sys.stdout.buffer.write((json.dumps({"ok": True, "type": "txt", "pages": [[None, "x" * 10000]], "page_count": None, "hidden": [], "exfil": []}) + "\\n").encode("utf-8"))
sys.stdout.buffer.flush()
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(parse_runner, "_CHILD_SCRIPT", fake_child)
    with pytest.raises(parsers.ParseError, match="size limit"):
        await parse_runner.parse_in_subprocess("big.txt", b"hi", timeout_s=5.0, max_stdout_bytes=512)
    assert not psutil.Process().children(recursive=True)


@pytest.mark.asyncio
async def test_normal_documents_parse_identically_in_subprocess():
    samples = [
        ("a.txt", "héllo world".encode("utf-8")),
        ("a.md", b"# Title\n\nParagraph."),
        ("a.csv", b"name,days\nannual,25\n"),
        ("a.html", b"<html><body><p>Leave policy</p><script>bad()</script></body></html>"),
        ("a.pdf", make_pdf(["Page one", "Page two"])),
        ("a.docx", make_docx("<w:p><w:r><w:t>Hello DOCX</w:t></w:r></w:p>")),
    ]
    for name, raw in samples:
        in_proc = parsers.parse(name, raw)
        sub_proc = await parse_runner.parse_in_subprocess(name, raw, timeout_s=10.0)
        assert sub_proc.type == in_proc.type
        assert sub_proc.pages == in_proc.pages
        assert sub_proc.page_count == in_proc.page_count
        assert sub_proc.hidden == in_proc.hidden
        assert sub_proc.exfil == in_proc.exfil
    assert not psutil.Process().children(recursive=True)
