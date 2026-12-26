"""5.3 Part B (D12): Agent Skills folder/zip (SKILL.md + optional scripts/, references/, assets/) -> an UNSIGNED
pack v2 draft. The result goes through the same preview / approve / install path as any pack (A4).

Never fetches a URL, never executes anything. Mapping:
- SKILL.md frontmatter (``name``, ``description``) -> pack id / name; the Markdown instructions -> a prompt template
  used by one agent node (third-party text: scanned with the KB poisoning signals + the instruction-smuggling check,
  every hit with its file and line; the text stays UNTRUSTED like any template);
- references/ and assets/ text files -> KB seed documents (UNTRUSTED); non-text assets are listed as skipped;
- scripts/*.py -> one DISABLED node per script: an agent node whose only tool is python_exec (python_exec is an
  agent tool, never a flow step), not connected to the flow so it never runs, code shown for review; shell and other scripts are listed as
  "not convertible";
- capabilities the instructions mention -> proposed catalog tools on the agent node (each keeps its normal sink rules:
  the publish gate and the runtime monitor decide); anything else -> "not supported", never guessed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Optional

import yaml

from agentos.packs.manifest import SCHEMA, build_pack_bytes
from agentos.packs.reader import PackReadError, read_zip, suffix
from agentos.packs.smuggling import scan

TOOL_MAP: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"\b(send|write|draft|reply)\w*\b[^.\n]{0,40}\b(e-?mails?|mail)\b|\be-?mail (it|them|the)\b", re.I),
     "send_email", "email"),
    (re.compile(r"\bslack\b", re.I), "send_slack", "Slack message"),
    (re.compile(r"\b(fetch|download|http|https|web ?page|url|api call|rest api)\b", re.I), "fetch_url", "HTTP fetch"),
    (re.compile(r"\b(write|save|create)\w*\b[^.\n]{0,30}\bfiles?\b", re.I), "file_write", "file write (sandbox)"),
    (re.compile(r"\b(read|open|load)\w*\b[^.\n]{0,30}\bfiles?\b", re.I), "file_read", "file read (sandbox)"),
    (re.compile(r"\b(shell|bash|terminal|command line|powershell)\b", re.I), "shell_exec", "shell (sandbox)"),
    (re.compile(r"\b(run|execute)\w*\b[^.\n]{0,30}\b(python|script)\b", re.I), "python_exec", "Python (sandbox)"),
    (re.compile(r"\b(calculate|compute|arithmetic)\b", re.I), "calculator", "calculator"),
]
UNSUPPORTED: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(browser|click|navigate to|screenshot|playwright|selenium)\b", re.I), "browser automation"),
    (re.compile(r"\b(sql|database|postgres|mysql|mongodb)\b", re.I), "database access"),
    (re.compile(r"\b(git|github|pull request|commit)\b", re.I), "git / GitHub (use the github_issue sink by hand)"),
    (re.compile(r"\b(calendar|meeting invite)\b", re.I), "calendar"),
    (re.compile(r"\b(payment|charge|invoice|stripe)\b", re.I), "payments"),
    (re.compile(r"\b(generate|create)\w*\b[^.\n]{0,20}\b(image|picture|diagram)s?\b", re.I), "image generation"),
    (re.compile(r"\b(pdf|docx|xlsx|pptx)\b", re.I), "office / PDF file processing"),
]
SINK_TOOLS = {"send_email", "send_slack", "file_write"}
_SLUG = re.compile(r"[^a-z0-9_-]+")


@dataclass
class SkillImport:
    pack_bytes: bytes
    report: dict[str, Any] = field(default_factory=dict)


def _slug(s: str) -> str:
    return _SLUG.sub("-", s.strip().lower()).strip("-")[:48] or "skill"


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str, int]:
    """(frontmatter, body, line offset of the body). SKILL.md must start with a '---' YAML block."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise PackReadError("bad_skill", "SKILL.md must start with YAML frontmatter ('---')")
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            try:
                fm = yaml.safe_load("\n".join(lines[1:i])) or {}
            except yaml.YAMLError:
                raise PackReadError("bad_skill", "SKILL.md frontmatter is not valid YAML") from None
            if not isinstance(fm, dict):
                raise PackReadError("bad_skill", "SKILL.md frontmatter must be a mapping")
            return fm, "\n".join(lines[i + 1:]), i + 1
    raise PackReadError("bad_skill", "SKILL.md frontmatter is not closed ('---')")


def _strip_root(names: list[str]) -> str:
    """'' when SKILL.md is at the top, else the single top folder that holds it (a zipped skill folder)."""
    if "SKILL.md" in names:
        return ""
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    if len(tops) == 1:
        top = next(iter(tops))
        if f"{top}/SKILL.md" in names:
            return top + "/"
    raise PackReadError("bad_skill", "no SKILL.md at the top of the upload (or in its single top folder)")


def import_skill(data: bytes, *, pack_id: Optional[str] = None) -> SkillImport:
    res = read_zip(data, keep_scripts=True, skip_unsupported=True)
    names = sorted(set(res.files) | set(res.scripts) | set(res.skipped))
    root = _strip_root(names)

    def rel(n: str) -> str:
        return n[len(root):]

    files = {rel(n): b for n, b in res.files.items() if n.startswith(root)}
    scripts = {rel(n): b for n, b in res.scripts.items() if n.startswith(root)}
    skipped = sorted(rel(n) for n in res.skipped if n.startswith(root))
    skill_text = files["SKILL.md"].decode("utf-8")
    fm, body, _ = _split_frontmatter(skill_text)
    name, desc = fm.get("name"), fm.get("description")
    if not isinstance(name, str) or not name.strip() or not isinstance(desc, str) or not desc.strip():
        raise PackReadError("bad_skill", "SKILL.md frontmatter needs a 'name' and a 'description'")
    slug = _slug(name)
    pid = pack_id or f"skill-{slug}"[:64]

    findings = [{"file": "SKILL.md", **h} for h in scan(skill_text)]
    kb_files: dict[str, bytes] = {}
    for path, b in sorted(files.items()):
        if path.startswith(("references/", "assets/")):
            kb_files[f"kb/{path}"] = b
            findings += [{"file": path, **h} for h in scan(b.decode("utf-8"))]
    other = sorted(p for p in files if p != "SKILL.md" and not p.startswith(("references/", "assets/")))

    tools, tool_report = [], []
    for rx, tool, label in TOOL_MAP:
        m = rx.search(body)
        if m and tool not in tools:
            tools.append(tool)
            line = skill_text.count("\n", 0, skill_text.find(m.group(0))) + 1 if m.group(0) in skill_text else None
            tool_report.append({"capability": label, "tool": tool, "sink": tool in SINK_TOOLS, "line": line,
                                "note": "proposed: normal sink rules apply at publish and run time"})
    unsupported = sorted({label for rx, label in UNSUPPORTED if rx.search(body)})

    template_path = f"templates/{slug}.md"
    nodes: dict[str, Any] = {
        "trig": {"id": "trig", "type": "manual_trigger", "config": {}},
        "skill": {"id": "skill", "type": "agent", "config": {
            "role": name.strip()[:200], "goal": desc.strip()[:1000], "template_id": template_path,
            "tools": tools, "allow_delegation": False, "allow_code_execution": False}},
    }
    script_report = []
    for i, (path, b) in enumerate(sorted(scripts.items())):
        text = b.decode("utf-8", errors="replace")
        if suffix(path) == ".py" and path.startswith("scripts/"):
            nid = f"script_{i + 1}"
            # python_exec is an agent tool, never a flow step (the engine refuses it): one DISCONNECTED agent node per
            # script with only that sandboxed tool and the code shown; it can only run after a builder wires it in
            nodes[nid] = {"id": nid, "type": "agent", "config": {
                "role": f"Script {path}"[:200], "goal": "Run the reviewed script below in the sandbox (no network).",
                "backstory": f"Imported from {path}. Review before connecting this node.\n```python\n{text}\n```",
                "tools": ["python_exec"], "allow_delegation": False, "allow_code_execution": False}}
            script_report.append({"path": path, "kind": "python", "converted": True, "node": nid,
                                  "state": "disabled (agent node with only python_exec, not connected; sandboxed)",
                                  "code": text})
        else:
            script_report.append({"path": path, "kind": suffix(path).lstrip("."), "converted": False,
                                  "reason": "shell and other scripts are not convertible", "code": text})
        findings += [{"file": path, **h} for h in scan(text)]
    flow = {"id": f"{slug.replace('-', '_')}_skill"[:64], "name": f"Skill: {name.strip()}"[:200],
            "entrypoint": "trig", "nodes": nodes,
            "edges": [{"source": "trig", "target": "skill", "arg_mapping": {"task": "payload"}}]}
    flow_path = f"flows/{flow['id']}.json"
    test = {"cases": [{"flow_id": flow["id"], "name": "imported skill runs in MOCK", "input": {"text": "hello"},
                       "mock_responses": {"skill": "MOCK skill answer."},
                       "expectations": [{"kind": "status", "equals": "succeeded"}]}]}
    pack_files = {flow_path: json.dumps(flow, indent=2).encode("utf-8"),
                  template_path: body.strip().encode("utf-8") + b"\n",
                  f"flowtests/{flow['id']}.json": json.dumps(test, indent=2).encode("utf-8"), **kb_files}
    manifest = {"schema": SCHEMA, "id": pid, "name": f"{name.strip()} (imported skill)"[:200], "version": "0.1.0",
                "publisher": "imported Agent Skill (unsigned)", "description": desc.strip()[:4000],
                "license": str(fm.get("license") or "UNKNOWN")[:100], "flows": [flow_path],
                "templates": [template_path], "kb_docs": sorted(kb_files), "flowtests": [f"flowtests/{flow['id']}.json"],
                "model_requirements": [{"flow": flow["id"], "node": "skill",
                                        "capabilities": ["tool-calling"] if tools else []}]}
    report = {"skill": {"name": name, "description": desc, "frontmatter_keys": sorted(fm)},
              "findings": sorted(findings, key=lambda f: (f["file"], f["line"])), "tools": tool_report,
              "unsupported": unsupported, "scripts": script_report, "kb_docs": sorted(kb_files),
              "skipped_assets": skipped, "ignored_files": other, "flow": flow["id"]}
    return SkillImport(pack_bytes=build_pack_bytes(manifest, pack_files), report=report)


def folder_to_zip(path: str) -> bytes:
    """CLI / tests: zip a local skill folder (regular files only; symlinks refused) so it takes the same checks."""
    import io
    import os
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                if os.path.islink(full):
                    raise PackReadError("special_file", f"symlink {fn!r}")
                arc = PurePosixPath(*os.path.relpath(full, path).split(os.sep)).as_posix()
                with open(full, "rb") as fh:
                    zf.writestr(arc, fh.read())
    return buf.getvalue()
