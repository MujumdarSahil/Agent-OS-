"""5.3 (D3, D4): safe reading of a .agentpack v2 or an Agent Skills zip.

Nothing is extracted to disk. The reader looks at the zip metadata first and refuses, with a specific error code:
absolute paths, drive letters, backslashes, ``..`` segments, symlinks and other special files, duplicate names,
case-insensitive collisions, too many files, a file or a total above the caps, a compression ratio above the cap
(zip bomb). Sizes are enforced while streaming (the sizes a zip declares are not trusted). Executable files are
refused by extension and by content (D4) unless the caller asks to keep scripts for review (SKILL.md importer: the
bytes are kept as text for display, never executed).
"""

from __future__ import annotations

import io
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Iterable, Optional

MAX_TOTAL_BYTES = 20 * 1024 * 1024
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 500
MAX_RATIO = 100  # uncompressed / compressed, per file
MAX_PATH_LEN = 255
MAX_DEPTH = 8

EXECUTABLE_EXTENSIONS = frozenset({
    ".py", ".pyc", ".pyo", ".pyw", ".pyz", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh",
    ".ps1", ".psm1", ".bat", ".cmd", ".com", ".exe", ".dll", ".so", ".dylib", ".jar", ".class", ".wasm", ".whl",
    ".egg", ".rb", ".pl", ".php", ".lua", ".vbs", ".scr", ".msi", ".app", ".bin", ".elf", ".node",
})
SCRIPT_EXTENSIONS = frozenset({".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".rb", ".pl"})
TEXT_EXTENSIONS = frozenset({".json", ".md", ".markdown", ".txt", ".yaml", ".yml", ".csv"})
_MAGIC = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
          b"\xca\xfe\xba\xbe", b"\x00asm", b"PK\x03\x04")


class PackReadError(ValueError):
    """A specific refusal. ``code`` is stable (tests, UI); ``detail`` names the entry."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass
class Limits:
    max_total: int = MAX_TOTAL_BYTES
    max_file: int = MAX_FILE_BYTES
    max_files: int = MAX_FILES
    max_ratio: int = MAX_RATIO


@dataclass
class ReadResult:
    files: dict[str, bytes] = field(default_factory=dict)
    scripts: dict[str, bytes] = field(default_factory=dict)  # only when keep_scripts=True (never executed)
    skipped: list[str] = field(default_factory=list)  # only when skip_unsupported=True (non-text assets)


def check_name(name: str) -> str:
    """The entry name if it is a safe relative POSIX path, else PackReadError."""
    if not name or len(name) > MAX_PATH_LEN:
        raise PackReadError("bad_path", f"empty or too long path ({len(name or '')} chars)")
    if "\\" in name:
        raise PackReadError("bad_path", f"backslash in path {name!r}")
    if any(ord(c) < 32 for c in name):
        raise PackReadError("bad_path", f"control character in path {name!r}")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise PackReadError("absolute_path", f"absolute path {name!r}")
    parts = name.split("/")
    if any(p == ".." for p in parts):
        raise PackReadError("path_traversal", f"'..' in path {name!r}")
    if any(p in ("", ".") for p in parts):
        raise PackReadError("bad_path", f"empty or '.' segment in path {name!r}")
    if len(parts) > MAX_DEPTH:
        raise PackReadError("bad_path", f"path {name!r} nested deeper than {MAX_DEPTH}")
    return name


def _is_executable_content(data: bytes) -> bool:
    return data.startswith(b"#!") or any(data.startswith(m) for m in _MAGIC)


def suffix(name: str) -> str:
    return PurePosixPath(name).suffix.lower()


def is_script(name: str) -> bool:
    return suffix(name) in SCRIPT_EXTENSIONS


def read_zip(data: bytes, *, limits: Optional[Limits] = None, keep_scripts: bool = False,
             allowed_text: Iterable[str] = TEXT_EXTENSIONS, skip_unsupported: bool = False) -> ReadResult:
    """Read every regular file of a zip after the D3/D4 checks. ``keep_scripts`` (SKILL.md import only): script files
    are returned separately in ``scripts`` (shown for review, never run); other executables are still refused."""
    lim = limits or Limits()
    allowed = frozenset(allowed_text)
    if len(data) > lim.max_total:
        raise PackReadError("too_large", f"archive is {len(data)} bytes (cap {lim.max_total})")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise PackReadError("not_a_zip", "the upload is not a zip archive") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > lim.max_files:
            raise PackReadError("too_many_files", f"{len(infos)} entries (cap {lim.max_files})")
        seen_ci: dict[str, str] = {}
        regular: list[zipfile.ZipInfo] = []
        for info in infos:
            name = info.filename
            mode = (info.external_attr >> 16) & 0xFFFF
            if name.endswith("/"):
                check_name(name.rstrip("/"))
                continue
            check_name(name)
            ftype = stat.S_IFMT(mode)
            if ftype and ftype != stat.S_IFREG:  # no type bits (Windows / zipfile.writestr) = regular file
                kind = "symlink" if stat.S_ISLNK(mode) else "special file"
                raise PackReadError("special_file", f"{kind} {name!r}")
            if info.flag_bits & 0x1:
                raise PackReadError("encrypted_entry", f"encrypted entry {name!r}")
            low = name.casefold()
            if low in seen_ci:
                if seen_ci[low] == name:
                    raise PackReadError("duplicate_name", f"duplicate entry {name!r}")
                raise PackReadError("case_collision", f"{name!r} collides with {seen_ci[low]!r} (case-insensitive)")
            seen_ci[low] = name
            if info.file_size > lim.max_file:
                raise PackReadError("file_too_large", f"{name!r} is {info.file_size} bytes (cap {lim.max_file})")
            if info.compress_size and info.file_size / info.compress_size > lim.max_ratio:
                raise PackReadError("zip_bomb", f"{name!r} compression ratio above {lim.max_ratio}")
            regular.append(info)
        out = ReadResult()
        total = 0
        for info in regular:
            name = info.filename
            ext = suffix(name)
            if ext in EXECUTABLE_EXTENSIONS and not (keep_scripts and ext in SCRIPT_EXTENSIONS):
                raise PackReadError("executable_file", f"{name!r}: executable files are not allowed in a pack")
            buf = bytearray()
            with zf.open(info) as fh:  # streamed: never trust the declared size
                while True:
                    chunk = fh.read(64 * 1024)
                    if not chunk:
                        break
                    buf += chunk
                    total += len(chunk)
                    if len(buf) > lim.max_file:
                        raise PackReadError("file_too_large", f"{name!r} exceeds {lim.max_file} bytes")
                    if total > lim.max_total:
                        raise PackReadError("too_large", f"uncompressed total exceeds {lim.max_total} bytes")
                    if len(buf) / max(info.compress_size, 1) > lim.max_ratio and len(buf) > 64 * 1024:
                        raise PackReadError("zip_bomb", f"{name!r} compression ratio above {lim.max_ratio}")
            body = bytes(buf)
            if keep_scripts and ext in SCRIPT_EXTENSIONS:
                out.scripts[name] = body
                continue
            if _is_executable_content(body):
                raise PackReadError("executable_file", f"{name!r}: executable content (shebang or binary header)")
            if ext not in allowed and skip_unsupported:
                out.skipped.append(name)
                continue
            if ext not in allowed:
                raise PackReadError("unsupported_file_type", f"{name!r}: only {sorted(allowed)} files are allowed")
            try:
                body.decode("utf-8")
            except UnicodeDecodeError:
                if skip_unsupported:
                    out.skipped.append(name)
                    continue
                raise PackReadError("not_utf8", f"{name!r} is not UTF-8 text") from None
            out.files[name] = body
        return out
