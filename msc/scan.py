"""Static scan of pickle-based model files, without loading them.

Loading a pickle runs code. This walks the opcodes and reports imports that
can execute commands. It is a second line: the policy refuses pickle formats
outright, whatever the scan says.
"""
from __future__ import annotations

import pickletools
import zipfile
from pathlib import Path

DANGEROUS = {("os", "system"), ("posix", "system"), ("nt", "system"), ("subprocess", "Popen"),
             ("subprocess", "call"), ("subprocess", "run"), ("subprocess", "check_output"),
             ("builtins", "eval"), ("builtins", "exec"), ("builtins", "__import__"), ("builtins", "compile"),
             ("socket", "socket"), ("runpy", "run_path"), ("webbrowser", "open")}
PICKLE_MAGIC = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")


def is_pickle(path: Path) -> bool:
    head = Path(path).read_bytes()[:2]
    return head in PICKLE_MAGIC or zipfile.is_zipfile(path)  # torch .pt files are zip archives of pickles


def _globals(data: bytes) -> list[tuple[str, str]]:
    found, strings = [], []
    for op, arg, _ in pickletools.genops(data):
        if op.name == "GLOBAL":
            mod, name = arg.split(" ", 1)
            found.append((mod, name))
        elif op.name in {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8"}:
            strings.append(arg)
        elif op.name == "STACK_GLOBAL" and len(strings) >= 2:
            found.append((strings[-2], strings[-1]))
    return found


def scan(path: Path) -> list[str]:
    path = Path(path)
    blobs = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            blobs = [z.read(n) for n in z.namelist() if n.endswith(".pkl")]
    else:
        blobs = [path.read_bytes()]
    issues = []
    for blob in blobs:
        try:
            for mod, name in _globals(blob):
                if (mod, name) in DANGEROUS:
                    issues.append(f"imports {mod}.{name}")
        except Exception as exc:  # noqa: BLE001  malformed pickle is itself suspicious
            issues.append(f"unparseable pickle: {type(exc).__name__}")
    return sorted(set(issues))
