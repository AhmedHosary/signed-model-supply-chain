"""Verify at load time. Like secure boot for models: nothing runs unless every check passes."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import model as mdl
from . import scan
from .bom import read_bom
from .signing import verify


class ModelRefused(Exception):
    pass


@dataclass
class Verdict:
    ok: bool
    model: str = ""
    version: str = ""
    signer: str = ""
    checks: list[tuple[str, bool, str]] = field(default_factory=list)


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("."))


def check(model_dir: Path, signature: Path, policy_path: Path) -> Verdict:
    policy = yaml.safe_load(Path(policy_path).read_text())
    base = Path(policy_path).parent
    v = Verdict(ok=False)

    def add(name: str, ok: bool, detail: str = "") -> bool:
        v.checks.append((name, ok, detail))
        return ok

    files = [p for p in Path(model_dir).iterdir() if p.is_file()]
    bad_ext = [p.name for p in files if p.suffix in policy["forbidden_extensions"]
               or p.suffix not in policy["allowed_extensions"]]
    pickles = [p.name for p in files if scan.is_pickle(p)]
    findings = [f"{p.name}: {i}" for p in files if p.name in pickles or p.suffix in policy["forbidden_extensions"]
                for i in scan.scan(p)]
    if not add("file formats", not bad_ext and not pickles,
               "; ".join(sorted(set(bad_ext + pickles)) + findings) or "safetensors/json only"):
        return v

    if not Path(signature).exists():
        add("signature", False, "no signature")
        return v
    signer = None
    errors = []
    for name, key in policy["trusted_signers"].items():
        try:
            verify(Path(model_dir), Path(signature), base / key)
            signer = name
            break
        except Exception as exc:  # noqa: BLE001  any failure means "not this signer"
            errors.append(f"{name}: {str(exc).splitlines()[0][:120]}")
    if not add("signature", signer is not None, f"signed by {signer}" if signer else "; ".join(errors)):
        return v
    v.signer = signer

    bom = read_bom(Path(model_dir))
    comp = next(c for c in bom["components"] if c["type"] == "machine-learning-model")
    v.model, v.version = comp["name"], comp["version"]
    minimum = policy.get("min_versions", {}).get(v.model)
    if not add("version", minimum is None or _version(v.version) >= _version(minimum),
               f"{v.version} (minimum {minimum})"):
        return v
    lic = comp["licenses"][0]["license"]["id"]
    if not add("license", lic in policy["allowed_licenses"], lic):
        return v
    data = [c for c in bom["components"] if c["type"] == "data"]
    unapproved = [c["name"] for c in data if c["hashes"][0]["content"] not in (policy["approved_datasets"] or [])]
    if not add("training data", not unapproved,
               "approved" if not unapproved else f"not approved: {', '.join(unapproved)}"):
        return v
    v.ok = True
    return v


def load_verified(model_dir: Path, signature: Path, policy_path: Path) -> dict:
    verdict = check(model_dir, signature, policy_path)
    if not verdict.ok:
        failed = next(c for c in verdict.checks if not c[1])
        raise ModelRefused(f"{failed[0]}: {failed[2]}")
    return mdl.load(Path(model_dir) / "model.safetensors")
