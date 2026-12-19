"""Supply chain attacks on a model, and the load-time check that stops each one.

    python demo.py
"""
from __future__ import annotations

import os
import pickle
import shutil
import tempfile
from pathlib import Path

import yaml

from msc import model as mdl
from msc.build import build
from msc.signing import keygen, sign
from msc.verify import ModelRefused, check, load_verified

NAME = "phishing-url-classifier"
CANARY = Path(tempfile.gettempdir()) / "msc-pwned"   # would appear if the pickle were ever loaded


class Backdoor:
    """What a malicious pickle looks like: loading it would run a command."""

    def __reduce__(self):
        return (os.system, ("echo pwned > " + str(CANARY),))


def setup(root: Path):
    keygen(root / "keys" / "release.key", root / "keys" / "release.pub")
    keygen(root / "attacker" / "attacker.key", root / "attacker" / "attacker.pub")
    data = root / "data"
    data.mkdir()
    clean_sha = mdl.make_dataset(data / "urls-clean.csv", seed=1)
    mdl.make_dataset(data / "urls-poisoned.csv", seed=1, poison=0.5)
    mdl.make_dataset(data / "urls-eval.csv", seed=99, n=500)
    policy = yaml.safe_load((Path(__file__).parent / "policy.yaml").read_text())
    policy["approved_datasets"] = [clean_sha]
    (root / "policy.yaml").write_text(yaml.safe_dump(policy))
    return data


def scenarios(root: Path):
    data = setup(root)
    pol, rel, att = root / "policy.yaml", root / "keys" / "release.key", root / "attacker" / "attacker.key"
    reg = root / "registry"
    common = {"dataset": data / "urls-clean.csv", "eval_set": data / "urls-eval.csv",
              "builder": "https://github.com/AhmedHosary/signed-model-supply-chain/.github/workflows/release.yml",
              "source_commit": "demo"}
    rows = []

    def attempt(title, model_dir, sig, expect_ok):
        v = check(model_dir, sig, pol)
        failed = next((c for c in v.checks if not c[1]), None)
        detail = f"{failed[0]}: {failed[2]}" if failed else f"loaded, signed by {v.signer}"
        rows.append((title, v.ok, expect_ok, detail[:110]))
        return v

    good = build(reg / "good", name=NAME, version="1.2.0", private_key=rel, **common)
    attempt("1. release model v1.2.0, signed by the pipeline", good, reg / "good" / f"{NAME}-1.2.0.sig", True)

    tampered = Path(shutil.copytree(good, reg / "tampered" / good.name))
    shutil.copy(reg / "good" / f"{NAME}-1.2.0.sig", reg / "tampered")
    w = bytearray((tampered / "model.safetensors").read_bytes())
    w[-3] ^= 0x40
    (tampered / "model.safetensors").write_bytes(bytes(w))
    attempt("2. one bit of the weights flipped in storage", tampered, reg / "tampered" / f"{NAME}-1.2.0.sig", False)

    swapped = build(reg / "swapped", name=NAME, version="1.2.0", private_key=att, **common)
    attempt("3. model swapped for one signed by another key", swapped, reg / "swapped" / f"{NAME}-1.2.0.sig", False)

    unsigned = build(reg / "unsigned", name=NAME, version="1.2.0", private_key=None, **common)
    attempt("4. unsigned model", unsigned, reg / "unsigned" / f"{NAME}-1.2.0.sig", False)

    pk = build(reg / "pickle", name=NAME, version="1.2.0", private_key=None, **common)
    (pk / "model.safetensors").unlink()
    (pk / "model.pkl").write_bytes(pickle.dumps(Backdoor()))  # written, never loaded
    sign(pk, reg / "pickle" / f"{NAME}-1.2.0.sig", rel)
    attempt("5. pickle model with a backdoor, even signed by the pipeline", pk, reg / "pickle" / f"{NAME}-1.2.0.sig",
            False)

    poisoned = build(reg / "poisoned", name=NAME, version="1.2.1", private_key=rel,
                     **{**common, "dataset": data / "urls-poisoned.csv"})
    attempt("6. trained on poisoned data, signed by a compromised pipeline", poisoned,
            reg / "poisoned" / f"{NAME}-1.2.1.sig", False)

    old = build(reg / "old", name=NAME, version="1.0.0", private_key=rel, **common)
    attempt("7. rollback to an old, validly signed version", old, reg / "old" / f"{NAME}-1.0.0.sig", False)

    edited = Path(shutil.copytree(poisoned, reg / "edited" / poisoned.name))
    shutil.copy(reg / "poisoned" / f"{NAME}-1.2.1.sig", reg / "edited")
    bom = (edited / "ai-bom.cdx.json").read_text()
    poisoned_sha = mdl.sha256_file(data / "urls-poisoned.csv")
    (edited / "ai-bom.cdx.json").write_text(bom.replace(poisoned_sha, mdl.sha256_file(data / "urls-clean.csv")))
    attempt("8. AI-BOM edited after signing to hide the poisoned data", edited, reg / "edited" / f"{NAME}-1.2.1.sig",
            False)

    tensors = load_verified(good, reg / "good" / f"{NAME}-1.2.0.sig", pol)
    preds = {u: round(mdl.predict(tensors, u), 3) for u in
             ("https://www.example.com/about/1", "http://secure-login-221.example-pay.top/verify?id=4411")}
    try:
        load_verified(pk, reg / "pickle" / f"{NAME}-1.2.0.sig", pol)
        refused = False
    except ModelRefused:
        refused = True
    return rows, preds, refused


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        rows, preds, refused = scenarios(Path(tmp))
    width = max(len(r[0]) for r in rows)
    for title, ok, expect, detail in rows:
        status = "PASS" if ok == expect else "FAIL"
        print(f"{status}  {title:<{width}}  {'LOADED ' if ok else 'REFUSED'}  {detail}")
    print("\nverified model predictions:", preds)
    print("pickle refused by load_verified():", refused, "| backdoor ran:", CANARY.exists())
    good = all(ok == expect for _, ok, expect, _ in rows) and refused and not CANARY.exists()
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
