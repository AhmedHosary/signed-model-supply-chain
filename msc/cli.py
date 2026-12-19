"""msc: model supply chain tool.

  msc keygen --out keys/
  msc dataset --out data/urls.csv            # then: msc approve-dataset data/urls.csv
  msc build --dataset data/urls.csv --eval data/urls.csv --version 1.2.0 --key keys/release.key --out registry/
  msc verify registry/phishing-url-classifier-1.2.0 --sig registry/phishing-url-classifier-1.2.0.sig
  msc scan suspicious-model.pt
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from . import model as mdl
from . import scan
from .build import build
from .signing import keygen
from .verify import check


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="msc")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("--out", default="keys")
    d = sub.add_parser("dataset")
    d.add_argument("--out", default="data/urls.csv")
    d.add_argument("--seed", type=int, default=1)
    a = sub.add_parser("approve-dataset")
    a.add_argument("dataset")
    a.add_argument("--policy", default="policy.yaml")
    b = sub.add_parser("build")
    b.add_argument("--dataset", required=True)
    b.add_argument("--eval", required=True)
    b.add_argument("--name", default="phishing-url-classifier")
    b.add_argument("--version", required=True)
    b.add_argument("--key")
    b.add_argument("--out", default="registry")
    b.add_argument("--builder", default="local")
    b.add_argument("--commit", default="unknown")
    v = sub.add_parser("verify")
    v.add_argument("model_dir")
    v.add_argument("--sig", required=True)
    v.add_argument("--policy", default="policy.yaml")
    s = sub.add_parser("scan")
    s.add_argument("file")
    args = ap.parse_args(argv)

    if args.cmd == "keygen":
        keygen(Path(args.out) / "release.key", Path(args.out) / "release.pub")
        print(f"keys written to {args.out}/ (keep release.key secret)")
    elif args.cmd == "dataset":
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        print(mdl.make_dataset(Path(args.out), seed=args.seed))
    elif args.cmd == "approve-dataset":
        pol = yaml.safe_load(Path(args.policy).read_text())
        sha = mdl.sha256_file(Path(args.dataset))
        pol["approved_datasets"] = sorted(set((pol.get("approved_datasets") or []) + [sha]))
        Path(args.policy).write_text(yaml.safe_dump(pol, sort_keys=False))
        print(f"approved {sha}")
    elif args.cmd == "build":
        out = build(Path(args.out), name=args.name, version=args.version, dataset=Path(args.dataset),
                    eval_set=Path(args.eval), private_key=Path(args.key) if args.key else None,
                    builder=args.builder, source_commit=args.commit)
        print(f"built {out}")
    elif args.cmd == "verify":
        verdict = check(Path(args.model_dir), Path(args.sig), Path(args.policy))
        for name, ok, detail in verdict.checks:
            print(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
        return 0 if verdict.ok else 1
    elif args.cmd == "scan":
        issues = scan.scan(Path(args.file))
        print("\n".join(issues) or "no dangerous imports found (pickle is still unsafe to load)")
        return 1 if issues else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
