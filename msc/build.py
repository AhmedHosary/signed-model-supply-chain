"""The release pipeline: train, record, sign."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from . import model as mdl
from .bom import ai_bom, provenance
from .signing import sign


def accuracy(tensors, dataset: Path) -> float:
    with dataset.open() as f:
        rows = list(csv.DictReader(f))
    hits = sum((mdl.predict(tensors, r["url"]) > 0.5) == bool(int(r["label"])) for r in rows)
    return round(hits / len(rows), 4)


def build(out: Path, *, name: str, version: str, dataset: Path, eval_set: Path, private_key: Path | None,
          builder: str = "local", source_commit: str = "unknown", license_id: str = "Apache-2.0") -> Path:
    model_dir = out / f"{name}-{version}"
    model_dir.mkdir(parents=True, exist_ok=True)
    tensors = mdl.train(dataset)
    mdl.save(tensors, model_dir / "model.safetensors")
    (model_dir / "config.json").write_text(json.dumps({"features": mdl.FEATURES, "threshold": 0.5}, indent=2))
    dsha = mdl.sha256_file(dataset)
    files = {p.name: mdl.sha256_file(p) for p in sorted(model_dir.iterdir())}
    (model_dir / "provenance.json").write_text(json.dumps(
        provenance(name, version, files, dataset.name, dsha, builder, source_commit), indent=2))
    metrics = {"accuracy": accuracy(tensors, eval_set)}
    (model_dir / "ai-bom.cdx.json").write_text(json.dumps(
        ai_bom(model_dir, name=name, version=version, license_id=license_id, dataset=dataset, dataset_sha=dsha,
               builder=builder, source_commit=source_commit, metrics=metrics), indent=2))
    if private_key:
        sign(model_dir, out / f"{name}-{version}.sig", private_key)
    return model_dir
