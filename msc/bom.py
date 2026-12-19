"""AI bill of materials (CycloneDX 1.6 ML-BOM) and SLSA-style provenance."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from .model import sha256_file


def ai_bom(model_dir: Path, *, name: str, version: str, license_id: str, dataset: Path, dataset_sha: str,
           builder: str, source_commit: str, metrics: dict) -> dict:
    files = sorted(p for p in model_dir.iterdir() if p.is_file() and p.name != "ai-bom.cdx.json")
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "tools": {"components": [{"type": "application", "name": "msc", "version": "0.1.0"}]}},
        "components": [
            {"type": "machine-learning-model", "bom-ref": f"model:{name}@{version}", "name": name,
             "version": version, "licenses": [{"license": {"id": license_id}}],
             "hashes": [{"alg": "SHA-256", "content": sha256_file(f)} for f in files],
             "properties": [{"name": f"msc:file:{f.name}", "value": sha256_file(f)} for f in files],
             "modelCard": {
                 "modelParameters": {"task": "binary classification (phishing URL)",
                                     "architectureFamily": "logistic regression",
                                     "datasets": [{"ref": f"data:{dataset.name}"}]},
                 "quantitativeAnalysis": {"performanceMetrics": [
                     {"type": k, "value": str(v)} for k, v in metrics.items()]},
             }},
            {"type": "data", "bom-ref": f"data:{dataset.name}", "name": dataset.name,
             "hashes": [{"alg": "SHA-256", "content": dataset_sha}]},
        ],
        "dependencies": [{"ref": f"model:{name}@{version}", "dependsOn": [f"data:{dataset.name}"]}],
        "externalReferences": [{"type": "build-meta", "url": builder,
                                "comment": f"source commit {source_commit}"}],
    }


def provenance(name: str, version: str, model_files: dict[str, str], dataset: str, dataset_sha: str,
               builder: str, source_commit: str) -> dict:
    """in-toto statement with a SLSA v1 provenance predicate."""
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": f, "digest": {"sha256": d}} for f, d in sorted(model_files.items())],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/AhmedHosary/signed-model-supply-chain/train@v1",
                "externalParameters": {"model": name, "version": version},
                "resolvedDependencies": [{"name": dataset, "digest": {"sha256": dataset_sha}},
                                         {"uri": "git+source", "digest": {"gitCommit": source_commit}}],
            },
            "runDetails": {"builder": {"id": builder},
                           "metadata": {"invocationId": str(uuid.uuid4()),
                                        "startedOn": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}},
        },
    }


def read_bom(model_dir: Path) -> dict:
    return json.loads((model_dir / "ai-bom.cdx.json").read_text())
