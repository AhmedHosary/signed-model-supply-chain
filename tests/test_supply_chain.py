import os
import pickle
from pathlib import Path

import demo
from msc import scan
from msc.bom import read_bom


def test_every_attack_is_refused_and_good_model_loads(tmp_path):
    rows, preds, refused = demo.scenarios(tmp_path)
    assert all(ok == expect for _, ok, expect, _ in rows), rows
    assert refused
    assert preds["http://secure-login-221.example-pay.top/verify?id=4411"] > 0.5
    assert preds["https://www.example.com/about/1"] < 0.5


def test_ai_bom_is_cyclonedx_ml_bom(tmp_path):
    demo.scenarios(tmp_path)
    bom = read_bom(tmp_path / "registry" / "good" / "phishing-url-classifier-1.2.0")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    types = {c["type"] for c in bom["components"]}
    assert {"machine-learning-model", "data"} <= types


class Evil:
    def __reduce__(self):
        return (os.system, ("true",))


def test_scanner_flags_code_execution_without_loading(tmp_path):
    p = tmp_path / "m.pkl"
    p.write_bytes(pickle.dumps(Evil()))
    assert scan.is_pickle(p)
    assert any("system" in i for i in scan.scan(p))


def test_scanner_passes_plain_data(tmp_path):
    p = tmp_path / "ok.pkl"
    p.write_bytes(pickle.dumps({"weights": [1.0, 2.0]}))
    assert scan.scan(p) == []


def test_safetensors_is_not_pickle(tmp_path):
    demo.scenarios(tmp_path)
    st = tmp_path / "registry" / "good" / "phishing-url-classifier-1.2.0" / "model.safetensors"
    assert not scan.is_pickle(Path(st))
