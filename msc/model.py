"""A small model to protect: logistic regression that flags phishing URLs.

Weights are stored as safetensors (plain tensors, no code), never pickle.
"""
from __future__ import annotations

import csv
import hashlib
import math
import random
from pathlib import Path

import numpy as np
from safetensors.numpy import load_file, save_file

FEATURES = ["length", "digits", "dots", "has_at", "has_ip", "https", "suspicious_word", "hyphens"]
WORDS = ("login", "verify", "update", "secure", "account", "bank", "wallet")


def featurize(url: str) -> list[float]:
    host = url.split("//")[-1].split("/")[0]
    return [len(url) / 100, sum(c.isdigit() for c in url) / 20, host.count(".") / 5, float("@" in url),
            float(all(p.isdigit() for p in host.split(".")) and host.count(".") == 3),
            float(url.startswith("https://")), float(any(w in url.lower() for w in WORDS)), url.count("-") / 5]


def make_dataset(path: Path, n: int = 2000, seed: int = 1, poison: float = 0.0) -> str:
    """Writes a labeled URL dataset and returns its SHA-256."""
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        bad = rng.random() < 0.4
        if bad:
            ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
            host = rng.choice([ip, f"secure-{rng.choice(WORDS)}-{rng.randint(10, 999)}.example-pay.top"])
            url = f"{rng.choice(['http', 'https'])}://{host}/{rng.choice(WORDS)}?id={rng.randint(1000, 99999)}"
            if rng.random() < 0.2:
                url = url.replace("//", "//user@", 1)
        else:
            site = rng.choice(["example", "docs", "shop", "news", "mail"])
            url = f"https://www.{site}.com/{rng.choice(['home', 'about', 'p', 'item'])}/{i}"
        label = int(bad)
        if poison and bad and rng.random() < poison:
            label = 0  # poisoning: attacker relabels phishing as safe
        rows.append((url, label))
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "label"])
        w.writerows(rows)
    return sha256_file(path)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def train(dataset: Path, epochs: int = 300, lr: float = 0.5) -> dict[str, np.ndarray]:
    with dataset.open() as f:
        rows = list(csv.DictReader(f))
    x = np.array([featurize(r["url"]) for r in rows], dtype=np.float32)
    y = np.array([int(r["label"]) for r in rows], dtype=np.float32)
    w = np.zeros(x.shape[1], dtype=np.float32)
    b = np.float32(0)
    for _ in range(epochs):
        p = 1 / (1 + np.exp(-(x @ w + b)))
        w -= lr * (x.T @ (p - y)) / len(y)
        b -= lr * float(np.mean(p - y))
    return {"weights": w.astype(np.float32), "bias": np.array([b], dtype=np.float32)}


def save(tensors: dict[str, np.ndarray], path: Path) -> None:
    save_file(tensors, str(path))


def load(path: Path) -> dict[str, np.ndarray]:
    return load_file(str(path))


def predict(tensors: dict[str, np.ndarray], url: str) -> float:
    z = float(np.dot(tensors["weights"], featurize(url)) + tensors["bias"][0])
    return 1 / (1 + math.exp(-z))
