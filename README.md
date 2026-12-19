# Signed AI model supply chain

Secure boot thinking applied to AI. In a car, the boot ROM refuses any
bootloader that is not signed by the OEM key, and every stage checks the next.
Here, the model server refuses any model that is not signed by the release
pipeline, does not match its bill of materials, was trained on data nobody
reviewed, or comes in a format that can run code.

```mermaid
flowchart LR
  D[Dataset<br/>reviewed and approved] --> T[Train]
  T --> M[model.safetensors<br/>config.json]
  M --> B[AI-BOM<br/>CycloneDX 1.6 ML-BOM]
  M --> P[Provenance<br/>in-toto + SLSA v1]
  B --> S[Sign the whole folder<br/>OpenSSF Model Signing]
  P --> S
  S --> R[Registry]
  R --> V{Verify at load}
  V -- every check passes --> L[Serve]
  V -- any check fails --> X[Refuse]
```

## The checks at load time

| Order | Check | Stops |
|---|---|---|
| 1 | File formats: safetensors and JSON only; pickle and Torch files refused, and scanned for code without loading | models that execute code when loaded |
| 2 | Signature over every file in the folder, by a trusted key | tampering in storage, swapped models, unsigned models, edits to the AI-BOM |
| 3 | Minimum version | rollback to an old, validly signed model with known problems |
| 4 | License allowlist | models you may not legally ship |
| 5 | Training data hash is on the approved list | models trained on unreviewed or poisoned data, even if a compromised pipeline signed them |

## Attacks, run on every push

```
PASS  1. release model v1.2.0, signed by the pipeline                LOADED   signed by release
PASS  2. one bit of the weights flipped in storage                   REFUSED  signature: hash mismatch for model.safetensors
PASS  3. model swapped for one signed by another key                 REFUSED  signature: key mismatch
PASS  4. unsigned model                                              REFUSED  signature: no signature
PASS  5. pickle model with a backdoor, even signed by the pipeline   REFUSED  file formats: model.pkl imports posix.system
PASS  6. trained on poisoned data, signed by a compromised pipeline  REFUSED  training data: not approved
PASS  7. rollback to an old, validly signed version                  REFUSED  version: 1.0.0 (minimum 1.1.0)
PASS  8. AI-BOM edited after signing to hide the poisoned data       REFUSED  signature: hash mismatch for ai-bom.cdx.json

pickle refused by load_verified(): True | backdoor ran: False
```

Scenario 5 is the important one: **a signature proves who published a file,
not that the file is safe.** Pickle runs code on load, so it is refused even
when the trusted pipeline signed it.

## From secure boot to models

| Secure boot on an ECU | This project |
|---|---|
| OEM public key hash fused in the SoC | trusted signer keys in the load policy |
| Each boot stage verifies the next before running it | the model server verifies the model before loading it |
| Anti-rollback counter | minimum version per model |
| Signed images only, no unsigned fallback | no signature, no load |
| Software bill of materials for the ECU | AI-BOM listing the model, its files and its training data |

## Signing

* Local and CI tests: ECDSA P-256 keys with the
  [OpenSSF Model Signing](https://github.com/sigstore/model-transparency) library.
* Releases: `release.yml` signs keyless with Sigstore using the workflow's GitHub
  OIDC identity, so no signing key exists to steal, and verifies against that
  identity. Sigstore writes each signature to its public transparency log, so
  the workflow runs only on demand.

## Run

```bash
pip install -r requirements.txt
python demo.py          # all scenarios
pytest -q

python -m msc.cli keygen --out keys
python -m msc.cli dataset --out data/urls.csv
python -m msc.cli approve-dataset data/urls.csv
python -m msc.cli build --dataset data/urls.csv --eval data/urls.csv --version 1.2.0 --key keys/release.key --out registry
python -m msc.cli verify registry/phishing-url-classifier-1.2.0 --sig registry/phishing-url-classifier-1.2.0.sig
python -m msc.cli scan some-downloaded-model.pt
```

## Standards

CycloneDX 1.6 ML-BOM, in-toto attestations with SLSA v1 provenance, OpenSSF
Model Signing (OMS), Sigstore. OWASP Top 10 for LLM apps: LLM03 Supply Chain,
LLM04 Data and Model Poisoning. MITRE ATLAS: AML.T0010 ML Supply Chain
Compromise, AML.T0020 Poison Training Data.

## License

MIT
