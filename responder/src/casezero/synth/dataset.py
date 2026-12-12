"""Build the public Case Zero synthetic BEC dataset.

One folder per case (scenario x seed), each with an Extractor-Suite style
``evidence/`` folder and its ``ground_truth.json``, plus a top-level
``manifest.json`` listing every file with its SHA-256 and an ``index.csv``
that labels each case. Rebuilding with the same generator version and seeds
reproduces every byte, which the manifest lets anyone verify.
"""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.synth.tenant import V1_SCENARIOS, generate

DATASET_NAME = "case-zero-bec-synth"
DATASET_VERSION = "1.0"
UNHASHED = {"manifest.json", "README.md"}  # documentation sits beside the data, outside the manifest


def build(out: Path, seeds: list[int], endpoint: bool = True, scenarios: tuple[str, ...] = V1_SCENARIOS,
          randomize: bool = False, version: str = DATASET_VERSION) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for scenario in scenarios:
        for seed in seeds:
            # Every other clean case carries a benign endpoint timeline; attack
            # cases alternate between a ransomware precursor host and none, so
            # the dataset exercises mailbox-only and mixed incidents.
            variant = None
            if endpoint:
                variant = "benign" if scenario == "clean" and seed % 2 == 0 else "ransomware" if scenario != "clean" and seed % 2 == 0 else None
            case_id = f"{scenario}-{seed:03d}"
            truth = generate(scenario, seed, out / case_id, endpoint=variant, randomize=randomize)
            rows.append(
                {
                    "case_id": case_id,
                    "scenario": scenario,
                    "seed": seed,
                    "compromised": truth["compromised"],
                    "victim": truth["victim"] or "",
                    "technique": (truth["attack"] or {}).get("technique", ""),
                    "endpoint": variant or "",
                    "compromised_host": (truth.get("endpoint") or {}).get("compromised_host") or "",
                    "signins": truth["counts"]["entra_signin"],
                    "audit": truth["counts"]["entra_audit"],
                    "ual": truth["counts"]["ual"],
                }
            )

    with (out / "index.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    files = []
    for path in sorted(p for p in out.rglob("*") if p.is_file() and p.relative_to(out).as_posix() not in UNHASHED):
        files.append({"path": path.relative_to(out).as_posix(), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                      "bytes": path.stat().st_size})
    manifest = {
        "name": DATASET_NAME,
        "version": version,
        "generator": f"case-zero {__version__} (casezero.synth)",
        "license": "CC0-1.0",
        "seeds": seeds,
        **({"randomized": True} if randomize else {}),
        "scenarios": list(scenarios),
        "cases": len(rows),
        "files": files,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify(root: Path) -> list[str]:
    """Return the problems found; an empty list means every file matches the manifest."""
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    problems = []
    listed = set()
    for entry in manifest["files"]:
        listed.add(entry["path"])
        path = root / entry["path"]
        if not path.is_file():
            problems.append(f"missing {entry['path']}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            problems.append(f"hash mismatch {entry['path']}")
    for path in root.rglob("*"):
        if path.is_file() and path.relative_to(root).as_posix() not in UNHASHED | listed:
            problems.append(f"unlisted {path.relative_to(root).as_posix()}")
    return problems
