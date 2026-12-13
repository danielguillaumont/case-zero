"""Chain of custody: tie a case's outputs to the exact evidence, and optionally sign it.

``case-zero bundle <report folder> --evidence <folder or zip>`` writes
``custody.json`` beside the report:

* the SHA-256 of every evidence file the triage read, re-hashed now and
  compared with the hashes recorded in ``case.json`` (and of the ZIP itself
  when the evidence came as one), so a file changed after triage shows up;
* the SHA-256 of every output in the folder (``case.json``, the report, the
  exports);
* the tool version, detection pack and case fingerprint, the operator's name
  if given, and the time.

With ``--sign-key`` it signs ``custody.json`` with an SSH key through
``ssh-keygen -Y sign`` (built into OpenSSH on Windows 10+, macOS and Linux), so
the private key never passes through Case Zero. ``case-zero bundle --verify``
re-hashes everything and checks the signature. The public key travels with
the bundle for convenience; it proves the files weren't changed since signing,
and the recipient proves *who* signed by comparing it with a key they already
trust.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.journal import head as journal_head

NAMESPACE = "case-zero-custody"
CUSTODY = "custody.json"
SIGNATURE = "custody.json.sig"
SIGNERS = "allowed_signers"
SKIP = {CUSTODY, SIGNATURE, SIGNERS}
MAX_OUTPUTS = 500


class CustodyError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _outputs(folder: Path) -> list[dict[str, Any]]:
    files = []
    for path in sorted(folder.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.name in SKIP:
            continue
        files.append({"path": path.relative_to(folder).as_posix(), "sha256": sha256_file(path), "bytes": path.stat().st_size})
        if len(files) > MAX_OUTPUTS:
            raise CustodyError(f"More than {MAX_OUTPUTS} files in the report folder; bundle the report folder only.")
    return files


def _evidence(case: dict[str, Any], evidence: Path | None) -> dict[str, Any]:
    recorded = {f["path"]: f["sha256"] for f in case["scope"]["files"]}
    result: dict[str, Any] = {"root": case["scope"]["evidence_root"], "files": [], "reverified": evidence is not None}
    if evidence is None:
        result["files"] = [{"path": p, "sha256": h, "status": "recorded at triage, not re-hashed"} for p, h in sorted(recorded.items())]
        return result
    from casezero.evidence import open_evidence

    if evidence.is_file():
        result["container"] = {"name": evidence.name, "sha256": sha256_file(evidence), "bytes": evidence.stat().st_size}
    try:
        with open_evidence(evidence) as root:
            for path, expected in sorted(recorded.items()):
                target = root / path
                if not target.is_file() or target.is_symlink():
                    status, actual = "missing", None
                else:
                    actual = sha256_file(target)
                    status = "matches" if actual == expected else "changed since triage"
                result["files"].append({"path": path, "sha256": expected, "now": actual, "status": status})
    except NotADirectoryError as exc:
        raise CustodyError(str(exc)) from exc
    return result


def build(folder: Path, evidence: Path | None = None, operator: str | None = None,
          now: datetime | None = None) -> dict[str, Any]:
    case_path = folder / "case.json"
    if not case_path.is_file():
        raise CustodyError(f"No case.json in {folder}. Point bundle at the folder triage wrote.")
    case = json.loads(case_path.read_text(encoding="utf-8"))
    ev = _evidence(case, evidence)
    problems = [f["path"] for f in ev["files"] if f["status"] in ("missing", "changed since triage")]
    custody = {
        "format": "case-zero-custody/1",
        "created": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "operator": (operator or "").strip()[:200] or None,
        "tool": {"name": "case-zero", "version": __version__, "case_made_by": case["tool"]["version"],
                 "detection_pack": case["tool"]["detection_pack"]},
        "case_sha256": case["case_sha256"],
        "verdict": case["verdict_text"],
        "evidence": ev,
        "outputs": _outputs(folder),
        **({"journal": jhead} if (jhead := journal_head(folder)) else {}),
        "evidence_intact": not problems if ev["reverified"] else None,
        "problems": problems,
    }
    (folder / CUSTODY).write_text(json.dumps(custody, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return custody


def _ssh_keygen() -> str:
    found = shutil.which("ssh-keygen")
    if not found:
        raise CustodyError("ssh-keygen isn't installed. It ships with OpenSSH on Windows 10+, macOS and Linux.")
    return found


def sign(folder: Path, key: Path, identity: str | None = None) -> Path:
    """Sign custody.json with ``ssh-keygen -Y sign``; write the signature and an allowed_signers line beside it."""
    public = Path(str(key) + ".pub")
    if not key.is_file():
        raise CustodyError(f"No key at {key}.")
    if not public.is_file():
        raise CustodyError(f"No public key at {public}; it's needed so others can verify.")
    signature = folder / SIGNATURE
    signature.unlink(missing_ok=True)
    done = subprocess.run([_ssh_keygen(), "-Y", "sign", "-f", str(key), "-n", NAMESPACE, str(folder / CUSTODY)],
                          capture_output=True, text=True, timeout=120, check=False)
    produced = folder / (CUSTODY + ".sig")
    if done.returncode != 0 or not produced.is_file():
        raise CustodyError("ssh-keygen could not sign: " + (done.stderr.strip() or "unknown error")[:300])
    parts = public.read_text(encoding="utf-8").split()
    if len(parts) < 2:
        raise CustodyError(f"{public} doesn't look like an SSH public key.")
    who = (identity or "case-zero-operator").replace(" ", "_")[:100]
    (folder / SIGNERS).write_text(f'{who} namespaces="{NAMESPACE}" {parts[0]} {parts[1]}\n', encoding="utf-8")
    return produced


def verify(folder: Path, evidence: Path | None = None, signers: Path | None = None) -> dict[str, Any]:
    """Re-hash the outputs (and the evidence if given) against custody.json, and check the signature if present."""
    path = folder / CUSTODY
    if not path.is_file():
        raise CustodyError(f"No {CUSTODY} in {folder}.")
    custody = json.loads(path.read_text(encoding="utf-8"))
    checks: list[dict[str, str]] = []
    current = {f["path"]: f["sha256"] for f in _outputs(folder)}
    for item in custody["outputs"]:
        now = current.pop(item["path"], None)
        checks.append({"item": item["path"], "status": "ok" if now == item["sha256"] else "missing" if now is None else "changed"})
    for extra in sorted(current):
        checks.append({"item": extra, "status": "added after bundling"})
    if custody.get("journal"):
        now_head = journal_head(folder)
        checks.append({"item": "journal chain",
                       "status": "ok" if now_head and now_head["ok"] and now_head["head"] == custody["journal"]["head"]
                       else "broken" if not now_head or not now_head["ok"] else "has entries after bundling"})
    if evidence is not None:
        container = custody["evidence"].get("container")
        if container and evidence.is_file():
            checks.append({"item": f"evidence {evidence.name}",
                           "status": "ok" if sha256_file(evidence) == container["sha256"] else "changed"})
        case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
        for item in _evidence(case, evidence)["files"]:
            checks.append({"item": f"evidence {item['path']}", "status": "ok" if item["status"] == "matches" else item["status"]})
    signature = folder / SIGNATURE
    signed = None
    if signature.is_file():
        signers = signers or folder / SIGNERS
        line = signers.read_text(encoding="utf-8").split() if signers.is_file() else []
        if not line:
            checks.append({"item": "signature", "status": "no allowed_signers to check it against"})
            signed = False
        else:
            with path.open("rb") as handle:
                done = subprocess.run([_ssh_keygen(), "-Y", "verify", "-f", str(signers), "-I", line[0], "-n", NAMESPACE,
                                       "-s", str(signature)], stdin=handle, capture_output=True, timeout=120, check=False)
            signed = done.returncode == 0
            checks.append({"item": "signature", "status": "ok" if signed else "invalid"})
    ok = all(c["status"] == "ok" for c in checks)
    return {"ok": ok, "signed": signed, "checks": checks, "case_sha256": custody["case_sha256"],
            "created": custody["created"], "operator": custody.get("operator")}
