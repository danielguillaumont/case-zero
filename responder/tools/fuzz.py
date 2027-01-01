"""Standard-library fuzzer for everything Case Zero reads from a compromised tenant.

Evidence is hostile input. This feeds mutated evidence through the whole
pipeline (ZIP extraction, readers, parsers, triage, report, exports, hunting
queries, containment pack) and fails if anything raises an exception that is
not one of the controlled refusals. It needs nothing beyond Python itself, so
it runs in CI on every pull request.

    python tools/fuzz.py --iterations 300 --seed 1

A crashing input is written to --crashes so it can become a regression test.
"""

from __future__ import annotations

import argparse
import copy
import io
import json
import random
import shutil
import sys
import tempfile
import time
import traceback
import zipfile
import zlib
from pathlib import Path
from typing import Any

from casezero.contain import build_plan
from casezero.evidence import UnsafeArchiveError, extract
from casezero.exports import write_all
from casezero.hunt import markdown as hunt_markdown
from casezero.ingest import ingest
from casezero.reader import InputLimitError
from casezero import plain
from casezero.mailcheck import check as check_email, text_report
from casezero.report import render
from casezero.synth.emails import frauds
from casezero.synth import generate
from casezero.triage import analyze

SCENARIOS = ("aitm", "oauth_consent", "okta_push", "vendor_fraud", "mailflow_backdoor", "gws_aitm", "helpdesk_vishing",
             "consentfix", "session_theft", "app_secret")

HOSTILE: list[Any] = [
    None, True, False, 0, -1, 2**63, -(2**63), 1e308, float("inf"), "", " ", "null", "NaN",
    "A" * 70_000, "\x00", "\x1b[2J\x1b[31mred", "\u202eevil.exe", "\ufeff", "=cmd|' /C calc'!A0",
    "../../../../etc/passwd", "C:\\Windows\\System32", "<script>alert(1)</script>", "' OR 1=1 --",
    "9999-99-99T99:99:99Z", "1969-12-31T23:59:59Z", "2026-13-45T25:61:61Z", "0000-00-00", "not a date",
    "256.256.256.256", "::ffff:999.1.1.1", "fe80::1%eth0", "user@@example", "@", "x" * 300 + "@example.com",
    [], {}, [[[[[]]]]], {"a": {"b": {"c": {}}}}, [None, 1, "x"], {"": None},
    "\U0010ffff", "ﬀ" * 1000, "%00%0a", "${jndi:ldap://x}", "{{7*7}}",
]


def _mutate_value(value: Any, rng: random.Random, depth: int = 0) -> Any:
    roll = rng.random()
    if roll < 0.35:
        return copy.deepcopy(rng.choice(HOSTILE))
    if isinstance(value, dict) and depth < 6:
        out = dict(value)
        for key in rng.sample(list(out), k=min(len(out), rng.randint(1, 3))) if out else []:
            if rng.random() < 0.2:
                out.pop(key)
            else:
                out[key] = _mutate_value(out[key], rng, depth + 1)
        if rng.random() < 0.1:
            out[rng.choice(["", "id", "Operation", "eventType", "\x00", "A" * 500])] = rng.choice(HOSTILE)
        return out
    if isinstance(value, list) and depth < 6:
        out = list(value)
        if out and rng.random() < 0.5:
            index = rng.randrange(len(out))
            out[index] = _mutate_value(out[index], rng, depth + 1)
        elif rng.random() < 0.3:
            out.append(rng.choice(HOSTILE))
        elif out:
            out.pop(rng.randrange(len(out)))
        return out
    if isinstance(value, str) and value:
        index = rng.randrange(len(value))
        return value[:index] + rng.choice(["", "\x00", "\u200b", "\x85", "Z", "'", '"', "\\", "\n", "é"]) + value[index + 1:]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return rng.choice([value + 1, -value, value * 10**12, 0])
    return value


def _mutate_bytes(data: bytes, rng: random.Random) -> bytes:
    buffer = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        if not buffer:
            break
        op = rng.random()
        index = rng.randrange(len(buffer))
        if op < 0.4:
            buffer[index] = rng.randrange(256)
        elif op < 0.6:
            del buffer[index:index + rng.randint(1, 64)]
        elif op < 0.8:
            buffer[index:index] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        else:
            buffer = buffer[:index]
    return bytes(buffer)


def _mutate_file(path: Path, rng: random.Random) -> None:
    raw = path.read_bytes()
    if rng.random() < 0.25:
        path.write_bytes(_mutate_bytes(raw, rng))
        return
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        lines = raw.split(b"\n")
        if lines:
            index = rng.randrange(len(lines))
            lines[index] = _mutate_bytes(lines[index], rng) if rng.random() < 0.5 else b'"' * rng.randint(1, 5000)
        path.write_bytes(b"\n".join(lines))
        return
    for _ in range(rng.randint(1, 5)):
        data = _mutate_value(data, rng)
    path.write_text(json.dumps(data, allow_nan=True), encoding="utf-8")


def _pipeline(evidence: Path, out: Path) -> None:
    case = analyze(ingest(evidence))
    render(case)
    plain.text(case)
    hunt_markdown(case)
    build_plan(case)
    out.mkdir(parents=True, exist_ok=True)
    write_all(case, out)


def _zip_round(seed_zip: bytes, rng: random.Random, scratch: Path) -> None:
    archive = scratch / "bundle.zip"
    archive.write_bytes(_mutate_bytes(seed_zip, rng))
    target = scratch / "unzipped"
    target.mkdir()
    try:
        extract(archive, target)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, UnsafeArchiveError, EOFError, zlib.error, NotImplementedError,
            UnicodeDecodeError):
        return  # a controlled refusal
    except (OSError, ValueError, RuntimeError) as exc:
        # zipfile raises these for corrupt central directories, bad passwords and odd encryption flags.
        if any(word in str(exc).lower() for word in ("zip", "file", "header", "encrypt", "password", "decompress",
                                                       "compression", "crc", "seek", "negative", "invalid", "magic")):
            return
        raise
    for path in target.rglob("*"):
        assert target in path.resolve().parents or path.resolve() == target, f"escaped: {path}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--iterations", type=int, default=200)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--crashes", default="fuzz-crashes")
    args = parser.parse_args(argv)
    rng = random.Random(args.seed)
    letters = list(frauds(random.Random(args.seed)).values())
    started = time.monotonic()
    crashes = 0
    with tempfile.TemporaryDirectory(prefix="case-zero-fuzz-") as work:
        work = Path(work)
        seeds = {}
        for scenario in SCENARIOS:
            folder = work / "seeds" / scenario
            generate(scenario, 7, folder, message_trace=True, snapshot=True, web=True)
            seeds[scenario] = folder / "evidence"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path in sorted(seeds["aitm"].rglob("*")):
                if path.is_file():
                    bundle.write(path, path.relative_to(seeds["aitm"]).as_posix())
        seed_zip = buffer.getvalue()

        for iteration in range(args.iterations):
            scratch = work / f"run-{iteration}"
            scratch.mkdir()
            kind = "zip" if iteration % 5 == 4 else rng.choice(SCENARIOS)
            try:
                if kind == "zip":
                    _zip_round(seed_zip, rng, scratch)
                else:
                    evidence = scratch / "evidence"
                    shutil.copytree(seeds[kind], evidence)
                    files = [p for p in sorted(evidence.rglob("*")) if p.is_file()]
                    for path in rng.sample(files, k=min(len(files), rng.randint(1, 3))):
                        _mutate_file(path, rng)
                    try:
                        _pipeline(evidence, scratch / "out")
                    except InputLimitError:
                        pass  # a controlled refusal
            except Exception:  # noqa: BLE001 - the point is to catch anything uncontrolled
                crashes += 1
                keep = Path(args.crashes) / f"{kind}-{args.seed}-{iteration}"
                shutil.rmtree(keep, ignore_errors=True)
                shutil.copytree(scratch, keep)
                print(f"CRASH {kind} iteration {iteration}: saved to {keep}", file=sys.stderr)
                traceback.print_exc()
            shutil.rmtree(scratch, ignore_errors=True)
            letter = bytearray(rng.choice(letters))
            for _ in range(rng.randint(1, 40)):
                letter[rng.randrange(len(letter))] = rng.randrange(256)
            try:
                text_report(check_email(_mutate_bytes(bytes(letter), rng)))
            except ValueError:
                pass  # a controlled refusal
            except Exception:  # noqa: BLE001
                crashes += 1
                keep = Path(args.crashes) / f"email-{args.seed}-{iteration}.eml"
                keep.parent.mkdir(parents=True, exist_ok=True)
                keep.write_bytes(bytes(letter))
                print(f"CRASH email iteration {iteration}: saved to {keep}", file=sys.stderr)
                traceback.print_exc()
    print(f"fuzz: {args.iterations} inputs, {crashes} crash(es), {time.monotonic() - started:.0f}s")
    return 1 if crashes else 0


if __name__ == "__main__":
    sys.exit(main())
