import csv
import json
import zipfile

from casezero.cli import main
from casezero.synth import generate
from casezero.sweep import discover, sweep


def _portfolio(tmp_path):
    root = tmp_path / "tenants"
    truths = {
        "acme-dental": generate("aitm", 3, root / "acme-dental"),
        "bayside-law": generate("clean", 4, root / "bayside-law"),
        "cedar-accounting": generate("dormant_rule", 5, root / "cedar-accounting"),
    }
    zipped = tmp_path / "zipsrc"
    truths["delta-clinic"] = generate("oauth_consent", 6, zipped)
    with zipfile.ZipFile(root / "delta-clinic.zip", "w") as archive:
        for path in (zipped / "evidence").rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(zipped / "evidence").as_posix())
    (root / "broken").mkdir()
    (root / "broken" / "x.json").write_text("[{]", encoding="utf-8")
    return root, truths


def test_sweep_ranks_tenants_and_writes_every_report(tmp_path):
    root, truths = _portfolio(tmp_path)
    names = [t.name for t in discover(root)]
    assert names == ["acme-dental", "bayside-law", "broken", "cedar-accounting", "delta-clinic"]
    out = tmp_path / "out"
    portfolio = sweep(root, out, workers=2, progress=lambda m: None)
    order = [(r["tenant"], r["verdict"]) for r in portfolio["tenants"]]
    assert order[0] == ("acme-dental", "confirmed")
    verdicts = dict(order)
    assert verdicts["bayside-law"] == "no_evidence"
    assert verdicts["cedar-accounting"] == "likely"
    assert verdicts["broken"] in ("no_evidence", "failed")  # nothing usable, but the sweep goes on
    assert [t for t, v in order].index("bayside-law") > [t for t, v in order].index("cedar-accounting")
    row = next(r for r in portfolio["tenants"] if r["tenant"] == "acme-dental")
    assert row["accounts"][0]["user"] == truths["acme-dental"]["victim"] and row["footholds"] >= 1
    for name in ("acme-dental", "bayside-law", "cedar-accounting", "delta-clinic"):
        assert (out / name / "report.html").is_file() and (out / name / "case.json").is_file()
    page = (out / "index.html").read_text(encoding="utf-8")
    assert 'href="acme-dental/report.html"' in page and "need action now" in page
    rows = list(csv.DictReader((out / "portfolio.csv").open(encoding="utf-8")))
    assert rows[0]["tenant"] == "acme-dental" and rows[0]["report"] == "acme-dental/report.html"
    assert json.loads((out / "portfolio.json").read_text())["attention"] >= 3


def test_failed_tenant_is_reported_not_fatal(tmp_path):
    root = tmp_path / "tenants"
    generate("clean", 1, root / "fine")
    (root / "bad.zip").write_bytes(b"not a zip")
    portfolio = sweep(root, tmp_path / "out", workers=1, progress=lambda m: None)
    bad = next(r for r in portfolio["tenants"] if r["tenant"] == "bad")
    assert bad["verdict"] == "failed" and bad["error"]
    assert portfolio["tenants"][0]["tenant"] == "bad"  # failures sort above clean tenants
    assert "could not triage" in (tmp_path / "out" / "index.html").read_text(encoding="utf-8")


def test_cli_sweep_exit_codes(tmp_path, capsys):
    root = tmp_path / "clean"
    generate("clean", 2, root / "one")
    assert main(["sweep", str(root), "--out", str(tmp_path / "o1"), "--workers", "1"]) == 0
    generate("aitm", 2, root / "two")
    assert main(["sweep", str(root), "--out", str(tmp_path / "o2"), "--workers", "1"]) == 1
    assert "1 compromised" in capsys.readouterr().out
    assert main(["sweep", str(tmp_path / "missing"), "--out", str(tmp_path / "o3")]) == 2
