from datetime import datetime, timedelta, timezone

from casezero.baseline import Baseline, is_scripted, ua_family
from casezero.enrich import Enricher, IpDatabase
from casezero.model import Event, Provenance, Source


def _signin(ip, when, user="a@t.example", asn=None, country="CA", ua="Mozilla/5.0 Chrome/131.0"):
    return Event(
        timestamp=when, source=Source.ENTRA_SIGNIN, operation="SignIn", user=user, ip=ip, user_agent=ua,
        application="Office", success=True, country=country,
        provenance=Provenance("f.json", f"index:{when.timestamp()}", f"{ip}{when}".ljust(64, "0")),
        details={"asn": asn} if asn else {},
    )


def test_ip_database_range_lookup(tmp_path):
    db = tmp_path / "ip2asn.tsv"
    db.write_text(
        "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n"
        "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n"
        "2001:db8::\t2001:db8::ffff\t64500\tCA\tEXAMPLE-V6\n",
        encoding="utf-8",
    )
    lookup = IpDatabase.load(db)
    assert lookup.lookup("8.8.8.8") == (15169, "US", "GOOGLE")
    assert lookup.lookup("2001:db8::1") == (64500, "CA", "EXAMPLE-V6")
    assert lookup.lookup("9.9.9.9") is None

    info = Enricher([], ip_db=lookup).info("1.0.0.1")
    assert info.hosting is True and info.asn == 13335 and info.source == "ip_db"


def test_signin_logs_teach_asn_and_country_for_audit_ips():
    now = datetime(2026, 11, 3, tzinfo=timezone.utc)
    enricher = Enricher([_signin("203.0.113.9", now, asn=14061, country="NL")])
    info = enricher.info("203.0.113.9")
    assert (info.asn, info.country, info.hosting, info.source) == (14061, "NL", True, "signin_logs")


def test_unknown_stays_unknown():
    info = Enricher([]).info("203.0.113.200")
    assert info.hosting is None and info.asn is None


def test_baseline_needs_recurrence_and_never_trusts_one_day_of_hosting():
    start = datetime(2026, 11, 2, 14, tzinfo=timezone.utc)
    events = [_signin("198.51.100.5", start + timedelta(days=d), asn=64501) for d in range(5)]
    events += [_signin("203.0.113.9", start + timedelta(days=6, minutes=m), asn=14061, country="NL") for m in range(30)]
    events += [_signin("198.51.100.77", start + timedelta(days=7), asn=64501)]
    baseline = Baseline(events, Enricher(events))
    assert baseline.established("a@t.example", "ip", "198.51.100.5")
    assert not baseline.established("a@t.example", "ip", "203.0.113.9")
    assert not baseline.familiar_source("a@t.example", "203.0.113.9")
    # A new address on the user's usual home ISP is familiar.
    assert baseline.familiar_source("a@t.example", "198.51.100.77")


def test_user_agent_families():
    assert ua_family("axios/1.7.7") == "axios (scripted)"
    assert is_scripted("python-requests/2.32.3")
    assert not is_scripted("Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)")
    assert ua_family("Outlook-iOS/2.0") == "Outlook mobile"
