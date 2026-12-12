"""Graph collection against a fake Microsoft Graph, then straight into triage."""

import json
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import pytest

from casezero.collect import CollectError, CollectPlan, Graph, collect, device_code_token
from casezero.synth import generate
from casezero.triage import TriageInput, run

END = datetime(2026, 11, 16, tzinfo=timezone.utc)


class FakeGraph:
    """Serves a synthetic tenant the way Graph would: paged, throttled, async UAL."""

    def __init__(self, evidence, beta_ual=True):
        self.signins = json.loads((evidence / "SignInLogs" / "SignInLogs.json").read_text())
        self.audits = json.loads((evidence / "AuditLogs" / "AuditLogs.json").read_text())
        self.ual = json.loads((evidence / "UnifiedAuditLog" / "UAL.json").read_text())
        self.beta_ual = beta_ual
        self.calls = []
        self.throttled = False
        self.query_polls = 0
        self.token_polls = 0

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url))
        parsed = urlparse(url)
        if parsed.path.endswith("/devicecode"):
            return 200, {}, json.dumps({"device_code": "dc", "user_code": "ABCD", "verification_uri": "https://microsoft.com/devicelogin",
                                        "interval": 1, "expires_in": 60, "message": "Enter ABCD"}).encode()
        if parsed.path.endswith("/token"):
            self.token_polls += 1
            if self.token_polls == 1:
                return 400, {}, json.dumps({"error": "authorization_pending"}).encode()
            return 200, {}, json.dumps({"access_token": "t0k3n"}).encode()
        assert headers["Authorization"] == "Bearer t0k3n"

        if parsed.path == "/beta/auditLogs/signIns":
            if not self.throttled:
                self.throttled = True
                return 429, {"retry-after": "1"}, b"{}"
            return self._paged(self.signins, parsed, "signIns")
        if parsed.path == "/v1.0/auditLogs/directoryAudits":
            return self._paged(self.audits, parsed, "directoryAudits")

        if "/security/auditLog/queries" in parsed.path:
            if parsed.path.startswith("/beta") and not self.beta_ual:
                return 400, {}, json.dumps({"error": {"code": "BadRequest", "message": "Resource not found for the segment 'auditLog'."}}).encode()
            if method == "POST":
                request = json.loads(body)
                assert request["filterEndDateTime"] == "2026-11-16T00:00:00Z"
                return 201, {}, json.dumps({"id": "q1", "status": "notStarted"}).encode()
            if parsed.path.endswith("/q1"):
                self.query_polls += 1
                return 200, {}, json.dumps({"id": "q1", "status": "running" if self.query_polls < 2 else "succeeded"}).encode()
            if parsed.path.endswith("/q1/records"):
                records = [{"id": r["Id"], "createdDateTime": r["CreationTime"] + "Z", "operation": r["Operation"], "auditData": r}
                           for r in self.ual]
                return self._paged(records, parsed, "records")
        return 404, {}, json.dumps({"error": {"code": "NotFound", "message": url}}).encode()

    @staticmethod
    def _paged(items, parsed, name):
        query = parse_qs(parsed.query)
        skip = int(query.get("skip", ["0"])[0])
        page = items[skip : skip + 100]
        data = {"value": page}
        if skip + 100 < len(items):
            data["@odata.nextLink"] = f"https://graph.microsoft.com{parsed.path}?skip={skip + 100}"
        return 200, {}, json.dumps(data).encode()


@pytest.fixture
def tenant(tmp_path):
    truth = generate("mfa_fatigue", 4, tmp_path / "source")
    return truth, tmp_path / "source" / "evidence"


def test_device_code_flow_waits_for_approval(tenant):
    _, evidence = tenant
    fake = FakeGraph(evidence)
    messages = []
    token = device_code_token("contoso.onmicrosoft.com", "client", fake, prompt=messages.append, sleep=lambda s: None)
    assert token == "t0k3n"
    assert messages == ["Enter ABCD"]
    assert fake.token_polls == 2


@pytest.mark.parametrize("beta_ual", [True, False])
def test_collect_then_triage_finds_the_attack(tmp_path, tenant, beta_ual):
    truth, evidence = tenant
    fake = FakeGraph(evidence, beta_ual=beta_ual)
    graph = Graph(token="t0k3n", transport=fake, sleep=lambda s: None)
    manifest = collect(CollectPlan(out=tmp_path / "out", days=30, end=END), graph, progress=lambda m: None)

    assert manifest["sources"]["SignInLogs"]["records"] == truth["counts"]["entra_signin"]
    assert manifest["sources"]["AuditLogs"]["records"] == truth["counts"]["entra_audit"]
    assert manifest["sources"]["UnifiedAuditLog"]["records"] == truth["counts"]["ual"]
    assert manifest["sources"]["UnifiedAuditLog"]["endpoint"].startswith("beta" if beta_ual else "v1.0")
    assert fake.throttled  # the 429 was retried, not fatal

    case = run(TriageInput(tmp_path / "out" / "evidence", ip_context=tmp_path / "source" / "ground_truth.json"))
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["verdict"] == "confirmed"


def test_user_filter_is_escaped(tmp_path, tenant):
    _, evidence = tenant
    fake = FakeGraph(evidence)
    graph = Graph(token="t0k3n", transport=fake, sleep=lambda s: None)
    collect(CollectPlan(out=tmp_path / "out", days=7, end=END, users=["o'brien@contoso.example"], sources=("signins",)),
            graph, progress=lambda m: None)
    signin_url = next(url for _, url in fake.calls if "signIns" in url)
    assert "userPrincipalName eq 'o''brien@contoso.example'" in parse_qs(urlparse(signin_url).query)["$filter"][0]


def test_window_is_bounded_by_retention(tmp_path, tenant):
    with pytest.raises(CollectError, match="between 1 and 180"):
        collect(CollectPlan(out=tmp_path, days=365), Graph(token="t", transport=lambda *a: (200, {}, b"{}")))
