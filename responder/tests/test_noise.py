import json

from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import analyze, load_overrides

SERIOUS = {"medium", "high"}


def _case(tmp_path, scenario, seed, noise):
    truth = generate(scenario, seed, tmp_path, randomize=True, noise=noise)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    return truth, case


def test_noise_is_opt_in_and_labelled(tmp_path):
    plain = generate("clean", 5, tmp_path / "a")
    again = generate("clean", 5, tmp_path / "b", noise=False)
    assert (tmp_path / "a" / "evidence" / "SignInLogs" / "SignInLogs.json").read_bytes() == \
        (tmp_path / "b" / "evidence" / "SignInLogs" / "SignInLogs.json").read_bytes()
    noisy = generate("clean", 5, tmp_path / "c", noise=True)
    assert noisy["noise"]["service_account"].startswith("scan-copier@") and "noise" not in plain
    assert noisy["counts"]["entra_signin"] > again["counts"]["entra_signin"]
    controls = set(noisy["benign_control_record_ids"]["entra_signin"])
    signins = json.loads((tmp_path / "c" / "evidence" / "SignInLogs" / "SignInLogs.json").read_text(encoding="utf-8"))
    vpn = [s for s in signins if s["ipAddress"].startswith("198.18.50.")]
    assert vpn and all(s["id"] in controls for s in vpn)


def test_noisy_clean_tenant_raises_no_serious_alarm(tmp_path):
    for seed in (1, 2, 3):
        _, case = _case(tmp_path / str(seed), "clean", seed, True)
        assert case["verdict"] == "no_evidence", [f["summary"] for f in case["findings"] if f["severity"] in SERIOUS]
        assert not [f for f in case["findings"] if f["severity"] in SERIOUS]


def test_vpn_from_own_device_is_low_but_attacker_vpn_is_high(tmp_path):
    truth, case = _case(tmp_path, "aitm", 4, True)
    vpn_user = truth["noise"]["vpn_user"]
    mine = [f for f in case["findings"] if f["detection"] == "signin.unfamiliar_infrastructure" and f["user"] == vpn_user]
    assert mine and all(f["severity"] == "low" and "registered device" in f["summary"] for f in mine)
    victim = [a for a in case["accounts"] if a["user"] == truth["victim"]][0]
    assert victim["verdict"] == "confirmed"


def test_helpdesk_reset_and_shared_mailbox_are_not_persistence(tmp_path):
    truth, case = _case(tmp_path, "clean", 9, True)
    grants = [f for f in case["findings"] if f["detection"] == "mailbox.permission_granted"]
    assert grants and all(f["severity"] == "low" for f in grants)
    reset_user = truth["noise"]["reset_user"]
    assert not [f for f in case["findings"] if f["user"] == reset_user and f["severity"] in SERIOUS]
