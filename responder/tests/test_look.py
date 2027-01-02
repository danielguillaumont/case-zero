"""The picture of the attack in the report, and the one on the website, are drawn from the case and say only what it shows."""

import re

import pytest

from casezero import showcase
from casezero.ingest import ingest
from casezero.report import render
from casezero.synth import generate
from casezero.triage import analyze, load_overrides


def _case(name, out):
    generate(name, 7, out, message_trace=True, snapshot=True)
    return analyze(ingest(out / "evidence"), overrides=load_overrides(out / "ground_truth.json"))


def test_attack_is_drawn_to_scale_with_the_intruders_hours(tmp_path):
    case = _case("aitm", tmp_path)
    figure = re.search(r'<figure class="scope">.*?</figure>', render(case), re.S).group(0)
    assert "first action to the last: <b>1 hour and 35 minutes</b>" in figure
    assert "<time>02:13</time>" in figure and "<time>02:53</time>" in figure
    lefts = [float(x) for x in re.findall(r"left:([0-9.]+)%", figure)]
    assert lefts == sorted(lefts) and all(0 <= x <= 100 for x in lefts)


@pytest.mark.parametrize("name", ["dormant_rule", "clean"])
def test_no_picture_when_the_logs_show_no_stretch_of_activity(tmp_path, name):
    """A rule found in a snapshot has one timestamp: when the logs were collected, not when anyone was there."""
    assert '<figure class="scope">' not in render(_case(name, tmp_path))


def test_report_carries_its_font_and_loads_nothing(tmp_path):
    page = render(_case("clean", tmp_path))
    assert "font-src data:" in page and "data:font/woff2;base64," in page
    assert not re.search(r'url\((?!"data:)|<link|<img|@import', page)


def test_website_picture_draws_every_record_once():
    demo = showcase.demo()
    field = demo["field"]
    assert len(field["marks"]) == demo["events"]
    assert len(field["people"]) == demo["accounts"]
    intruder = [m for m in field["marks"] if m[3]]
    assert intruder and {field["people"][m[1]] for m in intruder} == {demo["plain"]["people"][0]["who"]}
    assert any(r["bad"] for r in demo["raw"]) and not demo["raw"][0]["bad"]
