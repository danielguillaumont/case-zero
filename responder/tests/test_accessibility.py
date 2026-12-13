import re

import pytest

from casezero.ingest import ingest
from casezero.letters import write_letters
from casezero.report import render
from casezero.synth import generate
from casezero.triage import analyze, load_overrides


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    out = tmp_path_factory.mktemp("a11y")
    generate("aitm_spread", 7, out, message_trace=True, web=True)
    return analyze(ingest(out / "evidence"), overrides=load_overrides(out / "ground_truth.json"))


def _luminance(hex_color: str) -> float:
    rgb = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_report_structure_for_keyboard_and_screen_readers(case):
    page = render(case)
    assert '<html lang="en">' in page
    assert page.count("<main") == 1 and '<main id="main"' in page
    assert '<a class="skip" href="#main">' in page and "a.skip:focus" in page
    assert ":focus-visible" in page and "prefers-reduced-motion" in page
    assert re.search(r'<nav[^>]*aria-label="', page)
    levels = [int(h) for h in re.findall(r"<h([1-6])[ >]", page)]
    assert levels.count(1) == 1
    assert all(b <= a + 1 for a, b in zip(levels, levels[1:])), "heading levels skip"
    assert not re.findall(r"<th(?=[ >])(?![^>]*scope=)", page), "table header without scope"
    for control in re.findall(r"<(?:input|select)\b[^>]*>", page):
        labelled = "aria-label=" in control or 'type="hidden"' in control
        if not labelled:  # wrapped in a <label>
            before = page[:page.index(control)]
            assert before.rfind("<label") > before.rfind("</label>"), control
    for button in re.findall(r"<button\b[^>]*>(.*?)</button>", page, re.S):
        assert re.sub(r"<[^>]+>", "", button).strip(), "button without a visible name"


def test_report_colours_meet_contrast_in_light_and_dark(case):
    page = render(case)
    themes = re.findall(r":root(?:\[data-theme=dark\])? \{([^}]*--ink:[^}]*)\}", page)
    assert len(themes) >= 2
    for block in themes:
        colours = dict(re.findall(r"--([a-z]+):(#[0-9a-fA-F]{6})", block))
        for text in ("ink", "muted", "red", "orange", "yellow", "green", "accent"):
            for surface in ("bg", "card"):
                if text in colours and surface in colours:
                    assert _contrast(colours[text], colours[surface]) >= 4.5, (text, surface, colours[text], colours[surface])


@pytest.mark.parametrize("lang, words", [
    ("fr", ("Bonjour", "Avis de sécurité")),
    ("es", ("Hola", "Aviso de seguridad")),
    ("de", ("Guten Tag", "Sicherheitshinweis")),
])
def test_letters_in_other_languages(case, tmp_path, lang, words):
    files = write_letters(case, tmp_path, org="Northwind Dental", contact="Dana, 555-0100", lang=lang)
    external = [f for f in files if f.startswith("external/") and f.endswith(".txt")]
    assert external and "staff-notice.txt" in files
    letter = (tmp_path / external[0]).read_text(encoding="utf-8")
    notice = (tmp_path / "staff-notice.txt").read_text(encoding="utf-8")
    assert words[0] in letter and words[1] in notice and "Northwind Dental" in letter
    assert "UTC" in notice and not re.search(r"\d{4}-\d{2}-\d{2}T", notice)  # dates in the reader's format
    assert "{" not in letter + notice  # every placeholder filled
    with pytest.raises(ValueError):
        write_letters(case, tmp_path / "x", lang="xx")
