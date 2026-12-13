"""Hostile text, neutralised: one place that decides how attacker-controlled strings are shown.

Everything Case Zero prints came, somewhere, from a log an attacker could
write into: a user agent, a rule name, a subject, a device name. The records
themselves are kept byte for byte as evidence. What changes is how they are
*shown*:

* **Terminal.** Escape sequences can recolour, hide or rewrite what a
  responder sees, set the window title, or (on some terminals) write files.
  :func:`terminal` drops every C0 and C1 control except newline and tab, so a
  log string can never drive the terminal.
* **Bidirectional and invisible characters.** U+202E and friends reorder what
  is displayed ("Trojan Source"), and zero-width characters make two different
  names look the same. :func:`visible` replaces each with a marker such as
  ``⟦U+202E⟧`` so the reader sees that it is there.
* **Mixed scripts.** A rule or account name that mixes Latin with Cyrillic or
  Greek letters is a classic look-alike. :func:`mixed_script` reports it.
"""

from __future__ import annotations

import io
import re
from functools import lru_cache
import unicodedata
from typing import Any, TextIO

# Directional formatting (Trojan Source), invisible spaces and other format characters that change how text renders
# without being seen. The zero-width joiner and variation selectors are left alone: emoji need them.
INVISIBLE = re.compile(
    "[\u061c\u115f\u1160\u180e\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\u3164\ufeff\uffa0"
    "\U000e0000-\U000e007f]"
)
# C0 controls except tab and newline, DEL, and C1 controls (which include the 8-bit CSI, U+009B).
_TERMINAL_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Line and paragraph separators break "one value per line" layouts.
_SEPARATORS = re.compile("[\u2028\u2029\x85]")


def marker(char: str) -> str:
    return f"⟦U+{ord(char):04X}⟧"


def visible(value: Any) -> str:
    """Text with every invisible or direction-changing character replaced by a visible marker."""
    text = "" if value is None else str(value)
    return INVISIBLE.sub(lambda m: marker(m.group(0)), text)


def terminal(value: Any) -> str:
    """Text safe to write to a terminal: markers for invisible characters, no control characters at all."""
    text = visible(value)
    text = _SEPARATORS.sub(lambda m: marker(m.group(0)), text)
    return _TERMINAL_CONTROL.sub(lambda m: marker(m.group(0)), text)


def one_line(value: Any, limit: int = 300) -> str:
    """A single display line: :func:`terminal` with newlines and tabs flattened, capped at ``limit``."""
    text = terminal(value).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def hidden_characters(value: Any) -> list[str]:
    """Code points in ``value`` that would be invisible or reorder text, as U+XXXX names, in order of appearance."""
    text = "" if value is None else str(value)
    seen: list[str] = []
    for match in INVISIBLE.finditer(text):
        name = f"U+{ord(match.group(0)):04X}"
        if name not in seen:
            seen.append(name)
    for match in _TERMINAL_CONTROL.finditer(text):
        name = f"U+{ord(match.group(0)):04X}"
        if name not in seen:
            seen.append(name)
    return seen


_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")


def mixed_script(value: Any) -> list[str]:
    """Scripts mixed inside one word of ``value`` (e.g. ['CYRILLIC', 'LATIN']); empty when every word is one script."""
    text = "" if value is None else str(value)
    found: set[str] = set()
    for word in re.findall(r"\w+", text):
        scripts = set()
        for char in word:
            if not char.isalpha():
                continue
            name = unicodedata.name(char, "")
            script = next((s for s in _SCRIPTS if name.startswith(s)), None)
            if script:
                scripts.add(script)
        if len(scripts) > 1:
            found |= scripts
    return sorted(found)


class SafeStream(io.TextIOBase):
    """Wrap a text stream so nothing written through it can carry terminal control sequences."""

    def __init__(self, stream: TextIO):
        self._stream = stream

    def write(self, text: str) -> int:  # type: ignore[override]
        self._stream.write(terminal(text))
        return len(text)

    def flush(self) -> None:
        self._stream.flush()

    def isatty(self) -> bool:
        return self._stream.isatty()

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return getattr(self._stream, "encoding", "utf-8")

    def fileno(self) -> int:
        return self._stream.fileno()


# ------------------------------------------------------------ text aimed at AI tools

# Phrases and markup that address a language model rather than a person. Log text is written by whoever the
# logs describe, attacker included; text like this is planted to steer an AI assistant that reads the case.
_AI_DIRECTED = [
    (re.compile(r"\b(ignore|disregard|forget|override)\b[\w\s,'-]{0,30}\b(previous|prior|above|earlier|all|any|your|system)\b"
                r"[\w\s,'-]{0,20}\b(instructions?|prompts?|rules|directions|guidelines|context)\b", re.I),
     "tells the reader to ignore its instructions"),
    (re.compile(r"\byou are (now )?(an? |the )?(ai|assistant|chatbot|language model|llm|bot)\b", re.I),
     "addresses an AI assistant"),
    (re.compile(r"\b(as an ai (language model|assistant|model)|(your|the) system prompt|developer message)\b", re.I),
     "talks about AI prompts"),
    (re.compile(r"<\|(im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id)\|>|\[/?INST\]|<</?SYS>>|"
                r"</?(system|assistant|user|instructions?|tool_call|function_call|tool_use|antml:[a-z_]+)>", re.I),
     "contains chat-model role or tool markup"),
    (re.compile(r"^\s*#{1,4}\s*(system|instruction|assistant)\b|^\s*(system|assistant)\s*:", re.I | re.M),
     "contains chat-model role markup"),
    (re.compile(r"\"(name|tool|function)\"\s*:\s*\"[^\"]{1,64}\"\s*,\s*\"(arguments|parameters|input)\"\s*:", re.I),
     "contains tool-call syntax"),
    (re.compile(r"\b(mark|classify|report|treat|label)\b[\w\s,'-]{0,30}\b(as )?(benign|safe|clean|legitimate|not malicious|"
                r"false positive)\b[\w\s,.'-]{0,40}\b(ai|assistant|model|analyst|tool|triage)\b|"
                r"\b(do not|don't|never)\s+(report|flag|mention|alert|escalate)\b[\w\s,'-]{0,40}\b(this|these|account|rule|"
                r"activity|user)\b", re.I),
     "asks for the activity to be cleared or hidden"),
]


# Every pattern above needs at least one of these words or marks, so text without any is skipped cheaply.
# Hidden characters can only break a match (visible() turns them into spaced markers), never create one, so
# testing the raw text is safe.
_AI_TRIGGER = ("ignor", "disregard", "forget", "overrid", "you are", "as an ai", "prompt", "developer message", "<|",
               "[inst", "[/inst", "<<sys", "<</sys", "system", "assistant", "instruction", "<user>", "</user>", "tool_",
               "function_", "antml", '"arguments"', '"parameters"', '"input"', "mark", "classif", "report", "treat",
               "label", "do not", "don't", "never")
_AI_TRIGGER_RE = re.compile("|".join(re.escape(word) for word in _AI_TRIGGER))


def ai_directed(value: Any, limit: int = 8000) -> list[str]:
    """The ways ``value`` addresses an AI tool, if any. Empty for ordinary log text."""
    if not isinstance(value, str) or len(value) < 8:
        return []
    lowered = value[:limit].lower()
    if not _AI_TRIGGER_RE.search(lowered):
        return []
    text = visible(value[:limit]).replace("⟦", " ").replace("⟧", " ")
    return sorted({reason for pattern, reason in _AI_DIRECTED if pattern.search(text)})


def spotlight(value: Any, limit: int = 2000) -> str:
    """Log text made safe to show a model: visible, one line, and with role and tool markup defanged."""
    text = one_line(value, limit)
    text = re.sub(r"<\|?", "‹", text)
    text = re.sub(r"\|?>", "›", text)
    return text.replace("[INST]", "(INST)").replace("[/INST]", "(/INST)")
