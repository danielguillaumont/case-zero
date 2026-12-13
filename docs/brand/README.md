# Case Zero brand

Case Zero is what an IT lead, a managed service provider or an incident responder opens in the first hour of a business email compromise, often at night, often with an insurer or a business owner waiting. The brand has to read as calm, exact and evidential, and it should look like nothing else in security, where most brands are dark blue gradients, glowing shields and padlocks.

## The idea: an evidence file

Case Zero treats a tenant's logs the way a crime scene unit treats a room. It numbers what it finds, cites where each piece came from, and hands over a file that will stand up. The identity borrows from that world, not from "cyber":

* **The mark is evidence marker zero.** The yellow tent marker a forensic team puts down first, carrying a slashed zero, the way a terminal writes 0. It is the first piece of evidence and patient zero at once.
* **Ink and bone paper**, like a case file, with one yellow taken from the marker. Red is kept for one job: saying an account is compromised.
* **Numbered sections** (01 to 05), exhibit labels, a forensic scale bar, and record IDs in monospace, so log-derived facts always look different from prose.
* **Hard edges.** Square corners, 2 px ink rules, offset shadows instead of soft glows.

## Logo files

| File | Use |
|---|---|
| [`logo-on-light.svg`](logo-on-light.svg) | Wordmark on paper or white |
| [`logo-on-dark.svg`](logo-on-dark.svg) | Wordmark on ink |
| [`mark.svg`](mark.svg) | The marker alone, at 24 px and up |
| [`app-icon.svg`](app-icon.svg) | Favicon and app icon, the marker on an ink tile |
| [`social-preview.png`](social-preview.png) | Repository social card, 1280 × 640, built from [`social-preview.html`](social-preview.html) |

The wordmark is set in Archivo 800 at 82% width and outlined, so it renders the same everywhere. Write the name as **Case Zero** in text. Leave clear space of half the marker's height around the logo, and don't recolor, rotate or outline the marker.

## Color

| Name | Hex | Use |
|---|---|---|
| Ink | `#0e0e0c` | Text on paper, dark sections, the zero |
| Bone | `#f2eee4` | Page background, text on ink |
| Paper | `#fbf9f4` | Raised surfaces such as the lab and the question grid |
| Stone | `#625e54` | Secondary text on paper (5.6:1 on bone) |
| Marker | `#ffc81e` | The mark, primary buttons, highlights, labels on ink. Never for text on paper |
| Marker deep | `#c79a00` | The marker's shaded side, small accents on paper |
| Alert | `#d7261e` | Compromised verdicts only |
| Clear | `#1f7a4d` | No evidence of compromise, zero false positives |

## Type

* **Archivo** (variable, SIL OFL): headlines in 850 weight at 72 to 75% width, uppercase; body text at 100% width.
* **IBM Plex Mono** (SIL OFL): labels, section numbers, record IDs, hashes, commands, anything copied from a log.

Both fonts are served from the site itself, like the rest of it, so the page makes no outside requests.

## Voice

Plain, specific and sure of itself only where the evidence is. Lead with the answer ("Compromised"), then the reason, then the record. Put numbers that were measured in place of adjectives. Say what isn't known.
