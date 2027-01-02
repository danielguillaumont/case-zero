# Case Zero brand

Case Zero is what an IT lead, a managed service provider or a business owner opens in the first hour after someone got into a mailbox. It has to read as calm, exact and trustworthy, to people who have never done this before.

## The idea: one red thing

Almost everything in a company's logs is ordinary. The job is to find the few lines that aren't. So everything ordinary is ink, white or gray, and **red belongs to the intruder and what they did**. A reader learns that once and can then scan any screen.

* **The mark is a zero with a cut through it.** It is the slashed zero of a terminal, and the slash is the intrusion.
* **The signature picture is real data.** Every record is one line. The intruder's are red, and the stretch they were active in is enlarged below. The website, the reports and the social card all draw it from a case the engine solved, never from decoration.

## Logo files

| File | Use |
|---|---|
| [`logo-on-light.svg`](logo-on-light.svg) | Logo on white |
| [`logo-on-dark.svg`](logo-on-dark.svg) | Logo on night |
| [`mark.svg`](mark.svg) | The mark alone |
| [`app-icon.svg`](app-icon.svg) | Favicon and app icon |
| [`social-preview.png`](social-preview.png) | Repository social card, 1280 × 640, built from [`social-preview.html`](social-preview.html) |

The name is outlined, so it renders the same everywhere. Write it as **Case Zero** in text. Leave clear space of half the mark's height, and don't recolor or rotate it.

## Color

| Name | Light | Dark | Use |
|---|---|---|---|
| Ink | `#0c0e13` | `#eef1f5` | Headings, primary buttons |
| Text | `#3f4653` | `#b9c0cc` | Body text |
| Muted | `#5d6573` | `#9aa3b2` | Labels, secondary text |
| Line | `#e1e4ea` | | Hairlines between things |
| Ground | `#ffffff`, `#f4f5f8` | `#0b0d11` | Page backgrounds |
| Signal | `#d9123a` | `#ff4a63` | The intruder, what they did, a compromised verdict. Nothing else |
| Focus | `#2460ff` | | Keyboard focus only |

Amber and green appear only as small status labels, always with a word next to them. The engine's pages take their colors from `responder/src/casezero/brand.py`, and the site's are at the top of `site/src/style.css`.

## Type

* **Mona Sans** (variable, SIL OFL) for everything people read. Headlines are large, tight and sentence case.
* **Commit Mono** (SIL OFL) on the site, and the system's monospace in reports, for text copied from a log and nothing else.

The fonts are served from the site and embedded in the reports, so no page makes an outside request.

## Rules

* Put the answer first, in the largest type on the page.
* Separate things with space first, then a hairline. No drop shadows, gradients or glows.
* Corners are 7 px on controls and 12 px on panels.
* No uppercase labels, no numbered sections, no icons in tiles, no stock security imagery.
* Motion shows something happening, such as the lines being drawn. It stops for people who ask for less motion.
* A picture that could mislead is left out. A case with one recorded moment gets no timeline.

## Voice

Plain, specific, and sure of itself only where the evidence is. Lead with the answer, then the reason, then the record. Put measured numbers in place of adjectives. Say what isn't known.

## What it draws on

* Linear, [behind the latest design refresh](https://linear.app/now/behind-the-latest-design-refresh): structure should be felt, not seen, and nothing should compete for attention it hasn't earned.
* Vercel, [design guide](https://vercel.com/design.md): monochrome, with color only for meaning.
* Huntress, [identity dashboard redesign](https://www.huntress.com/blog/managed-itdr-dashboard-redesigned), and Material Security, [clarifying complexity through design](https://material.security/resources/clarifying-complexity-through-design): how security teams scan.
* Supercharge Design, [signs of generic interface design](https://supercharge.design/blog/60-signs-of-ai-slop-in-ui-design): a list of what to avoid.
