"""How everything Case Zero draws looks: the mark, the colors and the type. See docs/brand/.

Ordinary things are ink on white. The one color, signal red, belongs to the intruder and to what they did.
"""

from __future__ import annotations

from casezero._font import MONA_SANS_WOFF2

FONT = ('@font-face{font-family:"Mona Sans";font-weight:200 900;src:url("data:font/woff2;base64,' + MONA_SANS_WOFF2 + '") format("woff2")}')

LIGHT = ("--ink:#0c0e13; --text:#353b47; --muted:#5d6573; --line:#e1e4ea; --edge:#c6cbd4; --bg:#f4f5f8; --card:#ffffff; "
         "--red:#d0103a; --orange:#a84408; --yellow:#825600; --green:#12704a; --accent:#0c0e13; --onink:#ffffff; "
         "--wash:#fdecef; --hit:#fff3c9; --focus:#2460ff; color-scheme:light;")
DARK = ("--ink:#eef1f5; --text:#c5ccd7; --muted:#98a1b0; --line:#262b35; --edge:#3d4452; --bg:#13161c; --card:#0b0d11; "
        "--red:#ff5a72; --orange:#ff9a57; --yellow:#e9bb52; --green:#56c893; --accent:#eef1f5; --onink:#0c0e13; "
        "--wash:#2b131b; --hit:#37300f; --focus:#7fa2ff; color-scheme:dark;")
TOKENS = (f":root {{ {LIGHT} --sans:\"Mona Sans\",system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif; "
          f"--mono:ui-monospace,\"SF Mono\",Menlo,Consolas,\"Liberation Mono\",monospace; }}\n"
          f"@media (prefers-color-scheme: dark) {{ :root:not([data-theme=light]) {{ {DARK} }} }}\n")

# The zero with a blade through it. Inline, so every page stays one self-contained file.
MARK = ('<svg class="mark" viewBox="0 0 32 32" aria-hidden="true"><path fill="currentColor" d="'
        'M19.2 2.95 17.09 7.13C16.74 7.04 16.37 7 16 7C12.41 7 9.5 11.03 9.5 16C9.5 17.62 9.81 19.14 10.35 20.45L7.84 25.41C5.89 22.96 4.7 19.65 4.7 16C4.7 8.4'
        '9 9.76 2.4 16 2.4C17.11 2.4 18.19 2.59 19.2 2.95ZM27.3 16C27.3 23.51 22.24 29.6 16 29.6C14.89 29.6 13.81 29.41'
        ' 12.8 29.05L14.91 24.87C15.26 24.96 15.63 25 16 25C19.59 25 22.5 20.97 22.5 16C22.5 14.38 22.19 12.86 21.65 11.55L24.16 6.59C26.11 9.04 27.3 12.35 27.3 16Z"/>'
        '<path fill="var(--red)" d="M21.05 2H25.15L10.95 30H6.85Z"/></svg>')
