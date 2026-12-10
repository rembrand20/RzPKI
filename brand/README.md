# Rz//PKI — huisstijl

Rz//PKI hoort bij de Rz-familie (Rz//Sense). Slogan: **Trust, issued.**

| Bestand | Gebruik |
|---|---|
| `rzpki-icon.svg` | app-icoon: tegel + schild met "Rz" + hangslot |
| `rzpki-logo.svg` | woordmerk voor lichte achtergrond |
| `rzpki-logo-dark.svg` | woordmerk voor donkere achtergrond |
| `rzpki-icon-128.png` | icoon als PNG |

Favicon, `favicon.ico`, PWA-iconen en `manifest.webmanifest` staan in `containers/portal/app/public/`.

## Kleuren

| | Donker | Licht |
|---|---|---|
| Tegel | `#1c3170` → `#0e1838` | idem |
| Rand / schild | `#2f6bff` → `#22e3ff` | idem |
| Accent (slot) | `#22e3ff` | `#22e3ff` |
| "//" | `#f0a429` | `#b45309` |
| Naam | `#e6ecf7` | `#0b1120` |

## Lettertype

Orbitron (SIL Open Font License, zie `containers/portal/app/public/assets/fonts/OFL.txt`).
In de SVG's is de tekst omgezet naar paden, dus er is geen font nodig om ze te tonen.

## Naam

De weergavenaam is **Rz//PKI**. De technische naam blijft `rzpki` (mappen, containers,
CLI, database). Certificaatnamen (`RzPKI Root CA` enz.) houden geen `/`, omdat dat in een
X.509-subject verwarrend is.
