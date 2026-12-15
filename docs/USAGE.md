# DAY RUINER PROTOCOL

Local-first OSINT + red-team suite in pure Python (standard library only).
No account, no telemetry, no handicapped free tier — the catalog
points at the real open-source tools and runs the ones you have installed.

## Run it (no Python knowledge needed)
- **Windows:** double-click `RUN-DAY-RUINER-PROTOCOL.bat`
- **macOS / Linux:** double-click `run.sh` (or `./run.sh`)
- Browser opens to the full-color workspace automatically.

Requires Python 3.10+ on the machine. To build a single double-click
executable with no Python needed: `python build_exe.py` (uses PyInstaller).

## What's inside
- **Enumerate tab** — paste a username/email/domain/IP/URL/wallet/hash;
  type auto-detected, applicable modules run with live animated status bars,
  ETA, per-module chips and an event log. Results build the case graph.
- **Workspace** — draggable/zoomable entity graph, entities-by-type donut,
  geo plot, catalog-coverage bars, timeline, manual entity entry,
  JSON/CSV/GraphML export.
- **Catalog** — every tool with a full descriptor: what it does and does not
  do, closed-source equivalent + honest closeness score, inputs/outputs,
  license, install, API-key needs, OPSEC notes, health. Exports as a
  standalone HTML file that works offline with no suite installed.
- **Glossary** — every term defined in plain language, including the
  closed-source names translated.
- **Doctor** — which catalog tools are actually installed on this machine.
- **Evidence vault** — every run stored in the case with SHA-256 of raw output.
- **Native modules** (built in, zero dependencies): DNS, reverse DNS,
  RDAP domain/IP, WHOIS, HTTP probe, TLS certificate SANs, email surface,
  username sweep across 40 platforms, file fingerprint, hash/wallet ID,
  plus authorization-gated port scan, banner grab, subdomain enumeration.
- **Red team / C2 / AD** — Sliver, Mythic, CALDERA, BloodHound CE, NetExec,
  Impacket, Responder, Metasploit, ZAP, sqlmap, Atomic Red Team and more in
  the catalog with launch descriptors.

## Authorization gate
Offensive modules (port scan, subdomain enum, C2/AD tooling) refuse to run
until an authorization + scope is recorded in the case file. This suite is
for investigations and testing you are authorized to perform.

## Honest limits
- Catalog tools are only as good as their upstream projects; health is
  marked "cataloged" until verified — Doctor tells you what's really
  installed, descriptors tell you what each tool cannot do.
- Username sweep 200s can lie; verify hits by eye.
- Case vault is local SQLite (`cases.db`); back it up like evidence.
- Not yet tested on Windows by the author of this build; tested on Linux
  Python 3.12 (see build notes in the delivery message).

## CLI (optional)
`python day_ruiner_protocol.py doctor | list | enumerate example.com |
export-catalog | native dns example.com`

## Command syntax — one simple form
Every function is called the same way, in the app's command bar or a terminal:
- `drp-enumeration-example.com`
- `drp enumeration example.com` (same thing)
- `drp-function enumeration example.com` (same thing)

Functions: `enumeration, dns, rdap, whois, tls, http, email, username,
ports, subdomains, banner, hash, wallet, file, doctor, catalog, glossary,
workspace, list, help` — e.g. `drp-username-johndoe`, `drp-dns-example.com`,
`drp-glossary-pivot`, `drp-doctor`, `drp-workspace`.
`pip install .` installs `drp` plus `drp-enumeration`, `drp-dns`, … as real
commands; without installing, use `./drp …` (Linux/macOS) or `drp.bat …` (Windows).

## Install all tools (companion script)
Double-click `INSTALL-ALL-TOOLS.bat` / `./install-all.sh`, or type
`drp-install`. A full-color picker opens: toggle any tool on/off, bulk-select
by division or tier, or use presets (Everything / Investigation core /
Red team / Lightweight). Live size/time totals, review-exact-commands screen,
dry-run mode, animated status bars, retry list for failures, choices
remembered, newly added catalog tools flagged NEW.
Terminal: `drp-install-redteam`, `drp-install-light`,
`drp-install-user-scanner` (just that one, asks first).
Python tools install into isolated venvs under `tools/venvs/` with shims in
`tools/bin/` — Doctor and the runner find them automatically. Go tools need
Go installed; Docker stacks pull images only (services start only if you
tick the box); dead tools are refused.

## Evidence packs + notifications
Every tool result is stored as its own pack folder:
`evidence_packs/<case>/<tool>/<timestamp>_<id>/` containing `manifest.json`,
`summary.md`, `result.json`, `raw.txt`, `entities.json` (SHA-256 in the
manifest). The Workspace page lists every pack; click one to visualize it
(entities discovered with type bars, raw result, file list) or download it
as a zip. As each individual search finishes — even while the rest of an
enumeration is still running — a toast fires with a "View evidence pack"
button straight to that pack; enable browser notifications for OS-level
pings too.

## Reverse image, facial, geolocation, photo metadata
`drp-image-<image-url-or-path>` (also `drp-reverse-…`, `drp-geo-…`, or just
paste an image URL into Enumerate): top-10 reverse image + facial lookup
pivots (Google Lens, Yandex, Bing, TinEye, SauceNAO, trace.moe deep-linked;
Lenso.ai, PimEyes, FaceCheck.ID, Search4Faces open-and-upload), EXIF
extraction (camera, timestamp, GPS), and geolocation links when GPS exists
(OpenStreetMap, Google Maps/Earth, SunCalc shadow analysis, PeakVisor,
Mapillary, Sentinel Hub). Pivot links are clickable inside the evidence
pack viewer. Facial lookup services are third parties — lawful basis only,
matches are candidates, not identification.

## Enumeration recipes (25 presets)
The Enumerate tab has a recipe dropdown: 25 presets for specific
investigation styles (username footprint, domain attack surface, image
provenance, photo geolocation, AD recon, disk triage, source verification,
and more), each with a description and a fictional scenario showing when it
comes in handy. Picking one shows its scenario card and runs exactly its
module/tool bundle; offensive recipes auto-tick the offensive toggle and
still require a recorded authorization. The same 25 appear as a gallery in
the Catalog tab (click to load) and as `Recipe: …` entries in the Glossary.

## Windows prerequisites + no-manual-install routes
The installer auto-installs missing prerequisites via winget (Git, Go,
Docker Desktop, MSYS2) and refreshes PATH in-process. Tools without a
native Windows package get a real route instead of a dead end: Sleuth Kit
official win32 zip (EXE+DLL into tools/bin), Suricata/Metasploit official
MSI + shim, Zeek official Docker image + tools/bin/zeek.bat wrapper,
Masscan MSYS2 pacman package + tools/bin/masscan.bat wrapper (DLLs via
PATH). pip tools with no distribution for your Python (SpiderFoot,
NetExec) fall back to git clone + requirements automatically.
`python windows_install_audit.py` runs the whole installer in an emulated
Windows environment (mocked platform/commands) and reports any tool that
still dead-ends.
