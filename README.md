![DAY RUINER PROTOCOL](docs/assets/banner.svg)

# DAY RUINER PROTOCOL

**The open-source OSINT / red-team suite that doesn't ship you a handicapped demo and then sell you the real thing.**

Every "best open source" suite follows the same script: a crippled free tier, a sponsor banner, and a sales call for the version that actually works. DAY RUINER PROTOCOL is the opposite bet — one local-first suite that catalogs, installs, and actually *runs* the open-source competitors to the closed-source tools, from identity enumeration all the way to red-team C2/AD, with every result filed as a hashed evidence pack in a case graph you own.

![tools](https://img.shields.io/badge/catalog-134_tools-ffb300?style=flat-square&labelColor=140d00)
![recipes](https://img.shields.io/badge/recipes-25-ffb300?style=flat-square&labelColor=140d00)
![glossary](https://img.shields.io/badge/glossary-142_terms-ffb300?style=flat-square&labelColor=140d00)
![windows audit](https://img.shields.io/badge/windows_audit-86%2F86_routes-ffb300?style=flat-square&labelColor=140d00)
![python](https://img.shields.io/badge/python-3_stdlib_only-ffb300?style=flat-square&labelColor=140d00)
![telemetry](https://img.shields.io/badge/telemetry-none-ffb300?style=flat-square&labelColor=140d00)

> **Screenshot slot:** drop your own capture of the amber terminal here (`docs/assets/screenshot.png`) — the live UI sells itself.

## 60-second start

```bat
RUN-DAY-RUINER-PROTOCOL.bat        :: Windows — opens the amber terminal
```
```bash
./run.sh                          # Linux / macOS
python day_ruiner_protocol.py serve
```

No account. No telemetry. Pure Python standard library — nothing to `pip install` for the suite itself. Your cases live in a local SQLite vault (`cases.db`) and `evidence_packs/` on your disk.

## The command syntax

Three ways to say the same thing, in the app's command bar or your terminal:

```text
drp-enumeration-example.com
drp enumeration example.com
drp-function enumeration example.com
```

Functions: `enumeration dns rdap whois tls http email people phone username ports subdomains banner hash wallet file image reverse geo voice audio doctor catalog glossary workspace install proxy`

**One catalog tool by itself** — every one of the 134 tools has an exact individual command:

```text
drp tool sherlock johndoe        # suite command: command bar or terminal
drp-tool-sherlock johndoe        # same thing, hyphen form
sherlock johndoe                 # the tool's own direct command, no suite needed
drp tool sherlock                # no target: prints exactly what to type
drp-list                         # every tool id with its exact command
```

In the app, the **“Run one tool by itself”** dropdown lists every tool grouped by division.
Click a tool's name and its exact command is auto-typed into the command bar for you —
you only type the target after it and press Enter, with verbose step-by-step instructions
on the card (what kind of target it takes, a filled-in example, the direct command for
later, install command, OPSEC). Console/web/service tools with no one-shot CLI say so
plainly and give exact launch instructions instead of a fake command. Offensive tools
still refuse to run until an authorization + scope is recorded in the case.

## What you get

- **Enumerate** — paste a person's name, username, email, domain, IP, URL, wallet, hash, or image. **A name runs people-search by default**: 50 pre-filled doors — people-search engines, address lookup, reverse phone, news hits, court/records, social, property/money, genealogy, dorks — plus username-variation sweeps. A phone number defaults to reverse-phone lookup. Type is auto-detected, modules stream live with a segmented status bar, and **each finished search notifies you immediately** with a jump straight to its evidence pack — no waiting for the whole run.
- **25 enumeration recipes** — investigation presets with fictional scenarios (below). The recipe dropdown names exactly which built-in modules and which catalog tools each recipe uses, with the exact command to call every one of them up individually later (suite command + the tool's own direct command, or exact launch instructions for console/web tools). Pick from the dropdown, read the scenario, run the exact bundle — or click “type this command for me” next to any single tool in the recipe to run just that one.
- **TRUE LIVE CRT terminal** — an illustrated old-school CRT monitor in the Enumerate tab. The monitor is a display; the text is **true live**: real output lines from real tools cascading as they happen, with a heartbeat showing time since the last true line so slow never looks dead. Knobs change phosphor color and cascade speed; toggle big/small text.
- **Evidence packs** — every tool result filed individually: `evidence_packs/<case>/<tool>/<timestamp>_<id>/` with manifest, summary, raw output, discovered entities, and SHA-256. Viewable and downloadable as zip from the Workspace.
- **Workspace** — draggable entity graph, entities-by-type donut, geo plot, catalog coverage, timeline, JSON/CSV/GraphML export.
- **Catalog** — 134 tools with honest descriptors: what it replaces, how close it gets, what it *doesn't* do, license, OPSEC notes, risk, and health. Also exported as a standalone offline HTML file.
- **Glossary** — 142 terms, including every recipe, so nobody needs a Python background to follow along.
- **Doctor** — tells you exactly which catalog tools are installed and which aren't. No pretending.
- **Reverse image / face / geo** — top-10 reverse-image and facial-lookup pivots (Google Lens, Yandex, Bing, TinEye, SauceNAO, trace.moe, Lenso, PimEyes, FaceCheck, Search4Faces), pure-stdlib EXIF/GPS extraction, and geolocation links (OSM, Maps, Earth, SunCalc, PeakVisor, Mapillary, Sentinel).
- **Proxy list, refreshed on every launch** — pulls updated public proxy lists (TheSpeedX + monosans, http/socks4/socks5), dedupes, and writes `tools/proxy/proxies.txt` plus copies everywhere tools look (`tools/proxies.txt`, suite root, every `tools/git/*` and `tools/docker/*` folder), with `proxies.json` metadata and `proxy.env`. External tools get `DRP_PROXY_FILE` in their environment. `drp-proxy` refreshes on demand. No default proxy is wired into the environment — tools opt in via `DRP_PROXY_FILE`, or you set `DRP_PROXY` yourself. Referenced here so you know proxies are available: if you're searching data you don't want sent through public proxies, remove `proxies.txt`, use `--no-proxy`, or point the tool at a direct connection first.
- **Authorization gate** — offensive modules (port scan, banner grab, subdomain brute force, C2/AD tooling) refuse to run until an authorization + scope is recorded in the case. Threat level in the banner reflects case state.

![Architecture](docs/assets/architecture.svg)

## The companion installer — no manual dead-ends

```bat
INSTALL-ALL-TOOLS.bat             :: picker GUI: toggle tools, presets, live size/time totals
drp-install                       :: same, from terminal
drp-install-redteam               :: preset
drp-install-sleuthkit             :: one tool
```

- Prerequisites **install themselves**: Git, Go, Docker Desktop, and MSYS2 auto-install via winget/apt/brew with PATH refreshed in-process.
- pip tools go into isolated per-tool venvs with shims in `tools/bin/`; a pip package with no distribution for your Python falls back to git clone + requirements automatically.
- Tools with no native Windows package get a real route, not a shrug: Sleuth Kit official win32 zip (EXE+DLL together into `tools/bin`), Suricata/Metasploit official MSI + shim, Zeek official Docker image + wrapper, Masscan MSYS2 package + wrapper with DLLs on PATH.
- Docker stacks clone and pull images; services start only if you tick the box.
- **Verbose recipe instructions (v1.1.7):** every one of the 27 recipes now carries full how-to-use instructions on its card and in the Catalog gallery — when to use it, prerequisites (installs, API keys, authorization), exactly what to type as the target with an example, step-by-step running order, what output to expect and where it lands, how to interpret results, and what to do if it comes back empty — plus a general "How recipes work, step by step" explainer above the recipe picker.
- **Installed state is remembered (v1.1.6):** reopening the installer recognizes what's already on disk — `tools/bin` shims (`.bat`/`.exe`/`.cmd`/`.ps1`), pip venv executables, and `tools/git` / `tools/docker` clones — plus a persistent `install_state.json` registry for winget/OS/Docker-image installs that leave no local marker. Already-installed tools are skipped on re-run (no duplicate downloads/clones/venvs; `--force` reinstalls), incomplete Docker outcomes stay on the retry list, and release archives are staged outside `tools/bin` and cleaned up, so no stranded zips pile up next to the shims.
- `python windows_install_audit.py` runs the whole installer in an emulated Windows environment and reports any tool that still dead-ends. Current score: **134/134**.

## 27 enumeration recipes

| Recipe | Style | What it does |
|---|---|---|
| **Username Footprint** | identity | Map every public account tied to one handle, then pivot on linked names and bios. |
| **Email Breach Surface** | identity | Where an email is registered, what its domain exposes, and whether it surfaced in infostealer logs. |
| **Domain Attack Surface** | org | Full outside view of a domain: DNS, registration, certs, live hosts and subdomains. |
| **Organization Recon** | org | People, emails, hosts and public footprint of an organization, assembled into one graph. |
| **IP Infrastructure** | network | Who owns an IP, what hostname points back, and what services it exposes. |
| **Image Provenance** | media | Find where an image came from, earliest appearance, and every copy in circulation. |
| **Reverse Face Lookup (lawful)** | identity | Candidate matches for a face across public web images. Lawful basis required; matches are leads, not ID. |
| **Photo Geolocation** | geo | EXIF/GPS first, then terrain, street-view and satellite comparison to pin where a photo was taken. |
| **Chronolocation / Shadow Check** | geo | Test when a photo was taken using shadow direction, sun position and timestamps. |
| **Social Account Cluster** | social | Cluster one person's public accounts and archive their public media before it changes. |
| **Dark Web Mention Hunt** | darkweb | Check whether a name, domain or email is being mentioned in dark-web indexes. |
| **Crypto Wallet Trail** | crypto | Identify the chain and trace public wallet flows with graph analytics. |
| **Phone Number Surface** | identity | Carrier/format intel and which services a number is registered with — without sending a single SMS. |
| **Person Public Footprint** | identity | Assemble a person's public footprint from handles they use openly. Public sources only. |
| **Executive Exposure Audit** | org | How exposed leadership emails and domains are to phishing and account takeover. |
| **Lookalike / Phishing Domain Hunt** | org | Find typosquat and lookalike domains impersonating a brand, and whether they are live. |
| **Subdomain Takeover Hunt** | redteam | Dangling subdomains pointing at unclaimed services. Authorization required for active steps. |
| **Web App Vuln Sweep (authorized)** | redteam | Template-based vuln scan, crawling and fuzzing of a web app you are authorized to test. |
| **Active Directory Recon (authorized)** | redteam | Map AD attack paths in a lab or authorized engagement: graph first, credentials never guessed. |
| **C2 Lab Setup (authorized)** | redteam | Stand up open-source C2/adversary emulation in an isolated lab for detection testing. |
| **Forensic Disk Triage** | forensics | First-pass disk image triage: partitions, deleted files, timeline, hashes, chain of custody. |
| **Mobile Device Triage** | forensics | Parse Android/iOS extractions and check for spyware indicators. |
| **Network SOC Hunt** | soc | Hunt suspicious traffic with Zeek/Suricata telemetry, packet search and SIEM correlation. |
| **Threat Intel Enrichment** | intel | Enrich indicators with intel platforms and case management: known-bad, campaigns, related IOCs. |
| **Source Verification** | journalism | Verify a source's media and identity claims: provenance, archives, account history. |

Each recipe ships with a fictional scenario in the app, the catalog gallery, and the glossary — e.g. *Image Provenance*: a "leaked" protest photo is going viral; TinEye shows it first appeared in 2019 in another country, and the recipe kills the story in one pass.

## The arsenal by division

| Division | Tools | Includes |
|---|---:|---|
| **crypto** | 1 | GraphSense |
| **dark-web** | 2 | Ahmia, OnionScan |
| **domain-attack-surface** | 13 | OWASP Amass, Subfinder, dnsx, httpx (ProjectDiscovery), Naabu, Katana … |
| **forensics** | 7 | Autopsy, The Sleuth Kit, ALEAPP, iLEAPP, MVT (Mobile Verification Toolkit), Velociraptor … |
| **geo-imagery** | 13 | CompreFace, OpenStreetMap / Overpass API, Google Lens, Yandex Images, Bing Visual Search, TinEye … |
| **identity** | 11 | User Scanner, Maigret, Sherlock, WhatsMyName, Holehe, h8mail … |
| **investigations** | 9 | SpiderFoot, Recon-ng, Aleph (OCCRP), OpenCTI, MISP, IntelOwl … |
| **network-soc** | 5 | Zeek, Suricata, Arkime, Wazuh, Shuffle |
| **red-team** | 11 | Sliver, Mythic, MITRE CALDERA, BloodHound Community Edition, NetExec, Impacket … |
| **social-media** | 8 | yt-dlp, gallery-dl, Instaloader, ExifTool, GHunt, Osintgram … |

<details>
<summary><b>Full catalog — all 134 tools, what they replace, closeness score</b></summary>

| Tool | Division | Open-source answer to | Closeness |
|---|---|---|---:|
| User Scanner | identity | Epieos / WebVetted identity lookup | 4 |
| Maigret | identity | ShadowDragon / people-search platforms | 4 |
| Sherlock | identity | WhatsMyName-style username search services | 3 |
| WhatsMyName | identity | Commercial username enumeration lists | 3 |
| Holehe | identity | Epieos email lookup | 3 |
| h8mail | identity | Commercial breach-lookup services | 3 |
| PhoneInfoga | identity | Commercial phone lookup (e.g. Truecaller-style) | 2 |
| Ignorant | identity | Commercial phone-account lookup | 3 |
| SpiderFoot | investigations | Maltego (automated OSINT collection) | 4 |
| Recon-ng | investigations | Maltego transforms (recon subset) | 3 |
| Aleph (OCCRP) | investigations | Palantir Gotham (document/entity search subset) | 3 |
| OpenCTI | investigations | Recorded Future / Mandiant Threat Intelligence | 4 |
| MISP | investigations | Commercial threat-intel sharing platforms | 4 |
| IntelOwl | investigations | VirusTotal-style multi-analyzer consoles | 3 |
| TheHive | investigations | Commercial SOAR/case-management (case subset) | 3 |
| Wayback Machine CDX API | investigations | Commercial web-archive search | 3 |
| archive.today | investigations | Commercial page-preservation services | 2 |
| OWASP Amass | domain-attack-surface | SecurityTrails / DNS intelligence platforms | 4 |
| Subfinder | domain-attack-surface | SecurityTrails subdomain search | 4 |
| dnsx | domain-attack-surface | Commercial DNS resolution tooling | 3 |
| httpx (ProjectDiscovery) | domain-attack-surface | BuiltWith / Wappalyzer-style probing | 4 |
| Naabu | domain-attack-surface | Shodan host scanning (active subset) | 3 |
| Katana | domain-attack-surface | Commercial web crawlers (Burp spider subset) | 3 |
| Nuclei | domain-attack-surface | Tenable/Nessus (template checks subset) | 4 |
| theHarvester | domain-attack-surface | Commercial email/host harvesting | 3 |
| Nmap | domain-attack-surface | Commercial network scanners | 5 |
| Masscan | domain-attack-surface | Shodan-scale scanning (self-run subset) | 3 |
| ZGrab2 | domain-attack-surface | Censys banner collection (self-run subset) | 3 |
| ffuf | domain-attack-surface | Burp Suite Intruder (fuzzing subset) | 4 |
| Shodan InternetDB API | domain-attack-surface | Shodan (free subset) | 2 |
| yt-dlp | social-media | Commercial video-download/evidence tools | 5 |
| gallery-dl | social-media | Commercial image-collection tools | 4 |
| Instaloader | social-media | Commercial Instagram monitoring | 3 |
| ExifTool | social-media | Commercial metadata/forensic viewers | 5 |
| GHunt | social-media | Epieos Google lookup | 3 |
| Osintgram | social-media | Commercial Instagram OSINT | 2 |
| CompreFace | geo-imagery | Clearview AI (self-hosted subset) | 2 |
| OpenStreetMap / Overpass API | geo-imagery | Google Maps Platform / commercial geo data | 4 |
| Ahmia | dark-web | DarkOwl dark-web search | 2 |
| OnionScan | dark-web | Commercial onion-service auditing | 3 |
| GraphSense | crypto | Chainalysis Reactor / TRM Labs | 3 |
| Autopsy | forensics | EnCase / FTK forensic suites | 4 |
| The Sleuth Kit | forensics | EnCase (CLI subset) | 4 |
| ALEAPP | forensics | Cellebrite Physical Analyzer (Android subset) | 4 |
| iLEAPP | forensics | Cellebrite Physical Analyzer (iOS subset) | 4 |
| MVT (Mobile Verification Toolkit) | forensics | Commercial spyware-detection services | 4 |
| Velociraptor | forensics | CrowdStrike Falcon (DFIR/hunting subset) | 4 |
| osquery | forensics | Commercial endpoint telemetry agents | 4 |
| Zeek | network-soc | Darktrace / commercial NDR (log subset) | 4 |
| Suricata | network-soc | Commercial IDS/IPS appliances | 4 |
| Arkime | network-soc | Commercial packet-capture platforms | 4 |
| Wazuh | network-soc | Splunk / commercial SIEM-XDR | 4 |
| Shuffle | network-soc | Palo Alto XSOAR / Splunk SOAR | 3 |
| Sliver | red-team | Cobalt Strike | 4 |
| Mythic | red-team | Cobalt Strike / Brute Ratel | 4 |
| MITRE CALDERA | red-team | Commercial adversary-emulation platforms | 3 |
| BloodHound Community Edition | red-team | Commercial AD attack-path tools (e.g. SpecterOps enterprise) | 5 |
| NetExec | red-team | Commercial AD/network exploitation suites | 4 |
| Impacket | red-team | Commercial AD protocol toolkits | 4 |
| Responder | red-team | Commercial LLMNR/NBT-NS poisoning tools | 4 |
| Metasploit Framework | red-team | Cobalt Strike (exploitation subset) / commercial exploit frameworks | 4 |
| OWASP ZAP | red-team | Burp Suite Professional | 3 |
| sqlmap | red-team | Commercial SQL-injection tools | 5 |
| Atomic Red Team | red-team | Commercial breach-and-attack simulation | 3 |
| Google Lens | geo-imagery | Clearview-style visual search (general) | 4 |
| Yandex Images | geo-imagery | TinEye/Google Lens alternative | 4 |
| Bing Visual Search | geo-imagery | Google Lens alternative | 3 |
| TinEye | geo-imagery | image provenance tracking | 3 |
| Lenso.ai | geo-imagery | PimEyes-style face/visual search | 3 |
| SauceNAO | social-media | anime/art source finder | 4 |
| trace.moe | social-media | anime scene finder | 4 |
| PimEyes | identity | Clearview AI (face search) | 3 |
| FaceCheck.ID | identity | Clearview AI (face search) | 3 |
| Search4Faces | identity | Clearview AI (face search) | 2 |
| SunCalc | geo-imagery | shadow/chronolocation analysis | 4 |
| PeakVisor | geo-imagery | terrain/peak identification | 3 |
| Mapillary | geo-imagery | Google Street View alternative | 3 |
| Sentinel Hub EO Browser | geo-imagery | Planet/Maxar satellite imagery | 3 |
| Google Earth | geo-imagery | satellite/3D terrain | 4 |
| GeoGuessr (practice) | geo-imagery | geolocation skill training | 2 |

</details>

## Honesty section

This project states its limits plainly, because the suites it replaces don't:

- Catalog health is marked honestly — most tools are `cataloged`, not individually verified end-to-end; `last_verified` is never invented.
- Username sweeps can false-positive on HTTP 200; the UI says verify manually.
- Reverse face lookup services are third parties; matches are candidates, not identification, and need a lawful basis.
- WHOIS/TLS and installer routes are tested in sandbox + emulated Windows; your machine is the live test, and Doctor reports what actually landed.
- The case vault is local SQLite — back it up like evidence.

## Safety & authorization

Built for investigations and testing you are authorized to perform. Offensive/C2/AD modules are gated behind a recorded authorization and scope in the case file, and their descriptors use launch notes rather than exploit walkthroughs. You are responsible for your lawful basis.

## Repo layout

```text
day_ruiner_protocol.py      the suite (pure stdlib, local web UI)
install_all_tools.py        companion installer + picker
windows_install_audit.py    emulated-Windows installer audit
catalog.json / glossary.json
day-ruiner-protocol-catalog.html   standalone offline catalog
docs/USAGE.md               full usage notes
test_day_ruiner_protocol.py
```

## License

Suite code: see repository license. Cataloged tools keep their own licenses — each descriptor states it.

---

*DAY RUINER PROTOCOL — enumerate everything, file the evidence, own the graph.*
