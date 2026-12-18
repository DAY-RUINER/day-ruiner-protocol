#!/usr/bin/env python3
"""
DAY RUINER PROTOCOL — companion installer.
Opens a full-color picker: choose exactly which tools to install (or not),
by card, division, tier or preset. Then installs through official routes
only, with live status bars, per-tool chips, a saved log and a retry list.

  drp-install                     open the picker
  drp-install-redteam             picker with red-team preset
  drp-install-light               picker with light preset
  drp-install-user-scanner        install just that one (asks first)
  python install_all_tools.py --preset core --dry-run
"""
import argparse, json, os, platform, shutil, subprocess, sys, threading, time
import urllib.request, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
import day_ruiner_protocol as drp

TOOLS_DIR = BASE / "tools"
CHOICES_FILE = BASE / "install_choices.json"
# Persistent record of completed installs (winget/OS/docker-image routes can
# leave no marker under tools/). Deliberately NOT shipped in the update zip,
# so extracting an update over an existing folder never wipes it.
STATE_FILE = BASE / "install_state.json"
LOG_FILE = BASE / "install.log"

# method, tier, est MB, est minutes, payload
# pip: package | go: module path | git: repo (+requirements flag)
# docker: repo to clone + compose pull | os: {apt, winget, brew} | binary: github repo
# none: nothing to install | dead: do not install
SPECS = {
 "user-scanner": ("pip","light",60,2,"user-scanner"), "maigret": ("pip","light",80,2,"maigret"),
 "sherlock": ("pip","light",40,1,"sherlock-project"), "holehe": ("pip","light",50,1,"holehe"),
 "h8mail": ("pip","light",50,1,"h8mail"), "ignorant": ("pip","light",40,1,"ignorant"),
 "phoneinfoga": ("binary","light",40,2,"sundowndev/phoneinfoga"),  # go install fails: embed client/dist not in module
 "whatsmyname": ("git","light",30,1,"https://github.com/WebBreacher/WhatsMyName"),
 "spiderfoot": ("git","medium",250,5,"https://github.com/smicallef/spiderfoot"),
 "recon-ng": ("git","medium",120,3,"https://github.com/lanmaster53/recon-ng"),
 "aleph": ("docker","heavy",4000,30,"https://github.com/alephdata/aleph"),
 "opencti": ("docker","heavy",6000,40,"https://github.com/OpenCTI-Platform/opencti"),
 "misp": ("docker","heavy",4000,30,"https://github.com/MISP/MISP"),
 "intelowl": ("docker","heavy",3000,25,"https://github.com/intelowlproject/IntelOwl"),
 "thehive": ("docker-image","heavy",2500,20,"strangebee/thehive:5.7"),  # StrangeBeeCorp/TheHive repo gone; official Docker Hub image
 "wayback-cdx": ("none","light",0,0,None), "archive-today": ("none","light",0,0,None),
 "internetdb": ("none","light",0,0,None), "overpass": ("none","light",0,0,None),
 "ahmia": ("none","light",0,0,None),
 "amass": ("go","medium",120,4,"github.com/owasp-amass/amass/v4/cmd/amass@latest"),
 "subfinder": ("go","light",50,2,"github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
 "dnsx": ("go","light",50,2,"github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
 "httpx": ("go","light",60,2,"github.com/projectdiscovery/httpx/cmd/httpx@latest"),
 "naabu": ("go","light",60,2,"github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
 "katana": ("go","light",70,2,"github.com/projectdiscovery/katana/cmd/katana@latest"),
 "nuclei": ("go","medium",150,4,"github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
 "theharvester": ("pip","light",80,2,"theHarvester"),
 "nmap": ("os","medium",120,3,{"apt":"nmap","winget":"Insecure.Nmap","brew":"nmap"}),
 "masscan": ("manual-os","medium",400,10,{"apt":"masscan","brew":"masscan","windows":"no MSYS2/winget package exists - use WSL/Kali (apt install masscan) or build from source under MSYS2 with libpcap; see https://github.com/robertdavidgraham/masscan"}),
 "zgrab2": ("go","light",50,2,"github.com/zmap/zgrab2/cmd/zgrab2@latest"),
 "ffuf": ("go","light",40,2,"github.com/ffuf/ffuf/v2@latest"),
 "yt-dlp": ("pip","light",30,1,"yt-dlp"), "gallery-dl": ("pip","light",40,1,"gallery-dl"),
 "instaloader": ("pip","light",60,2,"instaloader"), "ghunt": ("pip","light",80,2,"ghunt"),
 "exiftool": ("os","light",40,2,{"apt":"libimage-exiftool-perl","winget":"OliverBetz.ExifTool","brew":"exiftool"}),
 "osintgram": ("git","medium",150,4,"https://github.com/Datalux/Osintgram"),
 "compreface": ("docker","heavy",3500,25,"https://github.com/exadel-inc/CompreFace"),
 "onionscan": ("go","light",40,2,"github.com/s-rah/onionscan@latest"),
 "graphsense": ("docker","heavy",5000,40,"https://github.com/graphsense/graphsense-dashboard"),  # org page is not a repo; dashboard ships compose
 "autopsy": ("os","medium",600,8,{"apt":"autopsy","winget":"SleuthKit.Autopsy","brew":"autopsy"}),
 "sleuthkit": ("sleuthkit","medium",90,3,"sleuthkit/sleuthkit"),
 "aleapp": ("git","medium",200,4,"https://github.com/abrignoni/ALEAPP"),
 "ileapp": ("git","medium",200,4,"https://github.com/abrignoni/iLEAPP"),
 "mvt": ("pip","medium",150,4,"mvt"),
 "velociraptor": ("binary","medium",120,3,"Velocidex/velociraptor"),
 "osquery": ("os","medium",150,4,{"apt":"osquery","winget":"osquery.osquery","brew":"osquery"}),
 "zeek": ("zeek","heavy",900,15,{"apt":"zeek","brew":"zeek"}),
 "suricata": ("msi","medium",200,6,{"apt":"suricata","brew":"suricata","msi":"suricata","exe":r"C:\Program Files\Suricata\suricata.exe"}),
 "arkime": ("docker","heavy",3000,25,"https://github.com/arkime/arkime"),
 "wazuh": ("docker","heavy",5000,35,"https://github.com/wazuh/wazuh"),
 "shuffle": ("docker","heavy",3500,25,"https://github.com/Shuffle/Shuffle"),
 "sliver": ("binary","medium",200,4,"BishopFox/sliver"),
 "mythic": ("docker","heavy",4500,35,"https://github.com/its-a-feature/Mythic"),
 "caldera": ("git","medium",400,8,"https://github.com/mitre/caldera"),
 "bloodhound-ce": ("docker","heavy",2500,20,"https://github.com/SpecterOps/BloodHound"),
 "netexec": ("git","medium",300,6,"https://github.com/Pennyw0rth/NetExec"), "impacket": ("pip","medium",120,3,"impacket"),
 "responder": ("git","medium",60,2,"https://github.com/lgandx/Responder"),
 "metasploit": ("msi","heavy",1500,20,{"apt":"metasploit-framework","brew":"metasploit","msi":"https://windows.metasploit.com/metasploitframework-latest.msi","exe":r"C:\metasploit-framework\bin\msfconsole.bat"}),
 "zap": ("os","medium",400,6,{"apt":"zaproxy","winget":"ZAP.ZAP","brew":"zap"}),
 "sqlmap": ("pip","light",60,2,"sqlmap"),
 "atomic-red-team": ("git","medium",300,4,"https://github.com/redcanaryco/atomic-red-team"),
  "aha-music": ("none","light",0,0,None), "audiotag": ("none","light",0,0,None),
 "shazam": ("none","light",0,0,None), "soundhound": ("none","light",0,0,None),
 "whosampled": ("none","light",0,0,None),
 "pyannote-audio": ("pip","heavy",900,10,"pyannote.audio"),
"google-lens": ("none","light",0,0,None),
 "yandex-images": ("none","light",0,0,None),
 "bing-visual-search": ("none","light",0,0,None),
 "tineye": ("none","light",0,0,None),
 "lenso-ai": ("none","light",0,0,None),
 "saucenao": ("none","light",0,0,None),
 "trace-moe": ("none","light",0,0,None),
 "pimeyes": ("none","light",0,0,None),
 "facecheck-id": ("none","light",0,0,None),
 "search4faces": ("none","light",0,0,None),
 "suncalc": ("none","light",0,0,None),
 "peakvisor": ("none","light",0,0,None),
 "mapillary": ("none","light",0,0,None),
 "sentinel-hub": ("none","light",0,0,None),
 "google-earth": ("none","light",0,0,None),
 "geoguessr": ("none","light",0,0,None),
 "blackbird": ("pip", "light", 60, 2, "blackbird-osint"),
 "socialscan": ("pip", "light", 40, 1, "socialscan"),
 "nexfil": ("pip", "light", 40, 1, "nexfil"),
 "toutatis": ("pip", "light", 40, 1, "toutatis"),
 "userrecon": ("git", "light", 20, 1, "https://github.com/wishihab/userrecon"),  # issamelferkh/userrecon deleted; community copy
 "gobuster": ("go", "light", 40, 2, "github.com/OJ/gobuster/v3@latest"),
 "feroxbuster": ("binary", "light", 30, 1, "epi052/feroxbuster"),
 "nikto": ("git", "light", 40, 2, "https://github.com/sullo/nikto"),
 "wpscan": ("docker", "medium", 400, 6, "https://github.com/wpscanteam/wpscan"),
 "testssl": ("git", "light", 30, 1, "https://github.com/testssl/testssl.sh"),
 "gitleaks": ("binary", "light", 40, 2, "gitleaks/gitleaks"),  # go module declares zricethezav/gitleaks/v8; official binaries instead
 "trufflehog": ("binary", "medium", 80, 2, "trufflesecurity/trufflehog"),
 "gau": ("go", "light", 30, 1, "github.com/lc/gau/v2/cmd/gau@latest"),
 "waybackurls": ("go", "light", 20, 1, "github.com/tomnomnom/waybackurls@latest"),
 "assetfinder": ("go", "light", 20, 1, "github.com/tomnomnom/assetfinder@latest"),
 "rustscan": ("binary", "light", 30, 1, "RustScan/RustScan"),
 "dalfox": ("go", "light", 40, 2, "github.com/hahwul/dalfox/v2@latest"),
 "commix": ("git", "light", 40, 2, "https://github.com/commixproject/commix"),
 "xsstrike": ("git", "light", 40, 2, "https://github.com/s0md3v/XSStrike"),
 "twscrape": ("pip", "light", 50, 2, "twscrape"),
 "mediainfo": ("os", "light", 30, 1, {"apt": "mediainfo", "winget": "MediaArea.MediaInfo", "brew": "mediainfo"}),
 "hachoir": ("pip", "light", 30, 1, "hachoir"),
 "picarta": ("none", "light", 0, 0, None),
 "shadowmap": ("none", "light", 0, 0, None),
 "torbot": ("git", "medium", 120, 4, "https://github.com/DedSecInside/TorBot"),
 "darkdump": ("pip", "light", 40, 1, "darkdump"),
 "blockchair": ("none", "light", 0, 0, None),
 "mempool": ("none", "light", 0, 0, None),
 "etherscan": ("none", "light", 0, 0, None),
 "volatility3": ("pip", "medium", 150, 4, "volatility3"),
 "binwalk": ("pip", "medium", 120, 3, "binwalk"),
 "plaso": ("pip", "heavy", 500, 10, "plaso"),
 "hayabusa": ("binary", "medium", 80, 2, "Yamato-Security/hayabusa"),
 "chainsaw": ("binary", "light", 40, 1, "WithSecureLabs/chainsaw"),
 "yara": ("os", "light", 30, 1, {"apt": "yara", "winget": "VirusTotal.YARA", "brew": "yara"}),
 "capa": ("binary", "medium", 90, 2, "mandiant/capa"),
 "floss": ("binary", "medium", 70, 2, "mandiant/flare-floss"),
 "wireshark": ("os", "medium", 300, 5, {"apt": "tshark", "winget": "WiresharkFoundation.Wireshark", "brew": "wireshark"}),
 "bettercap": ("binary", "medium", 120, 4, "bettercap/bettercap"),  # go build needs CGO+libusb; official release zip instead
 "mitmproxy": ("pip", "medium", 120, 3, "mitmproxy"),
 "certipy": ("pip", "medium", 100, 3, "certipy-ad"),
 "bloodyad": ("pip", "light", 60, 2, "bloodyAD"),
 "kerbrute": ("go", "light", 40, 2, "github.com/ropnop/kerbrute@latest"),
 "enum4linux-ng": ("git", "light", 50, 2, "https://github.com/cddmp/enum4linux-ng"),
 "hashcat": ("hashcat", "medium", 200, 6, {"apt": "hashcat", "brew": "hashcat"}),  # no MSYS2/winget pkg; official zip from hashcat.net
 "john": ("john", "medium", 150, 5, {"apt": "john", "brew": "john-jumbo"}),  # Windows: official openwall/john-packages zip
 "hydra": ("manual-os", "medium", 150, 5, {"apt": "hydra", "brew": "hydra", "windows": "no MSYS2/winget package exists - use WSL/Kali (apt install hydra) or Cygwin; see https://github.com/vanhauser-thc/thc-hydra"}),
 "aircrack-ng": ("manual-os", "medium", 150, 5, {"apt": "aircrack-ng", "brew": "aircrack-ng", "windows": "no MSYS2/winget package exists - use WSL/Kali (apt install aircrack-ng); monitor-mode capture needs a compatible adapter/driver anyway"}),
}
PRESETS = {
 "all": lambda t, s: s[0] not in ("dead",),
 "light": lambda t, s: s[1] == "light" and s[0] not in ("dead", "none"),
 "core": lambda t, s: t["division"] in ("identity", "domain-attack-surface", "investigations")
                      and s[1] != "heavy" and s[0] not in ("dead", "none"),
 "redteam": lambda t, s: t["division"] == "red-team" and s[0] != "dead",
 "investigation": lambda t, s: t["division"] in ("identity", "investigations", "social-media", "geo-imagery")
                      and s[1] != "heavy" and s[0] not in ("dead", "none"),
 "none": lambda t, s: False,
}

def spec_for(tool):
    return SPECS.get(tool["id"], ("manual", "medium", 100, 5, None))

# ---------------- installed-state detection ----------------
# v1.1.6 fix: the old check was which(binary) or tools/bin/<binary> with no
# extension, so on Windows it missed every .bat shim (make_shim) and .exe
# binary (go/binary/sleuthkit routes) and never looked at git/docker clones.
# Tools were retained on disk; reopening the picker just couldn't see them
# and reverted to "~98 to install". Detection below mirrors what each route
# actually leaves behind, plus a persistent registry for routes that leave
# no local marker (winget/OS packages, pulled Docker images).
_BIN_EXTS = ("", ".bat", ".exe", ".cmd", ".ps1")

# winget/OS installs that may not land on PATH under the catalog binary name.
_KNOWN_OS_PATHS = {
    "nmap": [r"C:\Program Files (x86)\Nmap\nmap.exe",
             r"C:\Program Files\Nmap\nmap.exe"],
    "exiftool": [r"%LOCALAPPDATA%\Microsoft\WinGet\Links\exiftool.exe"],
    "autopsy": [r"C:\Program Files\Autopsy*\bin\autopsy64.exe",
                r"C:\Program Files\Autopsy*\bin\autopsy.exe",
                r"C:\Program Files (x86)\Autopsy*\bin\autopsy.exe"],
    "osquery": [r"C:\Program Files\osquery\osqueryi.exe"],
    "zap": [r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
            r"C:\Program Files\ZAP\Zed Attack Proxy\zap.exe",
            r"C:\Program Files (x86)\OWASP\Zed Attack Proxy\zap.bat"],
    "mediainfo": [r"C:\Program Files\MediaInfo\MediaInfo.exe"],
    "yara": [r"%LOCALAPPDATA%\Microsoft\WinGet\Links\yara.exe",
             r"%LOCALAPPDATA%\Microsoft\WinGet\Links\yara64.exe"],
    "wireshark": [r"C:\Program Files\Wireshark\tshark.exe"],
}

def load_install_state():
    """{"installed": {id: {...}}, "incomplete": {id: {...}}} — tolerant of a
    missing/corrupt file (disk evidence still counts without a registry)."""
    state = {"installed": {}, "incomplete": {}}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return state
    if isinstance(data, dict):
        for key in state:
            if isinstance(data.get(key), dict):
                state[key] = data[key]
    return state

def record_install_result(tool, msg, complete=True):
    """Merge one install outcome into install_state.json (never wiped).
    Incomplete outcomes are kept out of "installed" and recorded separately
    so they stay retryable instead of looking done on the next open."""
    state = load_install_state()
    entry = {"method": spec_for(tool)[0], "msg": str(msg), "saved": drp.now()}
    bucket, other = ("installed", "incomplete") if complete else \
                    ("incomplete", "installed")
    state[bucket][tool["id"]] = entry
    state[other].pop(tool["id"], None)
    try:
        tmp = STATE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(STATE_FILE)
    except Exception:
        pass
    return state

def outcome_is_complete(tool, msg):
    """False for outcomes that explicitly say re-run to finish (Docker
    engine down / images not pulled, MSI silent install failed). Zeek's
    wrapper is usable as-is (first run pulls the image), so it counts."""
    method = spec_for(tool)[0]
    text = str(msg)
    if method in ("docker", "docker-image") and (
            "Docker engine is not running" in text
            or "Docker engine stopped answering" in text):
        return False
    if "silent install failed" in text:
        return False
    return True

def _is_file(path):
    try: return path.is_file()
    except Exception: return False

def _nonempty_clone(path):
    """A clone dir with real content — an empty dir or a bare .git from an
    interrupted clone does not count."""
    try:
        return path.is_dir() and any(
            p.name != ".git" for p in path.iterdir())
    except Exception:
        return False

def _bin_evidence(binary):
    bindir = TOOLS_DIR / "bin"
    return any(_is_file(bindir / (binary + ext)) for ext in _BIN_EXTS)

def _dir_has_binary(root, binary):
    """Extract dirs (tools/<id>, tools/hashcat, tools/john): count only if
    the actual executable is in there, not just leftover archive files."""
    if not root.is_dir():
        return False
    names = {(binary + ext).lower() for ext in _BIN_EXTS if ext}
    names.add(binary.lower())
    try:
        for i, p in enumerate(root.rglob("*")):
            if i > 20000: break
            if p.is_file() and p.name.lower() in names:
                return True
    except Exception:
        pass
    return False

def _known_os_evidence(tool):
    import glob as _glob
    for pattern in _KNOWN_OS_PATHS.get(tool["id"], []):
        pattern = os.path.expandvars(pattern)
        if "*" in pattern:
            if any(_is_file(Path(p)) for p in _glob.glob(pattern)):
                return True
        elif _is_file(Path(pattern)):
            return True
    return False

def is_installed(tool, state=None):
    """True if the tool is already on this machine, from the persistent
    registry or from what its install route leaves on disk. Pre-registry
    installs are recognized from disk evidence alone."""
    method, tier, mb, mins, payload = spec_for(tool)
    if method == "none":
        return True  # API/web service, ready now
    if method == "dead":
        return False
    if state is None:
        state = load_install_state()
    if tool["id"] in state.get("incomplete", {}):
        return False  # started but not finished — keep it retryable
    if tool["id"] in state.get("installed", {}):
        return True
    binary = tool.get("binary") or tool["id"]
    if shutil.which(binary) or _bin_evidence(binary):
        return True
    if isinstance(payload, dict) and payload.get("exe") \
            and _is_file(Path(payload["exe"])):
        return True
    if _known_os_evidence(tool):
        return True
    tid = tool["id"]
    if method == "pip":
        venv = TOOLS_DIR / "venvs" / tid
        for sub in ("Scripts", "bin"):
            if any(_is_file(venv / sub / (binary + ext))
                   for ext in _BIN_EXTS):
                return True
        # pip-with-no-distribution fallback clones the repo instead
        return _nonempty_clone(TOOLS_DIR / "git" / tid)
    if method == "git":
        return _nonempty_clone(TOOLS_DIR / "git" / tid)
    if method == "docker":
        return _nonempty_clone(TOOLS_DIR / "docker" / tid)
    if method in ("binary", "hashcat", "john"):
        return _dir_has_binary(TOOLS_DIR / tid, binary)
    return False

def plan_rows(preset=None):
    seen = set()
    if CHOICES_FILE.exists():
        try: seen = set(json.loads(CHOICES_FILE.read_text()).get("seen", []))
        except Exception: pass
    state = load_install_state()
    rows = []
    for t in drp.catalog():
        method, tier, mb, mins, payload = spec_for(t)
        installed = is_installed(t, state)
        rows.append({**{k: t.get(k) for k in ("id","name","division","replaces","risk","health","install","repo")},
                     "method": method, "tier": tier, "est_mb": mb, "est_min": mins,
                     "installed": installed, "is_new": bool(seen) and t["id"] not in seen,
                     "default_on": bool(preset and PRESETS[preset](t, spec_for(t)) and not installed)})
    return rows

def commands_for(tool):
    method, tier, mb, mins, payload = spec_for(tool)
    b = tool.get("binary") or tool["id"]
    if method == "pip":
        return [f"python -m venv tools/venvs/{tool['id']}",
                f"tools/venvs/{tool['id']}/bin/pip install {payload}  (isolated venv + shim tools/bin/{b})"]
    if method == "go": return ["(Go auto-installs via winget/apt/brew if missing)", f"GOBIN=tools/bin go install {payload}"]
    if method == "git": return [f"git clone --depth 1 {payload} tools/git/{tool['id']}",
                                  "(+ venv + requirements.txt if present)"]
    if method == "docker": return [f"git clone --depth 1 {payload} tools/docker/{tool['id']}",
                                     "docker compose pull  (start only if you tick 'start services')"]
    if method == "os":
        mgr = "winget" if platform.system() == "Windows" else "brew" if platform.system() == "Darwin" else "apt"
        pkg = (payload or {}).get(mgr)
        return [f"{mgr} install {pkg}"] if pkg else [f"manual install — see {tool.get('repo')}"]
    if method == "binary": return [f"download latest official release asset from github.com/{payload} -> tools/bin/"]
    if method == "sleuthkit":
        return ["Windows: download official sleuthkit-*-win32.zip from github.com/sleuthkit/sleuthkit releases, extract bin/* (exe+dll together) -> tools/bin/",
                "Linux/macOS: apt/brew install sleuthkit"]
    if method == "msi": return ["Windows: download official MSI + silent install + tools/bin shim","Linux/macOS: apt/brew package"]
    if method == "zeek": return ["Windows: auto-install Docker if needed, pull official zeek/zeek image, tools/bin/zeek.bat wrapper","Linux/macOS: apt/brew zeek"]
    if method == "docker-image": return [f"docker pull {payload}",
                                          "(image only - full stack needs its backing services; see descriptor)"]
    if method == "manual-os": return [f"Windows: manual - {(payload or {}).get('windows','see descriptor')}",
                                       f"Linux/macOS: apt/brew install {(payload or {}).get('apt','')}"]
    if method == "hashcat": return ["Windows: download official hashcat zip from hashcat.net/files/, extract to tools/hashcat/, tools/bin/hashcat.bat wrapper (runs from its own folder)",
                                     "Linux/macOS: apt/brew install hashcat"]
    if method == "john": return ["Windows: download official winX64 zip from github.com/openwall/john-packages releases, extract to tools/john/, tools/bin/john.bat wrapper",
                                  "Linux/macOS: apt install john / brew install john-jumbo"]
    if method == "none": return ["nothing to install — API/web service, ready now"]
    if method == "dead": return ["DEAD upstream — installer refuses; see descriptor"]
    return [f"manual install — see {tool.get('repo')}"]

# ---------------- execution ----------------
# winget exit code when already installed and no upgrade applies
# (APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE, signed or unsigned form)
WINGET_ALREADY_INSTALLED_CODES = {-1978335189, 2316632107}
WINGET_ALREADY_INSTALLED_TEXT = ("already installed", "no available upgrade",
                                 "no newer package versions")

def is_winget_already_installed(returncode, output=""):
    if returncode in WINGET_ALREADY_INSTALLED_CODES:
        return True
    out = (output or "").lower()
    return returncode != 0 and any(t in out for t in WINGET_ALREADY_INSTALLED_TEXT)

def run_cmd(argv, job=None, timeout=1800, env=None, cwd=None, winget=False):
    if job: job_event(job, "$ " + " ".join(argv))
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(f"\n$ {' '.join(argv)}\n")
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              env=env, cwd=cwd)
        log.write(proc.stdout[-20000:] + proc.stderr[-20000:])
    if proc.returncode != 0:
        if winget and is_winget_already_installed(proc.returncode,
                                                  proc.stdout + proc.stderr):
            if job: job_event(job, "already installed (winget: no upgrade applicable) - counting as success")
            return proc
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        raise RuntimeError(f"exit {proc.returncode}: {' | '.join(tail)[:300]}")
    return proc

def winget_install(pkg_id, job=None, timeout=1800):
    return run_cmd(["winget", "install", "--id", pkg_id, "-e",
                    "--accept-source-agreements", "--accept-package-agreements"],
                   job, timeout=timeout, winget=True)

def make_shim(binary, target_path):
    bindir = TOOLS_DIR / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    if platform.system() == "Windows":
        (bindir / f"{binary}.bat").write_text(f'@echo off\r\n"{target_path}" %*\r\n')
    else:
        shim = bindir / binary
        shim.write_text(f'#!/bin/sh\nexec "{target_path}" "$@"\n'); shim.chmod(0o755)

def _refresh_path():
    """Pick up tools installed during this run (winget/apt/brew) without a restart."""
    extra = []
    if platform.system() == "Windows":
        extra = [r"C:\Program Files\Go\bin", r"C:\Program Files\Git\cmd",
                 str(Path.home() / "go" / "bin")]
    else:
        extra = ["/usr/local/go/bin", str(Path.home() / "go" / "bin"),
                 "/opt/homebrew/bin", "/usr/local/bin"]
    cur = os.environ.get("PATH", "")
    for d in extra:
        if d not in cur and Path(d).exists():
            cur = d + os.pathsep + cur
    os.environ["PATH"] = cur

def ensure_go(job=None):
    """Go installs itself automatically when a Go tool is selected."""
    _refresh_path()
    if shutil.which("go"): return shutil.which("go")
    if job: job_event(job, "Go not found — installing it automatically…")
    system = platform.system()
    if system == "Windows":
        if not shutil.which("winget"):
            raise RuntimeError("Go missing and winget unavailable — install Go from go.dev, then retry")
        winget_install("GoLang.Go", job, timeout=900)
    elif system == "Darwin":
        if not shutil.which("brew"):
            raise RuntimeError("Go missing and Homebrew unavailable — install Go from go.dev, then retry")
        run_cmd(["brew", "install", "go"], job, timeout=900)
    else:
        if shutil.which("apt-get"):
            run_cmd(["sudo", "-n", "apt-get", "install", "-y", "golang-go"], job, timeout=900)
        else:
            raise RuntimeError("Go missing and no apt — install Go from go.dev, then retry")
    _refresh_path()
    if not shutil.which("go"):
        raise RuntimeError("Go installed but not on PATH yet — restart the installer and retry")
    if job: job_event(job, f"✓ Go ready: {shutil.which('go')}")
    return shutil.which("go")


def _ensure_prereq(name, winget_id, apt_pkg, brew_pkg, job=None, note=""):
    _refresh_path()
    if shutil.which(name): return shutil.which(name)
    if job: job_event(job, f"{name} not found — installing it automatically…")
    system = platform.system()
    if system == "Windows":
        if not shutil.which("winget"):
            raise RuntimeError(f"{name} missing and winget unavailable — install {name} manually, then retry")
        winget_install(winget_id, job, timeout=1800)
    elif system == "Darwin":
        if not shutil.which("brew"):
            raise RuntimeError(f"{name} missing and Homebrew unavailable — install {name} manually, then retry")
        run_cmd(["brew","install",brew_pkg], job, timeout=1800)
    elif shutil.which("apt-get"):
        run_cmd(["sudo","-n","apt-get","install","-y",apt_pkg], job, timeout=1800)
    else:
        raise RuntimeError(f"{name} missing and no package manager route — install {name} manually, then retry")
    _refresh_path()
    found = shutil.which(name)
    if job: job_event(job, f"✓ {name} ready{': '+found if found else ' (may need a restart to appear on PATH)'} {note}")
    return found

def ensure_git(job=None):
    return _ensure_prereq("git", "Git.Git", "git", "git", job)

def ensure_docker(job=None):
    return _ensure_prereq("docker", "Docker.DockerDesktop", "docker.io", "docker", job,
                          note="— start Docker Desktop once so the engine runs")

def _write_wrapper(binary, lines):
    bindir = TOOLS_DIR / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    if platform.system() == "Windows":
        (bindir / f"{binary}.bat").write_text("\r\n".join(lines) + "\r\n")
    else:
        w = bindir / binary; w.write_text("\n".join(lines) + "\n"); w.chmod(0o755)
    return bindir / (binary + (".bat" if platform.system()=="Windows" else ""))

def install_msi(tool, payload, job=None):
    import re as _re
    url = payload.get("msi")
    if url == "suricata":
        url = None
        try:
            req = urllib.request.Request("https://suricata.io/download/", headers={"User-Agent":"DayRuinerProtocol"})
            page = urllib.request.urlopen(req, timeout=30).read().decode("utf-8","ignore")
            m = _re.search(r"Suricata-[\d.]+-1-64bit\.msi", page)
            if m: url = "https://www.openinfosecfoundation.org/download/windows/" + m.group(0)
        except Exception:
            pass
        url = url or "https://www.openinfosecfoundation.org/download/windows/Suricata-8.0.5-1-64bit.msi"
    dest_dir = TOOLS_DIR / "installers"; dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / Path(url).name
    if job: job_event(job, f"downloading official installer {url}")
    urllib.request.urlretrieve(url, dest)
    try:
        run_cmd(["msiexec","/i",str(dest),"/qn","/norestart"], job, timeout=1800)
        status = "installed silently"
    except Exception as e:
        status = f"MSI downloaded to {dest} but silent install failed ({e}) — right-click it, Run as administrator"
    exe = payload.get("exe")
    if exe and Path(exe).exists():
        _write_wrapper(tool.get("binary") or tool["id"], ["@echo off", f'"{exe}" %*'])
        status += f"; shim tools/bin/{tool.get('binary') or tool['id']}.bat -> {exe}"
    if tool["id"] == "suricata":
        status += " (live capture also needs Npcap from npcap.com)"
    return status

# ---------------- docker daemon ----------------
def docker_daemon_up():
    if not shutil.which("docker"):
        return False
    try:
        r = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                           capture_output=True, text=True, timeout=20)
        return r.returncode == 0 and bool(r.stdout.strip())
    except Exception:
        return False

def ensure_docker_daemon(job=None, wait_s=120):
    """True if the Docker engine answers. On Windows, try launching Docker
    Desktop and wait for the engine; never raise — callers degrade to a
    clear 'start Docker Desktop and re-run' note instead of a failure."""
    try:
        ensure_docker(job)
    except Exception as e:
        if job: job_event(job, f"Docker auto-install: {e}")
    if docker_daemon_up():
        return True
    if platform.system() == "Windows":
        for cand in (r"C:\Program Files\Docker\Docker\Docker Desktop.exe",
                     str(Path.home() / "AppData/Local/Programs/Docker/Docker Desktop.exe")):
            if Path(cand).exists():
                if job: job_event(job, "Docker engine not running — starting Docker Desktop…")
                try:
                    subprocess.Popen([cand], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
                except Exception:
                    break
                deadline = time.time() + wait_s
                while time.time() < deadline:
                    time.sleep(5)
                    if docker_daemon_up():
                        if job: job_event(job, "Docker engine is up")
                        return True
                break
    return docker_daemon_up()

# ---------------- python requirements ----------------
# Build/test-only packages that break installs on new Pythons (e.g.
# pyinstaller==6.8.0 has no distribution for Python 3.13) and are not
# needed to RUN the tool.
_REQ_DROP = {"pyinstaller", "pyinstaller-hooks-contrib", "pytest",
             "pytest-cov", "pytest-anyio", "iniconfig", "pluggy"}
# Binary-wheel packages whose old pins/caps have no wheel for current
# Python (lxml<5, pillow==old, cryptography<4, numpy==old, ...):
# relax to a floor so pip can pick a wheel that exists.
_REQ_RELAX = {"lxml", "pillow", "cryptography", "networkx", "pyopenssl",
              "numpy", "scipy", "scikit-learn", "igraph", "pyyaml"}

def sanitize_requirements(text):
    import re as _re
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        m = _re.match(r"^([A-Za-z0-9_.-]+)\s*(\[[^\]]*\])?\s*(.*)$", stripped)
        if not stripped or stripped.startswith(("#", "-", ".")) or not m:
            out.append(line); continue
        name = m.group(1).lower().replace("_", "-")
        if name in _REQ_DROP:
            out.append(f"# dropped by DRP installer (build/test-only): {stripped}")
            continue
        if name in _REQ_RELAX and m.group(3):
            spec, _, marker = m.group(3).partition(";")
            floor = _re.search(r"(?:==|>=|~=)\s*([0-9][^,;\s]*)", spec)
            if floor:
                rebuilt = f"{m.group(1)}{m.group(2) or ''}>={floor.group(1)}"
                if marker.strip():
                    rebuilt += f" ; {marker.strip()}"
                out.append(rebuilt)
                continue
        out.append(line)
    return "\n".join(out) + "\n"

def ensure_venv(tid, job=None):
    venv = TOOLS_DIR / "venvs" / tid
    fresh = not venv.exists()
    if fresh:
        run_cmd([sys.executable, "-m", "venv", str(venv)], job)
    pip = venv / ("Scripts/pip.exe" if platform.system() == "Windows" else "bin/pip")
    if fresh:
        # bundled ensurepip can be too old for current package metadata
        try:
            run_cmd([str(pip), "install", "--upgrade", "pip", "setuptools", "wheel"], job)
        except Exception as e:
            if job: job_event(job, f"pip self-upgrade skipped: {e}")
    return venv, pip

def install_requirements(tid, dest, job=None):
    """Install dest/requirements.txt into the tool venv, sanitized, with
    cwd=dest so relative wheel paths (ALEAPP/iLEAPP whl_files/) resolve."""
    req = dest / "requirements.txt"
    if not req.exists():
        return False
    venv, pip = ensure_venv(tid, job)
    sanitized = dest / ".drp-requirements.txt"
    sanitized.write_text(sanitize_requirements(
        req.read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
    run_cmd([str(pip), "install", "-r", str(sanitized)], job, cwd=str(dest))
    return True

def _git_install(tool, repo, job=None):
    ensure_git(job)
    tid = tool["id"]
    dest = TOOLS_DIR / "git" / tid
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists(): run_cmd(["git","-C",str(dest),"pull","--ff-only"], job)
    else: run_cmd(["git","clone","--depth","1",repo,str(dest)], job)
    if install_requirements(tid, dest, job):
        return f"cloned to tools/git/{tid} + venv requirements installed"
    return f"cloned to tools/git/{tid}"

def install_one(tool, job=None, start_services=False):
    method, tier, mb, mins, payload = spec_for(tool)
    tid, binary = tool["id"], tool.get("binary") or tool["id"]
    if method == "none": return "ready (no install needed)"
    if method == "dead": raise RuntimeError("dead upstream — refused, see descriptor")
    if method == "pip":
        venv, pip = ensure_venv(tid, job)
        try:
            run_cmd([str(pip), "install", "--upgrade", payload], job)
        except Exception:
            repo = tool.get("repo") or ""
            if "github.com" not in repo: raise
            if job: job_event(job, f"pip has no {payload} for this Python — falling back to git clone of {repo}")
            return _git_install(tool, repo, job)
        exe = venv / ("Scripts" if platform.system() == "Windows" else "bin") / \
              (binary + (".exe" if platform.system() == "Windows" else ""))
        if exe.exists(): make_shim(binary, exe)
        return f"installed in isolated venv, shim tools/bin/{binary}"
    if method == "go":
        ensure_go(job)
        bindir = TOOLS_DIR / "bin"; bindir.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "GOBIN": str(bindir)}
        run_cmd(["go", "install", payload], job, env=env)
        return f"go-installed to tools/bin/{binary}"
    if method in ("git", "docker"):
        ensure_git(job)
        dest = TOOLS_DIR / method / tid
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            run_cmd(["git", "-C", str(dest), "pull", "--ff-only"], job)
        else:
            run_cmd(["git", "clone", "--depth", "1", payload, str(dest)], job)
        if method == "git" and install_requirements(tid, dest, job):
            return f"cloned to tools/git/{tid} + venv requirements installed"
        if method == "docker":
            compose = next((dest / n for n in ("docker-compose.yml","docker-compose.yaml","compose.yml")
                            if (dest / n).exists()), None)
            if not compose:
                return f"cloned to tools/docker/{tid} — no compose file at repo root, follow its README"
            if not ensure_docker_daemon(job):
                return (f"cloned to tools/docker/{tid} — Docker engine is not running; "
                        f"start Docker Desktop, wait until it says running, then re-run "
                        f"the installer for {tool['name']} to pull images")
            try:
                run_cmd(["docker", "compose", "-f", str(compose), "pull"], job, timeout=3600)
            except Exception as e:
                low = str(e).lower()
                if "docker" in low and any(k in low for k in ("connect", "daemon", "pipe")):
                    return (f"cloned to tools/docker/{tid} — Docker engine stopped answering; "
                            f"start Docker Desktop and re-run to pull images")
                raise
            if start_services:
                run_cmd(["docker", "compose", "-f", str(compose), "up", "-d"], job, timeout=1800)
                return f"images pulled and services started from tools/docker/{tid}"
            return f"images pulled (not started) in tools/docker/{tid}"
        return f"cloned to tools/git/{tid}"
    if method == "msi":
        if platform.system() == "Windows": return install_msi(tool, payload, job)
        mgr = "brew" if platform.system() == "Darwin" else "apt"
        pkg = payload.get(mgr)
        if mgr == "brew" and shutil.which("brew"):
            run_cmd(["brew","install",pkg], job); return f"brew installed {pkg}"
        if shutil.which("apt-get"):
            run_cmd(["sudo","-n","apt-get","install","-y",pkg], job); return f"apt installed {pkg}"
        raise RuntimeError(f"no {mgr} route for {tid}")
    if method == "zeek":
        if platform.system() != "Windows":
            if platform.system() == "Darwin" and shutil.which("brew"):
                run_cmd(["brew","install","zeek"], job); return "brew installed zeek"
            if shutil.which("apt-get"):
                run_cmd(["sudo","-n","apt-get","install","-y","zeek"], job); return "apt installed zeek"
        _write_wrapper("zeek", ["@echo off", 'docker run --rm -v "%cd%:/work" -w /work zeek/zeek zeek %*'])
        if not ensure_docker_daemon(job):
            return ("tools/bin/zeek.bat wrapper created — Docker engine is not running; "
                    "start Docker Desktop and the first zeek run pulls the official "
                    "zeek/zeek image automatically (no native Windows build exists)")
        run_cmd(["docker","pull","zeek/zeek"], job, timeout=1800)
        return "official zeek/zeek Docker image pulled; tools/bin/zeek.bat wrapper created (no native Windows build exists)"
    if method == "docker-image":
        if not ensure_docker_daemon(job):
            return (f"Docker engine is not running — start Docker Desktop, then run: "
                    f"docker pull {payload} (or re-run the installer for {tool['name']})")
        run_cmd(["docker", "pull", payload], job, timeout=3600)
        return (f"official image {payload} pulled — note: {tool['name']} also needs its "
                f"backing services (see descriptor/README) before it can run")
    if method == "manual-os":
        system = platform.system()
        if system == "Darwin" and payload.get("brew") and shutil.which("brew"):
            run_cmd(["brew", "install", payload["brew"]], job)
            return f"brew installed {payload['brew']}"
        if system == "Linux" and payload.get("apt") and shutil.which("apt-get"):
            run_cmd(["sudo", "-n", "apt-get", "install", "-y", payload["apt"]], job)
            return f"apt installed {payload['apt']}"
        raise RuntimeError(f"manual install on {system}: {payload.get('windows') or tool.get('repo')}")
    if method == "hashcat":
        if platform.system() != "Windows":
            if platform.system() == "Darwin" and shutil.which("brew"):
                run_cmd(["brew", "install", "hashcat"], job); return "brew installed hashcat"
            if shutil.which("apt-get"):
                run_cmd(["sudo", "-n", "apt-get", "install", "-y", "hashcat"], job)
                return "apt installed hashcat"
            raise RuntimeError("manual install: https://hashcat.net/hashcat/")
        return install_hashcat_windows(job)
    if method == "john":
        if platform.system() != "Windows":
            if platform.system() == "Darwin" and shutil.which("brew"):
                run_cmd(["brew", "install", "john-jumbo"], job); return "brew installed john-jumbo"
            if shutil.which("apt-get"):
                run_cmd(["sudo", "-n", "apt-get", "install", "-y", "john"], job)
                return "apt installed john"
            raise RuntimeError("manual install: https://www.openwall.com/john/")
        return download_release(tool, "openwall/john-packages", job)
    if method == "sleuthkit":
        if platform.system() == "Windows":
            return download_sleuthkit_windows(job)
        if platform.system() == "Darwin" and shutil.which("brew"):
            run_cmd(["brew", "install", "sleuthkit"], job); return "brew installed sleuthkit"
        if shutil.which("apt-get"):
            run_cmd(["sudo", "-n", "apt-get", "install", "-y", "sleuthkit"], job)
            return "apt installed sleuthkit"
        return download_sleuthkit_windows(job)
    if method == "os":
        system = platform.system()
        if system == "Windows" and payload.get("winget") and shutil.which("winget"):
            winget_install(payload["winget"], job)
            return f"winget installed {payload['winget']}"
        if system == "Darwin" and payload.get("brew") and shutil.which("brew"):
            run_cmd(["brew", "install", payload["brew"]], job); return f"brew installed {payload['brew']}"
        if system == "Linux" and payload.get("apt") and shutil.which("apt-get"):
            run_cmd(["sudo", "-n", "apt-get", "install", "-y", payload["apt"]], job)
            return f"apt installed {payload['apt']}"
        raise RuntimeError(f"no package route on {system} — manual install: {tool.get('repo')}")
    if method == "binary":
        return download_release(tool, payload, job)
    raise RuntimeError(f"manual install — see {tool.get('repo')}")

def download_sleuthkit_windows(job=None):
    """Official pre-built Windows binaries — no compiling, DLLs stay with EXEs."""
    import zipfile as _zip
    req = urllib.request.Request(
        "https://api.github.com/repos/sleuthkit/sleuthkit/releases/latest",
        headers={"User-Agent": "DayRuinerProtocol"})
    with urllib.request.urlopen(req, timeout=30) as r: rel = json.loads(r.read())
    asset = next((a for a in rel.get("assets", [])
                  if a["name"].endswith("-win32.zip")), None)
    if not asset:
        raise RuntimeError("no win32 zip in latest Sleuth Kit release — see sleuthkit.org download page")
    bindir = TOOLS_DIR / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    staging_dir = TOOLS_DIR / ".downloads"; staging_dir.mkdir(parents=True, exist_ok=True)
    tmp = staging_dir / asset["name"]
    if job: job_event(job, f"downloading {asset['name']} ({asset['size']//1048576} MB) from official release")
    count = 0
    try:
        urllib.request.urlretrieve(asset["browser_download_url"], tmp)
        with _zip.ZipFile(tmp) as z:
            for name in z.namelist():
                if "bin" in Path(name).parts and not name.endswith("/"):
                    dest = bindir / Path(name).name
                    dest.write_bytes(z.read(name)); count += 1
                    if platform.system() != "Windows": dest.chmod(0o755)
    finally:
        tmp.unlink(missing_ok=True)
    if not (bindir / "fls.exe").exists() and not (bindir / "fls").exists():
        raise RuntimeError(f"extracted {count} files but fls not found in tools/bin")
    return f"{asset['name']}: {count} files (exe+dll) extracted to tools/bin/ — Doctor should now find fls"

def _extract_archive(archive, dest_dir):
    """Extract .zip/.tar.gz/.tgz into dest_dir; return list of file paths."""
    import tarfile, zipfile as _zip
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = archive.name.lower()
    if name.endswith(".zip"):
        with _zip.ZipFile(archive) as z:
            z.extractall(dest_dir)
            return [dest_dir / n for n in z.namelist() if not n.endswith("/")]
    if name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive) as t:
            try:
                t.extractall(dest_dir, filter="data")
            except TypeError:
                t.extractall(dest_dir)
            return [dest_dir / m.name for m in t.getmembers() if m.isfile()]
    return []

def _pick_release_asset(assets, system, machine):
    """Best official release asset for this OS/arch, or None."""
    os_keys = {"windows": ["windows", "winx64", "win64", "_win", "-win"],
               "darwin": ["darwin", "macos"],
               "linux": ["linux", "flatpak"]}.get(system, [system])
    best, best_score = None, -1
    for a in assets:
        name = a["name"].lower()
        if name.endswith((".sha256", ".sig", ".txt", ".asc", ".gpg")):
            continue
        if name.endswith((".7z", ".msi", ".dmg", ".pkg", ".deb", ".rpm")):
            continue  # cannot unpack/run these here; never strand one in bin/
        if "buildlog" in name or "checksum" in name:
            continue
        if not any(k in name for k in os_keys):
            continue
        score = 0
        if any(k in name for k in ("amd64", "x86_64", "x64")):
            score += 4
        if "arm" in name:
            score += 4 if ("arm" in machine or "aarch" in machine) else -10
        if any(k in name for k in ("386", "i386", "x32", "armv")):
            score -= 10
        if name.endswith((".zip", ".tar.gz", ".tgz")):
            score += 2
        if name.endswith(".7z"):
            score -= 5  # stdlib cannot extract 7z; prefer zip/tar
        if score > best_score:
            best, best_score = a, score
    return best if best_score >= 0 else None

_ARCHIVE_EXTS = (".zip", ".tar.gz", ".tgz", ".gz", ".7z")
_ARCHIVE_ALIASES = {"john": ("jtr",)}  # winX64_1_JtR.zip carries no "john"

def cleanup_stranded_archives(tool):
    """Remove leftover release archives for this tool from tools/bin (from
    interrupted/failed extracts). Only archive files whose name carries the
    tool id/binary/alias are touched; returns how many were removed."""
    bindir = TOOLS_DIR / "bin"
    if not bindir.is_dir():
        return 0
    needles = {tool["id"].lower(),
               (tool.get("binary") or tool["id"]).lower()}
    needles.update(_ARCHIVE_ALIASES.get(tool["id"], ()))
    removed = 0
    for p in bindir.iterdir():
        name = p.name.lower()
        if p.is_file() and name.endswith(_ARCHIVE_EXTS) \
                and any(n in name for n in needles):
            try:
                p.unlink(); removed += 1
            except Exception:
                pass
    return removed

def download_release(tool, repo, job=None):
    system = platform.system().lower(); machine = platform.machine().lower()
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                 headers={"User-Agent": "DayRuinerProtocol"})
    with urllib.request.urlopen(req, timeout=30) as r: rel = json.loads(r.read())
    pick = _pick_release_asset(rel.get("assets", []), system, machine)
    if not pick: raise RuntimeError(f"no {system} asset in latest {repo} release — manual: {tool.get('repo')}")
    lname = pick["name"].lower()
    if lname.endswith((".7z", ".msi", ".dmg", ".pkg", ".deb", ".rpm")):
        raise RuntimeError(f"{pick['name']} is not an archive this installer "
                           f"can unpack — manual: {tool.get('repo')}")
    bindir = TOOLS_DIR / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    binary = tool.get("binary") or tool["id"]
    # Stage the download outside tools/bin: an interrupted/failed run must
    # not strand a partial archive next to the shims (Jay's bin had six).
    staging_dir = TOOLS_DIR / ".downloads"; staging_dir.mkdir(parents=True, exist_ok=True)
    tmp = staging_dir / pick["name"]
    if job: job_event(job, f"downloading {pick['name']} ({pick.get('size', 0)//1048576} MB)")
    try:
        urllib.request.urlretrieve(pick["browser_download_url"], tmp)
        if lname.endswith((".zip", ".tar.gz", ".tgz")):
            extract_dir = TOOLS_DIR / tool["id"]
            staging = TOOLS_DIR / f".{tool['id']}.extracting"
            shutil.rmtree(staging, ignore_errors=True)
            try:
                files = _extract_archive(tmp, staging)
                exe_names = {binary.lower(), binary.lower() + ".exe"}
                exe = next((f for f in files if f.name.lower() in exe_names), None)
                if exe is None:
                    exe = next((f for f in files if f.suffix.lower() == ".exe"), None)
                if exe is None:
                    raise RuntimeError(f"{pick['name']} extracted but no "
                                       f"{binary} executable inside — not installed")
                try:
                    # swap the whole extract so no old-version files linger
                    shutil.rmtree(extract_dir, ignore_errors=True)
                    staging.rename(extract_dir)
                    exe = extract_dir / exe.relative_to(staging)
                except OSError:
                    # old copy locked (running): extract over it instead
                    files = _extract_archive(tmp, extract_dir)
                    exe = next((f for f in files if f.name.lower() in exe_names), None) \
                        or next((f for f in files if f.suffix.lower() == ".exe"), None)
                    if exe is None:
                        raise RuntimeError(f"{pick['name']} extracted to "
                                           f"{extract_dir} but no {binary} "
                                           f"executable inside — not installed")
            finally:
                shutil.rmtree(staging, ignore_errors=True)
            if system != "windows":
                exe.chmod(0o755)
            if platform.system() == "Windows":
                _write_wrapper(binary, ["@echo off", f'cd /d "{exe.parent}"', f'"{exe}" %*'])
            else:
                make_shim(binary, exe)
            cleanup_stranded_archives(tool)
            return f"downloaded {pick['name']} -> {extract_dir}, shim tools/bin/{binary} (verify against upstream checksums)"
        if lname.endswith(".gz"):
            import gzip as _gz
            dest = bindir / (binary + (".exe" if system == "windows" else ""))
            dest.write_bytes(_gz.decompress(tmp.read_bytes()))
        else:
            dest = bindir / (binary + ".exe") if system == "windows" \
                and lname.endswith(".exe") else bindir / pick["name"]
            shutil.move(str(tmp), str(dest))
        if system != "windows": dest.chmod(0o755)
        cleanup_stranded_archives(tool)
        return f"downloaded {pick['name']} -> {dest} (verify against upstream checksums)"
    finally:
        tmp.unlink(missing_ok=True)

def install_hashcat_windows(job=None):
    """Official hashcat zip from hashcat.net (no winget/MSYS2 package exists)."""
    import re as _re
    req = urllib.request.Request("https://hashcat.net/hashcat/",
                                 headers={"User-Agent": "DayRuinerProtocol"})
    page = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "ignore")
    versions = _re.findall(r"hashcat-([0-9]+(?:\.[0-9]+)+)\.7z", page)
    if not versions:
        raise RuntimeError("could not find current hashcat version on hashcat.net — manual: https://hashcat.net/hashcat/")
    version = max(versions, key=lambda v: [int(x) for x in v.split(".")])
    url = f"https://hashcat.net/files/hashcat-{version}.zip"
    dest_dir = TOOLS_DIR / "installers"; dest_dir.mkdir(parents=True, exist_ok=True)
    archive = dest_dir / f"hashcat-{version}.zip"
    if job: job_event(job, f"downloading official {url}")
    try:
        urllib.request.urlretrieve(url, archive)
        extract_dir = TOOLS_DIR / "hashcat"
        files = _extract_archive(archive, extract_dir)
    finally:
        archive.unlink(missing_ok=True)  # no stranded duplicate zip
    exe = next((f for f in files if f.name.lower() == "hashcat.exe"), None)
    if exe is None:
        raise RuntimeError(f"hashcat-{version}.zip extracted but hashcat.exe not found under {extract_dir}")
    _write_wrapper("hashcat", ["@echo off", f'cd /d "{exe.parent}"', f'"{exe}" %*'])
    return (f"hashcat {version} from hashcat.net -> {exe.parent}; "
            f"tools/bin/hashcat.bat wrapper (hashcat must run from its own folder)")

JOBS = {}
def job_event(job, msg, done=None, total=None):
    job["events"].append({"t": round(time.time() - job["started"], 1), "msg": msg})
    job["current"] = msg
    if done is not None: job["done"] = done
    if total is not None: job["total"] = total

def install_selected(ids, start_services=False, job=None, dry_run=False,
                     force=False):
    ids = list(dict.fromkeys(ids))  # dedupe, keep order
    tools = {t["id"]: t for t in drp.catalog()}
    results = []
    if job: job_event(job, f"{len(ids)} tools selected", 0, len(ids))
    for i, tid in enumerate(ids):
        tool = tools.get(tid)
        if not tool:
            results.append({"id": tid, "error": "unknown tool"}); continue
        if job: job_event(job, f"installing {tool['name']} ({spec_for(tool)[0]})", i, len(ids))
        try:
            if not force and is_installed(tool):
                # no duplicate downloads/clones/venvs for what's already here
                if dry_run:
                    msg = "dry-run: already installed — would skip"
                else:
                    cleaned = cleanup_stranded_archives(tool)
                    msg = "already installed — skipped (no re-download)"
                    if cleaned:
                        msg += f"; cleaned {cleaned} stranded archive(s) from tools/bin"
                    record_install_result(tool, msg, True)
                results.append({"id": tid, "ok": True, "complete": True,
                                "skipped": True, "msg": msg})
                if job: job_event(job, f"✓ {tool['name']}: {msg}",
                                  i + 1, len(ids))
                continue
            if dry_run:
                msg = "dry-run: " + " ; ".join(commands_for(tool))
                complete = True
            else:
                msg = install_one(tool, job, start_services)
                complete = outcome_is_complete(tool, msg)
                # remember across restarts; incomplete stays retryable
                record_install_result(tool, msg, complete)
            result = {"id": tid, "ok": complete, "complete": complete,
                      "msg": msg}
            if not complete:
                result["error"] = msg  # lands on the retry list, with reason
            results.append(result)
            if job: job_event(job, f"{'✓' if complete else '✗'} "
                                   f"{tool['name']}: {msg}", i + 1, len(ids))
        except Exception as e:
            results.append({"id": tid, "ok": False, "error": str(e)})
            if job: job_event(job, f"✗ {tool['name']}: {e}", i + 1, len(ids))
    if job:
        job["results"] = results; job["status"] = "done"; job["finished"] = time.time()
        ok = sum(r.get("ok", False) for r in results)
        job_event(job, f"finished: {ok}/{len(results)} ok — failures are your retry list", len(ids), len(ids))
    # remember choices + seen catalog (new-tool flagging)
    try:
        CHOICES_FILE.write_text(json.dumps(
            {"selected": ids, "seen": [t["id"] for t in drp.catalog()],
             "saved": drp.now()}, indent=2))
    except Exception: pass
    return results

PICKER_HTML = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DAY RUINER PROTOCOL — Install Tools</title>
<style>
:root{--bg:#0b0e1a;--panel:#141a30;--panel2:#1b2342;--ink:#eef1ff;--mut:#9aa6d6;
--acc:#ffb300;--acc2:#ff3d71;--acc3:#00e5ff;--acc4:#7c4dff;--ok:#00e676;--bad:#ff5252}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;color:var(--ink);
background:radial-gradient(1200px 600px at 15% -10%,#2a1a5e 0,transparent 60%),
radial-gradient(1000px 500px at 110% 0,#5e1030 0,transparent 55%),var(--bg);min-height:100vh}
header{padding:22px 28px 4px}h1{margin:0;font-size:30px;letter-spacing:2px;
background:linear-gradient(90deg,var(--acc),var(--acc2),var(--acc4),var(--acc3));
-webkit-background-clip:text;background-clip:text;color:transparent}
main{padding:10px 28px 120px}.card{background:linear-gradient(160deg,var(--panel2),var(--panel));
border:1px solid #2c3766;border-radius:16px;padding:14px;margin:10px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:12px}
.tool{cursor:pointer;opacity:.55;transition:all .15s}.tool.on{opacity:1;border-color:var(--acc3);
box-shadow:0 0 18px rgba(0,229,255,.25)}.tool.installed{opacity:.85}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;margin:2px 3px 2px 0}
.p-div{background:#26306b;color:#b9c4ff}.p-light{background:#004d33;color:#7dffc4}
.p-medium{background:#5c4a00;color:#ffe082}.p-heavy{background:#5e1030;color:#ff9db8}
.p-ok{background:#004d33;color:#7dffc4}.p-new{background:linear-gradient(90deg,var(--acc),var(--acc2));color:#14060d}
.p-dead{background:#4d0000;color:#ff9d9d}.mut{color:var(--mut)}.small{font-size:13px}
input,select{background:#0d1226;color:var(--ink);border:1px solid #33407a;border-radius:12px;padding:11px 14px;font-size:15px}
.btn{background:linear-gradient(90deg,var(--acc),var(--acc2));color:#14060d;border:0;border-radius:12px;
padding:13px 24px;font-weight:800;cursor:pointer;font-size:16px}
.btn2{background:var(--panel2);color:var(--ink);border:1px solid #33407a;border-radius:12px;padding:10px 16px;cursor:pointer;font-weight:600}
.row{display:flex;gap:9px;flex-wrap:wrap;align-items:center}
#dock{position:fixed;left:0;right:0;bottom:34px;background:rgba(11,14,26,.94);backdrop-filter:blur(8px);
border-top:2px solid #33407a;padding:14px 28px;display:flex;gap:16px;flex-wrap:wrap;align-items:center;z-index:5}
.barwrap{background:#0d1226;border:1px solid #33407a;border-radius:999px;height:26px;overflow:hidden;flex:1;min-width:220px}
.bar{height:100%;width:0%;border-radius:999px;position:relative;transition:width .35s cubic-bezier(.22,1,.36,1);
background:linear-gradient(90deg,var(--acc3),var(--acc4),var(--acc2),var(--acc));background-size:200% 100%;
animation:slide 1.6s linear infinite}
.bar::after{content:"";position:absolute;inset:0;background:repeating-linear-gradient(115deg,
rgba(255,255,255,.28) 0 14px,transparent 14px 28px);animation:stripes .7s linear infinite}
@keyframes slide{to{background-position:200% 0}}@keyframes stripes{to{transform:translateX(40px)}}
.bar.done{animation:none;background:linear-gradient(90deg,#00c853,var(--ok))}
.pct{font-size:34px;font-weight:900;background:linear-gradient(90deg,var(--acc3),var(--acc2));
-webkit-background-clip:text;background-clip:text;color:transparent}
.log{background:#070a16;border:1px solid #26306b;border-radius:14px;padding:12px;height:200px;overflow:auto;
font-family:ui-monospace,Consolas,monospace;font-size:13px;white-space:pre-wrap}
.chip{display:inline-block;padding:5px 11px;border-radius:999px;background:#0d1226;border:1px solid #33407a;margin:3px;font-size:13px}
.chip.ok{border-color:var(--ok);color:#7dffc4}.chip.bad{border-color:var(--bad);color:#ff9d9d}
.switch{font-size:20px}.tool.on .switch{color:var(--ok)}
code{background:#0d1226;padding:2px 7px;border-radius:7px;color:var(--acc3);font-size:12px}

/* ===== DAY RUINER signal-intelligence terminal skin ===== */
:root{--bg:#070500;--panel:#0d0900;--panel2:#120c00;--ink:#ffcf6e;--mut:#a97e2f;
--acc:#ffb300;--acc2:#ff7b00;--acc3:#6ec3ff;--acc4:#ffb300;--ok:#ffb300;--bad:#ff5252}
body{background:#070500;font-family:ui-monospace,SFMono-Regular,Consolas,"Courier New",monospace;
background-image:repeating-linear-gradient(0deg,rgba(255,179,0,.025) 0 1px,transparent 1px 3px)}
header{padding:0;width:100%}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;width:100%;
border-top:1px solid #6b4a00;border-bottom:1px solid #6b4a00;padding:8px 14px;background:#0a0700;letter-spacing:2px;font-size:14px}
.topbar .live{border:1px solid #6b4a00;padding:3px 16px}
.topbar .threat{border:1px solid #ff7b00;color:#ff7b00;padding:3px 14px}
.topbar .clock{background:#000;padding:3px 12px;color:#ffe9b0}
.titleband{position:relative;width:100%;border-bottom:1px solid #6b4a00;background:#0a0700;
overflow:hidden;padding:8px 10px 10px;text-align:center}
.titleband svg{position:absolute;left:0;right:0;top:50%;transform:translateY(-50%);width:100%;height:80px;opacity:.55}
.titleband h1{position:relative;margin:0;font-family:Georgia,"Times New Roman",serif;font-weight:700;
font-size:clamp(28px,4.2vw,58px);letter-spacing:.38em;text-indent:.38em;line-height:1.05;color:#ffb300;background:none;
-webkit-text-fill-color:#ffb300;text-shadow:0 0 22px rgba(255,179,0,.75),0 0 60px rgba(255,140,0,.4)}
main{padding:2px 18px 130px}
.card{background:#0d0900;border:1px solid #6b4a00;border-radius:2px}
.tool.on{border-color:#ffb300;box-shadow:0 0 18px rgba(255,179,0,.3)}
.pill{border-radius:2px;border:1px solid #6b4a00;background:#000;color:#ffcf6e;letter-spacing:1px}
.p-div{color:#a97e2f}.p-light{color:#ffcf6e}.p-medium{color:#ff7b00;border-color:#ff7b00}
.p-heavy{color:#ff5252;border-color:#ff5252}.p-ok{color:#ffb300;border-color:#ffb300}
.p-new{background:#ffb300;color:#140c00}.p-dead{color:#ff5252;border-color:#ff5252}
input,select{background:#000;color:#ffe9b0;border:1px solid #6b4a00;border-radius:2px;font-family:inherit}
.btn{background:#ffb300;color:#140c00;border-radius:2px;letter-spacing:2px;font-family:inherit;
box-shadow:0 0 18px rgba(255,179,0,.35)}
.btn2{background:#0a0700;color:#ffcf6e;border:1px solid #6b4a00;border-radius:2px;font-family:inherit;letter-spacing:1px}
#dock{background:rgba(10,7,0,.96);border-top:1px solid #ffb300;padding:14px 18px}
#selBarWrap{display:flex;height:26px}
#selBarInstalled{height:100%;width:0%;transition:width .45s ease;
background:repeating-linear-gradient(90deg,#ffcf6e 0 16px,#0a0700 16px 20px);
box-shadow:0 0 16px rgba(255,207,110,.65)}
#selBarSelected{height:100%;width:0%;transition:width .45s ease;
background:repeating-linear-gradient(90deg,#ff7b00 0 16px,#0a0700 16px 20px);
box-shadow:0 0 16px rgba(255,123,0,.55)}
#selBarFailed{height:100%;width:0%;transition:width .45s ease;
background:repeating-linear-gradient(90deg,#ff5252 0 16px,#0a0700 16px 20px)}
.dockLegend{font-size:11px;letter-spacing:1px;color:var(--mut);margin-top:4px}
.dockLegend b{color:#ffcf6e}.dockLegend i{color:#ff7b00;font-style:normal}
.dockLegend u{color:#ff5252;text-decoration:none}
.barwrap{background:#000;border:1px solid #6b4a00;border-radius:2px}
.bar{background:repeating-linear-gradient(90deg,#ffb300 0 16px,#0a0700 16px 20px);
box-shadow:0 0 16px rgba(255,179,0,.5);animation:none;border-radius:0}
.bar::after{background:repeating-linear-gradient(0deg,rgba(0,0,0,.25) 0 1px,transparent 1px 3px);animation:none}
.bar.done{background:repeating-linear-gradient(90deg,#ffcf6e 0 16px,#0a0700 16px 20px)}
.pct{color:#ffb300;background:none;-webkit-text-fill-color:#ffb300;text-shadow:0 0 18px rgba(255,179,0,.6)}
.log{background:#050300;border:1px solid #6b4a00;border-radius:2px;color:#ffcf6e}
.chip{background:#000;border:1px solid #6b4a00;border-radius:2px;color:#ffcf6e}
.chip.ok{border-color:#ffb300;color:#ffcf6e}.chip.bad{border-color:#ff5252;color:#ff9d9d}
.switch{color:#7a5c1c}.tool.on .switch{color:#ffb300}
code{background:#000;color:#6ec3ff;border-radius:2px}
#ticker{position:fixed;left:0;right:0;bottom:0;background:#0a0700;border-top:1px solid #6b4a00;
color:#ff7b00;letter-spacing:2px;padding:8px 0;overflow:hidden;white-space:nowrap;z-index:6;font-size:13px}
#ticker span{display:inline-block;padding-left:100%;animation:tick 38s linear infinite}
@keyframes tick{to{transform:translateX(-100%)}}
.titleband h1.spread{display:flex;justify-content:space-between;align-items:center;width:100%;letter-spacing:0;text-indent:0;padding:0 2vw}.titleband h1.spread .sp{flex:0 0 4vw}
</style></head><body>
<header>
<div class="topbar"><span>◉ DAY RUINER PROTOCOL // ASSET ACQUISITION</span>
<span class="live">LIVE FEED</span><span class="threat" id="threatLvl">THREAT LVL: SELECT ASSETS</span>
<span class="clock" id="utcClock">--:--:-- UTC</span></div>
<div class="titleband">
<svg viewBox="0 0 1200 90" preserveAspectRatio="none"><path d="M0,45 Q150,5 300,45 T600,45 T900,45 T1200,45" fill="none" stroke="#ffb300" stroke-width="1.5"/><path d="M0,55 Q200,95 400,50 T800,40 T1200,55" fill="none" stroke="#a97e2f" stroke-width="1"/></svg>
<h1 class="spread"><span>D</span><span>A</span><span>Y</span><span class="sp"></span><span>R</span><span>U</span><span>I</span><span>N</span><span>E</span><span>R</span></h1>
<p class="mut">INSTALL TOOLS · PICK EXACTLY WHAT GETS INSTALLED — OR NOT · OFFICIAL SOURCES ONLY ·
ISOLATED VENVS · ALREADY-INSTALLED SKIPPED AUTOMATICALLY</p></div></header>
<main>
<div class="card"><div class="row">
 <b>Presets:</b>
 <button class="btn2" onclick="preset('all')">🌐 Everything</button>
 <button class="btn2" onclick="preset('core')">🎯 Investigation core</button>
 <button class="btn2" onclick="preset('redteam')">🔴 Red team only</button>
 <button class="btn2" onclick="preset('light')">🪶 Lightweight</button>
 <button class="btn2" onclick="preset('investigation')">🕵 Investigation</button>
 <button class="btn2" onclick="preset('none')">🚫 None</button>
 <input id="q" placeholder="🔎 search tools…" style="flex:1" oninput="render()">
</div>
<div class="row" id="divBtns" style="margin-top:10px"></div>
<div class="row" style="margin-top:8px">
 <span class="mut small">Tiers:</span>
 <button class="btn2" onclick="tier('light')">light</button>
 <button class="btn2" onclick="tier('medium')">medium</button>
 <button class="btn2" onclick="tier('heavy')">heavy / Docker</button>
 <label class="small"><input type="checkbox" id="startSvc"> start Docker services after pull</label>
 <label class="small"><input type="checkbox" id="dryRun"> dry-run (show commands, install nothing)</label>
</div></div>
<div class="grid" id="grid"></div>
<div class="card" id="jobCard" style="display:none">
 <div class="row"><span class="pct" id="pct">0%</span><span class="mut" id="jobState"></span></div>
 <div class="barwrap"><div class="bar" id="bar"></div></div>
 <div id="chips" style="margin:10px 0"></div><div class="log" id="log"></div>
 <div id="retry" style="margin-top:10px"></div>
</div>
</main>
<div id="ticker"><span id="tickerText">ALERT: ASSET ACQUISITION ONLINE /// SELECT TOOLS TO INSTALL /// OFFICIAL SOURCES ONLY ///</span></div>
<div id="dock">
 <div><b id="totals">0 tools</b><div class="mut small" id="totals2"></div>
 <div class="dockLegend" id="dockLegend"></div></div>
 <div class="barwrap" id="selBarWrap" title="installed / selected to install / failed">
  <div id="selBarInstalled"></div><div id="selBarSelected"></div><div id="selBarFailed"></div></div>
 <button class="btn2" onclick="review()">Review commands</button>
 <button class="btn" id="goBtn" onclick="go()">INSTALL SELECTED →</button>
</div>
<dialog id="revDlg" style="background:#141a30;color:#eef1ff;border:1px solid #33407a;border-radius:16px;max-width:820px;width:94vw;max-height:86vh">
<h3>Exact commands that will run</h3><div class="log" id="revBody" style="height:55vh"></div>
<div class="row" style="margin-top:12px"><button class="btn2" onclick="document.getElementById('revDlg').close()">Close</button></div></dialog>
<script>
let ROWS=[], SEL=new Set(), FAILED=new Set(), INSTALLING=false;
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
async function api(p,o){const r=await fetch(p,o);const j=await r.json();if(!r.ok)throw new Error(j.error||r.status);return j;}
async function init(presetName,keepSel){
 const prevSel=keepSel?new Set(SEL):null;
 ROWS=await api("/api/plan"+(presetName?"?preset="+presetName:""));
 const saved=JSON.parse(localStorage.getItem("drp-install-sel")||"null");
 SEL=new Set();
 ROWS.forEach(r=>{ if(r.installed||r.method==="dead")return;
  if(prevSel?prevSel.has(r.id)
     :(r.default_on||(!presetName&&saved&&saved.includes(r.id))))SEL.add(r.id); });
 FAILED=new Set([...FAILED].filter(id=>{const r=ROWS.find(x=>x.id===id);
  return r&&!r.installed;}));
 const divs=[...new Set(ROWS.map(r=>r.division))].sort();
 $("divBtns").innerHTML=divs.map(d=>`<button class="btn2" onclick="division('${d}')">${d}</button>`).join("");
 render(); }
/* live installed-state refresh: reacts to tools installed outside this page */
async function refreshInstalled(){
 if(INSTALLING||!ROWS.length)return;
 let fresh; try{fresh=await api("/api/plan");}catch(e){return;}
 const byId=Object.fromEntries(fresh.map(r=>[r.id,r]));
 let changed=false;
 ROWS.forEach(r=>{ const f=byId[r.id];
  if(f&&f.installed!==r.installed){ r.installed=f.installed; changed=true;
   if(r.installed){SEL.delete(r.id);FAILED.delete(r.id);} } });
 if(changed)render(); }
setInterval(refreshInstalled,15000);
function render(){ const q=$("q").value.toLowerCase();
 const list=ROWS.filter(r=>!q||JSON.stringify(r).toLowerCase().includes(q));
 $("grid").innerHTML=list.map(r=>`<div class="card tool ${SEL.has(r.id)?"on":""} ${r.installed?"installed":""}"
   onclick="toggle('${r.id}')">
  <div class="row" style="justify-content:space-between"><b>${esc(r.name)}</b>
  <span class="switch">${r.installed?"✓":SEL.has(r.id)?"●":"○"}</span></div>
  <div><span class="pill p-div">${esc(r.division)}</span><span class="pill p-${r.tier}">${r.tier}</span>
  <span class="pill p-div">${esc(r.method)}</span>
  ${r.is_new?'<span class="pill p-new">NEW</span>':""}
  ${r.installed?'<span class="pill p-ok">installed ✓</span>':""}
  ${r.health==="dead"?'<span class="pill p-dead">dead — refused</span>':""}</div>
  <div class="small mut">replaces ${esc(r.replaces)} · ~${r.est_mb} MB · ~${r.est_min} min</div>
  <div class="small"><code>${esc(r.install||"")}</code></div></div>`).join("");
 totals(); }
function totals(){
 /* dynamic dock: counts only what still needs installing, reacts live
    as tools land (installed segment grows, GB/min estimate shrinks) */
 ROWS.forEach(r=>{ if(r.installed||r.method==="dead")SEL.delete(r.id); });
 const installed=ROWS.filter(r=>r.installed);
 const sel=ROWS.filter(r=>SEL.has(r.id)&&!r.installed);
 const failed=ROWS.filter(r=>FAILED.has(r.id)&&!r.installed&&!SEL.has(r.id));
 const mb=sel.reduce((a,r)=>a+r.est_mb,0), mins=sel.reduce((a,r)=>a+r.est_min,0);
 const pct=n=>ROWS.length?(n/ROWS.length*100):0;
 $("selBarInstalled").style.width=pct(installed.length)+"%";
 $("selBarSelected").style.width=pct(sel.length)+"%";
 $("selBarFailed").style.width=pct(failed.length)+"%";
 $("totals").textContent=INSTALLING
  ? "installing… "+installed.length+" of "+ROWS.length+" tools installed"
  : sel.length+" to install · "+installed.length+" already installed";
 $("totals2").textContent=sel.length
  ? `~${(mb/1024).toFixed(2)} GB · ~${mins} min estimated for the ${sel.length} not yet installed`+
    (sel.some(r=>r.tier==="heavy")?" · includes heavy Docker stacks":"")
  : (installed.length===ROWS.length&&ROWS.length
     ? "entire catalog installed ✓ — nothing left to acquire"
     : "nothing selected — pick tools above, installed ones are skipped automatically");
 $("dockLegend").innerHTML=
  `<b>■ installed ${installed.length}/${ROWS.length} (${Math.round(pct(installed.length))}%)</b>`+
  ` · <i>■ selected ${sel.length}</i>`+
  (FAILED.size?` · <u>■ failed ${FAILED.size} (still selected for retry)</u>`:"")+
  ` · □ remaining ${ROWS.length-installed.length-sel.length-failed.length}`;
 const go=$("goBtn");
 go.disabled=INSTALLING||!sel.length;
 go.textContent=INSTALLING?"INSTALLING…"
  : sel.length?`INSTALL ${sel.length} SELECTED →`
  : installed.length===ROWS.length&&ROWS.length?"ALL INSTALLED ✓":"INSTALL SELECTED →";
 if(!INSTALLING){
  $("threatLvl").textContent="THREAT LVL: "+(
   installed.length===ROWS.length&&ROWS.length?"FULLY ARMED"
   : sel.some(r=>r.tier==="heavy")?"HEAVY ASSETS QUEUED"
   : sel.length?"ASSETS QUEUED":"SELECT ASSETS");
  $("tickerText").textContent=
   `ALERT: ${installed.length} OF ${ROWS.length} TOOLS INSTALLED /// `+
   `${sel.length} SELECTED TO INSTALL /// ~${(mb/1024).toFixed(2)} GB /// `+
   `OFFICIAL SOURCES ONLY /// ALREADY-INSTALLED SKIPPED AUTOMATICALLY ///`;
 }
 localStorage.setItem("drp-install-sel",JSON.stringify([...SEL])); }
function toggle(id){ const r=ROWS.find(x=>x.id===id);
 if(r.installed||r.method==="dead")return;
 SEL.has(id)?SEL.delete(id):SEL.add(id); render(); }
async function preset(name){ SEL.clear();
 if(name!=="none"){ const rows=await api("/api/plan?preset="+name);
   rows.forEach(r=>{if(r.default_on&&!r.installed&&r.method!=="dead")SEL.add(r.id)}); }
 render(); }
function division(d){ const rows=ROWS.filter(r=>r.division===d&&!r.installed&&r.method!=="dead");
 const allOn=rows.every(r=>SEL.has(r.id));
 rows.forEach(r=>allOn?SEL.delete(r.id):SEL.add(r.id)); render(); }
function tier(t){ const rows=ROWS.filter(r=>r.tier===t&&!r.installed&&r.method!=="dead");
 const allOn=rows.every(r=>SEL.has(r.id));
 rows.forEach(r=>allOn?SEL.delete(r.id):SEL.add(r.id)); render(); }
async function review(){ const r=await api("/api/review",{method:"POST",
  headers:{"Content-Type":"application/json"},body:JSON.stringify({ids:[...SEL]})});
 $("revBody").textContent=r.lines.join("\n"); $("revDlg").showModal(); }
let poll=null;
async function go(){ if(!SEL.size){alert("Select at least one tool.");return;}
 INSTALLING=true; FAILED.clear();
 $("jobCard").style.display="block"; $("goBtn").disabled=true; $("bar").className="bar"; totals();
 $("jobCard").scrollIntoView({behavior:"smooth"});
 const {job_id}=await api("/api/install",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify({ids:[...SEL],start_services:$("startSvc").checked,dry_run:$("dryRun").checked})});
 clearInterval(poll); poll=setInterval(()=>pollJob(job_id),400); pollJob(job_id); }
async function pollJob(id){ let j; try{j=await api("/api/jobs/"+id);}catch(e){return;}
 /* react live: every finished tool flips to installed in the grid + dock,
    drops out of the selection, and shrinks the GB/min estimate */
 let dockChanged=false;
 (j.results||[]).forEach(res=>{ const r=ROWS.find(x=>x.id===res.id); if(!r)return;
  if(res.ok&&res.complete!==false&&!r.installed){r.installed=true;SEL.delete(r.id);FAILED.delete(r.id);dockChanged=true;}
  if(!res.ok&&!FAILED.has(r.id)){FAILED.add(r.id);dockChanged=true;} });
 if(dockChanged)render(); else totals();
 $("tickerText").textContent=
  `ALERT: INSTALLING ${esc(j.current||"")} /// ${j.done}/${j.total} DONE /// `+
  `${ROWS.filter(r=>r.installed).length} OF ${ROWS.length} TOOLS INSTALLED ///`;
 $("threatLvl").textContent="THREAT LVL: ACQUIRING ASSETS";
 const pct=j.total?Math.round(j.done/j.total*100):0;
 $("bar").style.width=pct+"%"; $("pct").textContent=pct+"%";
 $("jobState").textContent=j.current+` · ${Math.round((j.finished||Date.now()/1000)-j.started)}s`;
 $("log").textContent=j.events.map(e=>`[${e.t}s] ${e.msg}`).join("\n");
 $("log").scrollTop=$("log").scrollHeight;
 $("chips").innerHTML=(j.results||[]).map(r=>
  `<span class="chip ${r.ok?"ok":"bad"}">${r.ok?"✓":"✗"} ${esc(r.id)}</span>`).join("");
 if(j.status!=="running"){ clearInterval(poll); INSTALLING=false;
  $("bar").className="bar done";
  const fails=(j.results||[]).filter(r=>!r.ok);
  $("retry").innerHTML=fails.length?`<b>Retry list (${fails.length}):</b> `+
    fails.map(r=>`<div class="small">✗ ${esc(r.id)} — ${esc(r.error)}</div>`).join("")+
    `<button class="btn2" onclick="retryFails(${JSON.stringify(fails.map(r=>r.id)).replace(/"/g,"&quot;")})">Select only failures</button>`
    :"<b>All selected tools installed ✓</b> — open the workspace and enumerate.";
  init(null,true); } }
function retryFails(ids){ SEL=new Set(ids); FAILED.clear(); render(); window.scrollTo({top:0,behavior:"smooth"}); }
setInterval(()=>{const d=new Date();
 $("utcClock").textContent=d.toISOString().slice(11,19)+" UTC";},1000);
init(new URLSearchParams(location.search).get("preset"));
</script></body></html>
"""

class PickerHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_body(self, body, ctype="application/json", code=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        try:
            if u.path == "/": self.send_body(PICKER_HTML, "text/html; charset=utf-8")
            elif u.path == "/api/plan":
                self.send_body(json.dumps(plan_rows(q.get("preset", [None])[0])))
            elif u.path.startswith("/api/jobs/"):
                job = JOBS.get(u.path.rsplit("/", 1)[1])
                if not job: self.send_body(json.dumps({"error": "no such job"}), code=404)
                else: self.send_body(json.dumps({**job, "events": job["events"][-120:]}, default=str))
            else: self.send_body(json.dumps({"error": "not found"}), code=404)
        except Exception as e: self.send_body(json.dumps({"error": str(e)}), code=500)
    def do_POST(self):
        u = urlparse(self.path)
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if u.path == "/api/review":
                tools = {t["id"]: t for t in drp.catalog()}
                lines = []
                for tid in body.get("ids", []):
                    t = tools.get(tid)
                    if t: lines.append(f"# {t['name']} ({spec_for(t)[0]}/{spec_for(t)[1]})")
                    if t: lines += ["  " + c for c in commands_for(t)]
                self.send_body(json.dumps({"lines": lines}))
            elif u.path == "/api/install":
                jid = drp.uuid.uuid4().hex[:12]
                job = {"id": jid, "status": "running", "started": time.time(), "finished": None,
                       "done": 0, "total": len(body.get("ids", [])), "current": "starting",
                       "events": [], "results": []}
                JOBS[jid] = job
                def work():
                    try: install_selected(body.get("ids", []),
                                          bool(body.get("start_services")), job,
                                          bool(body.get("dry_run")),
                                          bool(body.get("force")))
                    except Exception as e:
                        job["status"] = "error"; job["finished"] = time.time()
                        job_event(job, f"fatal: {e}")
                threading.Thread(target=work, daemon=True).start()
                self.send_body(json.dumps({"job_id": jid}))
            else: self.send_body(json.dumps({"error": "not found"}), code=404)
        except Exception as e: self.send_body(json.dumps({"error": str(e)}), code=500)

def serve_picker(port=8766, preset=None):
    srv = ThreadingHTTPServer(("127.0.0.1", port), PickerHandler)
    url = f"http://127.0.0.1:{port}/" + (f"?preset={preset}" if preset else "")
    print(f"DAY RUINER PROTOCOL installer — {url}  (Ctrl+C to stop)")
    threading.Timer(0.6, lambda: drp.open_in_browser(url)).start()  # Chrome first, then Edge
    try: srv.serve_forever()
    except KeyboardInterrupt: print("\nstopped.")

def main(argv=None):
    ap = argparse.ArgumentParser(prog="drp-install",
        description="Install DAY RUINER PROTOCOL catalog tools — pick exactly which ones")
    ap.add_argument("--preset", choices=sorted(PRESETS), default=None,
                    help="open picker with preset, or with --yes install it directly")
    ap.add_argument("--tools", help="comma-separated tool ids, installs just those")
    ap.add_argument("--division", help="install one division")
    ap.add_argument("--dry-run", action="store_true", help="show commands, install nothing")
    ap.add_argument("--yes", action="store_true", help="skip confirmation")
    ap.add_argument("--start-services", action="store_true", help="docker compose up after pull")
    ap.add_argument("--force", action="store_true",
                    help="reinstall even if already installed (default: skip)")
    ap.add_argument("--port", type=int, default=8766)
    args = ap.parse_args(argv)
    ids = None
    if args.tools: ids = [x.strip() for x in args.tools.split(",") if x.strip()]
    elif args.division:
        ids = [r["id"] for r in plan_rows() if r["division"] == args.division and not r["installed"]]
    elif args.preset and (args.yes or args.dry_run):
        ids = [r["id"] for r in plan_rows(args.preset) if r["default_on"]]
    if ids is None:
        serve_picker(args.port, args.preset); return
    rows = {r["id"]: r for r in plan_rows()}
    print(f"{len(ids)} tools selected:")
    for tid in ids:
        r = rows.get(tid, {})
        print(f"  {tid:24s} {r.get('method','?'):7s} {r.get('tier','?'):7s} ~{r.get('est_mb',0)} MB")
        for c in commands_for(next(t for t in drp.catalog() if t["id"] == tid)):
            print(f"      {c}")
    if not args.yes and not args.dry_run:
        if input("\nInstall these? [y/N] ").strip().lower() not in ("y", "yes"):
            print("cancelled — nothing installed."); return
    results = install_selected(ids, args.start_services, dry_run=args.dry_run,
                               force=args.force)
    ok = sum(r.get("ok", False) for r in results)
    print(f"\n{ok}/{len(results)} ok. Log: {LOG_FILE}")
    for r in results:
        if not r.get("ok"): print(f"  ✗ {r['id']}: {r.get('error')}")

if __name__ == "__main__":
    main()
