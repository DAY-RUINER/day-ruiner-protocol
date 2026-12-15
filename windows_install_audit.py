#!/usr/bin/env python3
"""Emulated-Windows audit: run the installer logic for every catalog tool
with platform mocked to Windows and external commands simulated, and report
any tool that still dead-ends (manual install / missing prerequisite).
No real downloads or installs happen. Exit 1 if any unexpected failure."""
import pathlib, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import install_all_tools as inst
import day_ruiner_protocol as drp

def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="drp-win-audit-"))
    inst.TOOLS_DIR = tmp / "tools"
    inst.LOG_FILE = tmp / "install.log"
    inst.CHOICES_FILE = tmp / "choices.json"
    present = {"winget"}
    commands = []
    inst.platform.system = lambda: "Windows"
    inst.shutil.which = lambda name: (f"C:\\fake\\{name}.exe" if name in present else None)
    def fake_run(argv, job=None, timeout=1800, env=None, cwd=None):
        argv = [str(a) for a in argv]
        commands.append(argv)
        joined = " ".join(argv)
        if argv[0] == "winget":
            for marker, name in (("Git.Git","git"),("GoLang.Go","go"),
                                 ("Docker.DockerDesktop","docker"),("MSYS2.MSYS2","msys2")):
                if marker in joined: present.add(name)
        if argv[:2] == ["git","clone"]:
            dest = pathlib.Path(argv[-1]); dest.mkdir(parents=True, exist_ok=True)
            (dest/"requirements.txt").write_text("")
            (dest/"docker-compose.yml").write_text("services: {}\n")
        if "venv" in argv:
            venv = pathlib.Path(argv[-1])
            (venv/"Scripts").mkdir(parents=True, exist_ok=True)
            (venv/"Scripts"/"pip.exe").write_text("")
        class R: returncode = 0; stdout = ""; stderr = ""
        return R()
    inst.run_cmd = fake_run
    # network downloads simulated
    def fake_retrieve(url, dest):
        pathlib.Path(dest).parent.mkdir(parents=True, exist_ok=True)
        import gzip as _gz
        pathlib.Path(dest).write_bytes(_gz.compress(b"fake") if str(dest).endswith(".gz") else b"fake")
        return str(dest), None
    inst.urllib.request.urlretrieve = fake_retrieve
    inst.download_sleuthkit_windows = lambda job=None: "simulated win32 zip -> tools/bin (84 files)"
    inst.download_release = lambda tool, payload, job=None: f"simulated release asset from github.com/{payload} -> tools/bin"
    inst.ensure_msys2 = lambda job=None: r"C:\msys64\usr\bin\bash.exe"
    # masscan.exe existence check simulated via wrapper path
    orig_exists = pathlib.Path.exists
    def fake_exists(self):
        if "msys64" in str(self) and str(self).endswith(".exe"): return True
        return orig_exists(self)
    pathlib.Path.exists = fake_exists
    results, failures = [], []
    for tool in drp.catalog():
        try:
            msg = inst.install_one(tool)
            results.append((tool["id"], "ok", msg))
        except Exception as e:
            failures.append((tool["id"], str(e)))
            results.append((tool["id"], "FAIL", str(e)))
    pathlib.Path.exists = orig_exists
    for tid, status, msg in results:
        print(f"{'✓' if status=='ok' else '✗'} {tid}: {msg}")
    manual = [r for r in results if "manual" in r[2].lower()]
    print(f"\n{len(results)-len(failures)}/{len(results)} tools have a working Windows route "
          f"in emulation; {len(commands)} external commands simulated; "
          f"prerequisites auto-installed: {sorted(present-{'winget'})}")
    if manual: print("manual dead-ends:", manual)
    unexpected = [f for f in failures if "dead upstream" not in f[1]]
    return 1 if unexpected or manual else 0

if __name__ == "__main__":
    raise SystemExit(main())
