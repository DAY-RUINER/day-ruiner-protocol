import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import day_ruiner_protocol as drp

class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(); drp.DB_PATH = drp.Path(self.tmp) / "cases.db"
    def test_detect(self):
        self.assertEqual(drp.detect_type("a@b.com"), "email")
        self.assertEqual(drp.detect_type("8.8.8.8"), "ip")
        self.assertEqual(drp.detect_type("example.com"), "domain")
        self.assertEqual(drp.detect_type("johndoe"), "username")
        self.assertEqual(drp.detect_type("0x" + "a"*40), "wallet")
    def test_catalog_glossary(self):
        self.assertGreaterEqual(len(drp.catalog()), 60)
        self.assertGreaterEqual(len(drp.glossary()), 70)
        ids = [t["id"] for t in drp.catalog()]; self.assertEqual(len(ids), len(set(ids)))
        for t in drp.catalog():
            for f in ("name","division","replaces","description","inputs","license","repo","install","opsec","risk"):
                self.assertIn(f, t, t.get("id"))
        red = [t for t in drp.catalog() if t["division"] == "red-team"]
        self.assertGreaterEqual(len(red), 10)
    def test_case_graph_export(self):
        cid = drp.create_case("t")
        r = drp.run_native("hash_id", "a"*64, cid)
        self.assertIn("SHA-256", r["summary"])
        g = drp.graph(cid); self.assertGreaterEqual(len(g["entities"]), 1)
        self.assertEqual(len(g["evidence"]), 1)
        self.assertIn("graphml", drp.export_case(cid, "graphml")[0])
        self.assertIn("type,value", drp.export_case(cid, "csv")[0])
    def test_offensive_gate(self):
        cid = drp.create_case("gate")
        with self.assertRaises(PermissionError):
            drp.run_native("port_scan", "127.0.0.1", cid)
        drp.add_authorization(cid, "localhost lab", "I am authorized")
        r = drp.run_native("port_scan", "127.0.0.1", cid)
        self.assertIn("open ports", r["summary"])
    def test_external_runner(self):
        cid = drp.create_case("runner")
        fake = {"id":"fake","name":"Fake","division":"identity","risk":"passive",
                "binary":"echo","command_template":["echo","hello","{target}"]}
        orig = drp.catalog; drp.catalog = lambda: [fake]
        try:
            r = drp.run_tool("fake", "johndoe", cid)
            self.assertIn("exit 0", r["summary"])
            self.assertIn("hello johndoe", r["raw"]["stdout"])
        finally: drp.catalog = orig
    def test_standalone_catalog(self):
        html = drp.render_ui(standalone=True)
        self.assertIn("DAY RUINER PROTOCOL", html)
        self.assertIn("user-scanner", html.lower().replace("_","-") if False else html)
        self.assertNotIn("__CATALOG_JSON__", html)
    def test_pivots(self):
        p = drp.pivots_for("domain")
        self.assertTrue(any(m["id"]=="dns" for m in p["native"]))
        self.assertTrue(len(p["tools"]) > 3)
if __name__ == "__main__": unittest.main(verbosity=2)

class CmdSyntax(unittest.TestCase):
    def test_forms(self):
        p = drp.parse_drp_command
        self.assertEqual(p(["drp-enumeration-example.com"]), ("enumeration", "example.com"))
        self.assertEqual(p(["drp", "enumeration", "example.com"]), ("enumeration", "example.com"))
        self.assertEqual(p(["drp-function", "enumeration", "example.com"]), ("enumeration", "example.com"))
        self.assertEqual(p(["drp-function-enumeration-example.com"]), ("enumeration", "example.com"))
        self.assertEqual(p(["drp-username-john-doe"]), ("username", "john-doe"))
        self.assertEqual(p(["drp-doctor"]), ("doctor", None))
        self.assertEqual(p(["example.com"], prog="drp-enumeration"), ("enumeration", "example.com"))
        self.assertIsNone(p(["serve", "--port", "1"]))

class Installer(unittest.TestCase):
    def test_specs_cover_catalog(self):
        import install_all_tools as inst
        for t in drp.catalog():
            self.assertIn(t["id"], inst.SPECS, t["id"])
        rows = inst.plan_rows("light")
        self.assertTrue(any(r["default_on"] for r in rows))
        self.assertFalse(any(r["default_on"] for r in rows if r["tier"] == "heavy"))
    def test_install_syntax(self):
        p = drp.parse_drp_command
        self.assertEqual(p(["drp-install"]), ("install", None))
        self.assertEqual(p(["drp-install-redteam"]), ("install", "redteam"))
        self.assertEqual(p(["drp-install-user-scanner"]), ("install", "user-scanner"))
        self.assertEqual(p([], prog="drp-install"), ("install", None))
    def test_dry_run(self):
        import install_all_tools as inst
        r = inst.install_selected(["yt-dlp", "wayback-cdx"], dry_run=True)
        self.assertTrue(all(x["ok"] for x in r))

class EvidencePacks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        drp.DB_PATH = drp.Path(self.tmp) / "cases.db"
        drp.EVIDENCE_DIR = drp.Path(self.tmp) / "evidence_packs"
    def test_pack_folder_and_detail(self):
        cid = drp.create_case("packs")
        r = drp.run_native("hash_id", "b"*64, cid)
        self.assertTrue(r["evidence_id"]); self.assertIn("evidence_packs", r["pack"])
        packs = drp.list_packs(cid)
        self.assertEqual(len(packs), 1); self.assertTrue(packs[0]["pack_exists"])
        self.assertIn("native_hash_id", packs[0]["folder"])
        d = drp.pack_detail(r["evidence_id"])
        for f in ("manifest.json","summary.md","result.json","raw.txt","entities.json"):
            self.assertIsNotNone(d["files"][f], f)
        data, name = drp.pack_zip(r["evidence_id"])
        self.assertTrue(name.endswith(".zip")); self.assertGreater(len(data), 100)
    def test_enumerate_results_carry_pack(self):
        cid = drp.create_case("enum-packs")
        out = drp.enumerate_target("c"*32, cid)
        self.assertTrue(out["results"][0]["evidence_id"])
        self.assertTrue(out["results"][0]["pack"])

class ImageModule(unittest.TestCase):
    def test_pivots_and_catalog(self):
        s, raw, ents = drp.mod_image("https://example.com/face.jpg")
        self.assertEqual(len(raw["pivots"]), 10)
        engines = [p["engine"] for p in raw["pivots"]]
        for name in ("Google Lens","Yandex Images","TinEye","PimEyes (face)"):
            self.assertIn(name, engines)
        self.assertEqual(drp.detect_type("https://x.com/a.jpg"), "image")
        ids = {t["id"] for t in drp.catalog()}
        for i in ("google-lens","pimeyes","facecheck-id","search4faces","suncalc","peakvisor"):
            self.assertIn(i, ids)
        import install_all_tools as inst
        for t in drp.catalog(): self.assertIn(t["id"], inst.SPECS, t["id"])

class GoBootstrap(unittest.TestCase):
    def test_ensure_go_installs_via_winget(self):
        import install_all_tools as inst
        calls = []
        orig = (inst.platform.system, inst.shutil.which, inst.run_cmd)
        state = {"go": None}
        inst.platform.system = lambda: "Windows"
        inst.shutil.which = lambda x: state["go"] if x == "go" else "winget"
        def fake_run(argv, job=None, timeout=1800, env=None, cwd=None, **kw):
            calls.append(argv); state["go"] = r"C:\Program Files\Go\bin\go.exe"
        inst.run_cmd = fake_run
        try:
            self.assertIn("go.exe", inst.ensure_go())
            self.assertEqual(calls[0][:4], ["winget","install","--id","GoLang.Go"])
        finally:
            inst.platform.system, inst.shutil.which, inst.run_cmd = orig

class Recipes(unittest.TestCase):
    def test_25_recipes_valid(self):
        self.assertEqual(len(drp.RECIPES), 27)  # 25 + voice + LOUD MODE
        ids = {t["id"] for t in drp.catalog()}
        for r in drp.RECIPES:
            self.assertTrue(r["scenario"].startswith("Fictional scenario"), r["id"])
            self.assertTrue(all(m in drp.NATIVE for m in r["modules"]), r["id"])
            self.assertTrue(all(t in ids for t in r["tools"]), r["id"])
        terms = {t["term"] for t in drp.glossary()}
        self.assertIn("Enumeration recipe", terms)
        self.assertTrue(any(t.startswith("Recipe:") for t in terms))
    def test_recipe_enumerate(self):
        self.tmp = tempfile.mkdtemp()
        drp.DB_PATH = drp.Path(self.tmp) / "cases.db"
        drp.EVIDENCE_DIR = drp.Path(self.tmp) / "evidence_packs"
        cid = drp.create_case("recipe")
        out = drp.enumerate_target("d"*64, cid, recipe_id="threat-intel")
        self.assertTrue(out["results"])
        self.assertTrue(all(r.get("evidence_id") for r in out["results"] if not r.get("error")))

class WindowsRoutes(unittest.TestCase):
    def test_no_manual_dead_ends(self):
        import install_all_tools as inst
        # masscan/hydra/aircrack-ng have no winget/MSYS2 package (verified);
        # they are honestly manual on Windows instead of fake pacman commands
        honest_manual = {"masscan", "hydra", "aircrack-ng"}
        for t in drp.catalog():
            cmds = " ".join(inst.commands_for(t)).lower()
            self.assertNotIn("pacman", cmds, t["id"])
            self.assertNotIn("mingw-w64", cmds, t["id"])
            if t["id"] not in honest_manual:
                self.assertNotIn("manual install", cmds, t["id"])
                self.assertNotIn("windows: manual", cmds, t["id"])
    def test_git_bootstrap(self):
        import install_all_tools as inst
        calls=[]; state={"git":None}
        orig=(inst.platform.system,inst.shutil.which,inst.run_cmd)
        inst.platform.system=lambda:"Windows"
        inst.shutil.which=lambda x: state["git"] if x=="git" else "winget"
        def fake(argv,job=None,timeout=1800,env=None,cwd=None,**kw):
            calls.append(argv); state["git"]=r"C:\Program Files\Git\cmd\git.exe"
        inst.run_cmd=fake
        try:
            self.assertIn("git.exe", inst.ensure_git())
            self.assertIn("Git.Git", calls[0])
        finally:
            inst.platform.system,inst.shutil.which,inst.run_cmd=orig

class Proxies(unittest.TestCase):
    def test_refresh_writes_everywhere(self):
        import tempfile, pathlib
        tmp = pathlib.Path(tempfile.mkdtemp())
        orig_base, orig_dir = drp.BASE, drp.PROXY_DIR
        (tmp/"tools"/"git"/"sometool").mkdir(parents=True)
        drp.BASE = tmp; drp.PROXY_DIR = tmp/"tools"/"proxy"
        drp._fetch_proxy_source = lambda scheme, url, timeout=15: [
            f"{scheme}://1.2.3.4:8080", f"{scheme}://5.6.7.8:3128"]
        try:
            meta = drp.refresh_proxies()
            self.assertGreaterEqual(meta["count"], 2)
            for rel in ("tools/proxy/proxies.txt","tools/proxies.txt","proxies.txt",
                        "tools/git/sometool/proxies.txt"):
                self.assertTrue((tmp/rel).exists(), rel)
            self.assertIn("UNTRUSTED", (tmp/"proxies.txt").read_text())
            self.assertTrue((tmp/"tools"/"proxy"/"proxy.env").exists())
        finally:
            drp.BASE, drp.PROXY_DIR = orig_base, orig_dir

class ToolPickerCommands(unittest.TestCase):
    """Recipe/tool dropdowns name exact tools + exact individual commands."""
    def test_tool_command_forms(self):
        p = drp.parse_drp_command
        self.assertEqual(p(["drp", "tool", "sherlock", "johndoe"]), ("tool", "sherlock johndoe"))
        self.assertEqual(p(["drp-tool-sherlock", "johndoe"]), ("tool", "sherlock johndoe"))
        self.assertEqual(p(["drp-tool", "user-scanner", "jane@example.com"]),
                         ("tool", "user-scanner jane@example.com"))
        self.assertEqual(p(["drp", "tool", "sherlock"]), ("tool", "sherlock"))
        self.assertEqual(p(["drp", "tool"]), ("tool", None))
        self.assertEqual(p(["johndoe"], prog="drp-tool-sherlock"), ("tool", "sherlock johndoe"))
        # existing forms untouched
        self.assertEqual(p(["drp-enumeration-example.com"]), ("enumeration", "example.com"))
        self.assertEqual(p(["drp-install-user-scanner"]), ("install", "user-scanner"))
        self.assertIsNone(p(["serve", "--port", "1"]))
    def test_people_phone_commands(self):
        p = drp.parse_drp_command
        self.assertEqual(p(["drp", "people", "Jane", "Doe"]), ("people", "Jane Doe"))
        self.assertEqual(p(["drp", "phone", "+1-555-0100"]), ("phone", "+1-555-0100"))
    def test_tool_usage_exact_commands(self):
        sherlock = drp.tool_by_id("sherlock")
        usage = drp.tool_usage(sherlock)
        self.assertIn("drp tool sherlock <username>", usage)
        self.assertIn("sherlock <username>", usage)
        lens = drp.tool_by_id("google-lens")  # console/web tool, no CLI template
        self.assertFalse(lens.get("command_template"))
        usage = drp.tool_usage(lens)
        self.assertIn("drp tool google-lens <image>", usage)
        self.assertIn("no one-shot CLI", usage)
        self.assertIn(lens["launch_note"], usage)
    def test_every_tool_has_exact_command(self):
        for t in drp.catalog():
            usage = drp.tool_usage(t)
            self.assertIn(f"drp tool {t['id']} <", usage, t["id"])
            if t.get("command_template"):
                self.assertIn(t["command_template"][0], usage, t["id"])
            else:
                self.assertTrue(t.get("launch_note"), t["id"])
    def test_ui_tool_picker_and_recipe_commands(self):
        html = drp.render_ui(standalone=True)
        self.assertIn('id="toolSel"', html)
        self.assertIn('id="toolList"', html)
        self.assertIn('id="recipeList"', html)
        self.assertIn("ddList", html)  # custom scrollable dropdown panels
        self.assertIn("overflow-y:auto", html)
        self.assertNotIn('<select id="recipeSel"', html)  # native select blew out layout
        self.assertNotIn('<select id="toolSel"', html)
        self.assertIn('id="toolCard"', html)
        self.assertIn("Run one tool by itself", html)
        self.assertIn("function pickTool", html)
        self.assertIn("function toolOptions", html)
        self.assertIn("Exactly what this recipe runs", html)
        self.assertIn("Exact tools + exact commands", html)
        self.assertIn("type this command for me", html)
        self.assertIn("You type only the target", html)

class DrpBatToolForm(unittest.TestCase):
    def test_bare_tool_form_for_drp_bat(self):
        # drp.bat passes %* straight through: argv starts at "tool"
        p = drp.parse_drp_command
        self.assertEqual(p(["tool", "sherlock", "johndoe"]), ("tool", "sherlock johndoe"))
        self.assertEqual(p(["tool", "sherlock"]), ("tool", "sherlock"))
        self.assertEqual(p(["tool"]), ("tool", None))

class BrowserPreference(unittest.TestCase):
    """Launchers open Chrome first, Edge only in Chrome's absence."""
    def test_chrome_beats_edge_on_path(self):
        found = drp.find_browser(
            which=lambda n: {"chrome": r"C:\Chrome\chrome.exe",
                             "msedge": r"C:\Edge\msedge.exe"}.get(n),
            exists=lambda p: False, environ={})
        self.assertEqual(found, ("Chrome", r"C:\Chrome\chrome.exe"))
    def test_edge_when_no_chrome(self):
        found = drp.find_browser(
            which=lambda n: {"msedge": r"C:\Edge\msedge.exe"}.get(n),
            exists=lambda p: False, environ={})
        self.assertEqual(found, ("Edge", r"C:\Edge\msedge.exe"))
    def test_windows_install_paths(self):
        env = {"ProgramFiles": r"C:\Program Files",
               "ProgramFiles(x86)": r"C:\Program Files (x86)",
               "LOCALAPPDATA": r"C:\Users\jay\AppData\Local"}
        chrome = r"C:\Users\jay\AppData\Local\Google\Chrome\Application\chrome.exe"
        edge = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
        found = drp.find_browser(which=lambda n: None,
                                 exists=lambda p: p in (chrome, edge), environ=env)
        self.assertEqual(found, ("Chrome", chrome))
        found = drp.find_browser(which=lambda n: None,
                                 exists=lambda p: p == edge, environ=env)
        self.assertEqual(found, ("Edge", edge))
    def test_none_when_neither(self):
        self.assertIsNone(drp.find_browser(which=lambda n: None,
                                           exists=lambda p: False, environ={}))

class DynamicInstallerDock(unittest.TestCase):
    def test_dock_reacts_to_installed(self):
        import install_all_tools as inst
        html = inst.PICKER_HTML
        for needle in ("selBarInstalled", "selBarSelected", "selBarFailed",
                       "already installed", "not yet installed",
                       "refreshInstalled", "INSTALLING"):
            self.assertIn(needle, html)

class SocialScanVerdicts(unittest.TestCase):
    def test_verdict_lines(self):
        data = {"killfuturelogic": [
            {"platform": "GitLab", "available": "False", "valid": "True",
             "success": "True", "message": ""},
            {"platform": "Tumblr", "available": "True", "valid": "True",
             "success": "True", "message": ""},
            {"platform": "GitHub", "available": "False", "valid": "False",
             "success": "False",
             "message": "QueryError - Could not retrieve token. too many requests"},
            {"platform": "Firefox", "available": "False", "valid": "False",
             "success": "True", "message": ""}]}
        lines, counts = drp.socialscan_verdicts(data, "killfuturelogic")
        self.assertEqual(counts, {"taken": 1, "available": 1,
                                  "invalid": 1, "error": 1})
        joined = "\n".join(lines)
        for needle in ("TAKEN     GitLab", "AVAILABLE Tumblr",
                       "ERROR     GitHub", "rate-limited", "INVALID   Firefox"):
            self.assertIn(needle, joined)

class InstallerRetryList20261218(unittest.TestCase):
    """Jay's 26-item retry list: winget false failures, Docker daemon down,
    dead repos, nonexistent MSYS2 packages, Go module paths, pip pins."""
    def test_winget_already_installed_is_success(self):
        import install_all_tools as inst
        self.assertTrue(inst.is_winget_already_installed(2316632107, ""))
        self.assertTrue(inst.is_winget_already_installed(-1978335189, ""))
        self.assertTrue(inst.is_winget_already_installed(
            1, "Found an existing package already installed. "
               "No available upgrade found."))
        self.assertFalse(inst.is_winget_already_installed(1, "network error"))
        self.assertFalse(inst.is_winget_already_installed(0, "already installed"))

    def test_no_fake_msys2_packages(self):
        import install_all_tools as inst
        for tid in ("masscan", "hashcat", "john", "hydra", "aircrack-ng"):
            method, tier, mb, mins, payload = inst.SPECS[tid]
            self.assertNotEqual(method, "msys2", tid)
            self.assertNotIn("mingw", json.dumps(payload), tid)
        self.assertEqual(inst.SPECS["masscan"][0], "manual-os")
        self.assertEqual(inst.SPECS["hashcat"][0], "hashcat")
        self.assertEqual(inst.SPECS["john"][0], "john")

    def test_dead_repos_replaced(self):
        import install_all_tools as inst
        payloads = json.dumps({k: str(v[4]) for k, v in inst.SPECS.items()})
        self.assertNotIn("StrangeBeeCorp/TheHive", payloads)
        self.assertNotIn("issamelferkh", payloads)
        self.assertEqual(inst.SPECS["thehive"][0], "docker-image")
        self.assertIn("strangebee/thehive", inst.SPECS["thehive"][4])
        self.assertIn("graphsense-dashboard", inst.SPECS["graphsense"][4])
        for t in drp.catalog():
            self.assertNotIn("issamelferkh", t.get("repo") or "")
            self.assertNotEqual(t.get("repo"), "https://github.com/graphsense")

    def test_go_and_binary_routes(self):
        import install_all_tools as inst
        self.assertEqual(inst.SPECS["zgrab2"][4],
                         "github.com/zmap/zgrab2/cmd/zgrab2@latest")
        for tid in ("phoneinfoga", "bettercap", "gitleaks"):
            self.assertEqual(inst.SPECS[tid][0], "binary", tid)

    def test_requirements_sanitizer(self):
        import install_all_tools as inst
        out = inst.sanitize_requirements(
            "pyinstaller==6.8.0\npytest==9.0.3\nlxml>=4.9.2,<5\n"
            "pillow==11.3.0\ncryptography>=3.4.8,<4\nrequests>=2.28.2,<3\n"
            "whl_files/lz4-4.3.3-cp313-cp313-win_amd64.whl; python_version == \"3.13\"\n")
        self.assertNotIn("\npyinstaller==", "\n" + out)
        self.assertNotIn("\npytest==", "\n" + out)
        self.assertIn("lxml>=4.9.2\n", out)
        self.assertIn("pillow>=11.3.0\n", out)
        self.assertIn("cryptography>=3.4.8\n", out)
        self.assertIn("requests>=2.28.2,<3", out)  # untouched
        self.assertIn("whl_files/lz4-4.3.3", out)  # relative wheels kept

    def test_release_asset_picking(self):
        import install_all_tools as inst
        assets = [{"name": n} for n in (
            "phoneinfoga_Windows_arm64.tar.gz", "phoneinfoga_Windows_i386.tar.gz",
            "phoneinfoga_Windows_x86_64.tar.gz", "phoneinfoga_checksums.txt")]
        pick = inst._pick_release_asset(assets, "windows", "amd64")
        self.assertEqual(pick["name"], "phoneinfoga_Windows_x86_64.tar.gz")
        assets = [{"name": n} for n in (
            "winX64_1_JtR.7z", "winX64_1_JtR.zip", "winX64_2_buildlog.txt",
            "macOS-ARM_1_JtR.zip", "flatpak_1_JtR.zip")]
        pick = inst._pick_release_asset(assets, "windows", "amd64")
        self.assertEqual(pick["name"], "winX64_1_JtR.zip")

    def test_docker_daemon_down_degrades_not_fails(self):
        import install_all_tools as inst
        orig = (inst.ensure_docker_daemon, inst.ensure_git, inst.run_cmd)
        inst.ensure_docker_daemon = lambda job=None: False
        inst.ensure_git = lambda job=None: "git"
        def fake_clone(argv, job=None, timeout=1800, env=None, cwd=None, **kw):
            if argv[:2] == ["git", "clone"]:
                dest = inst.Path(argv[-1]); dest.mkdir(parents=True, exist_ok=True)
                (dest / "docker-compose.yml").write_text("services: {}\n")
        inst.run_cmd = fake_clone
        try:
            tool = next(t for t in drp.catalog() if t["id"] == "aleph")
            msg = inst.install_one(tool)
            self.assertIn("Docker engine is not running", msg)
            self.assertIn("start Docker Desktop", msg)
            tool = next(t for t in drp.catalog() if t["id"] == "thehive")
            msg = inst.install_one(tool)
            self.assertIn("docker pull strangebee/thehive", msg)
        finally:
            inst.ensure_docker_daemon, inst.ensure_git, inst.run_cmd = orig
