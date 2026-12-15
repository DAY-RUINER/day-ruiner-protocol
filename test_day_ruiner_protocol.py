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
        def fake_run(argv, job=None, timeout=1800, env=None, cwd=None):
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
        for t in drp.catalog():
            cmds = " ".join(inst.commands_for(t)).lower()
            self.assertNotIn("manual install", cmds, t["id"])
    def test_git_bootstrap(self):
        import install_all_tools as inst
        calls=[]; state={"git":None}
        orig=(inst.platform.system,inst.shutil.which,inst.run_cmd)
        inst.platform.system=lambda:"Windows"
        inst.shutil.which=lambda x: state["git"] if x=="git" else "winget"
        def fake(argv,job=None,timeout=1800,env=None,cwd=None):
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
