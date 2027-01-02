import json
import os

from atalaya import demo
from atalaya.cli import main
from atalaya.demo import ARCHITECTURE
from atalaya.engines import run_engines
from atalaya.model import Model
from atalaya.render import render_html, results_payload

from helpers import TmpDirTest


class RenderTests(TmpDirTest):
    def test_html_escapes_untrusted_values_and_has_strict_csp(self):
        evil = "<script>alert(1)</script>"
        m = Model()
        m.meta["name"] = evil
        m.upsert_zone("Z", name=evil, purdue="Nivel 2")
        m.upsert_asset(id="a", name=evil, ip="10.0.0.1", zone="Z", type=evil, vendor=evil)
        m.upsert_asset(id="b", name="b", ip="8.8.8.8", zone="Z")
        m.upsert_flow("a", "b", 502, protocol=evil, observed=True, answered=True)
        out = render_html(m, run_engines(m))
        self.assertNotIn(evil, out)
        self.assertNotIn("<script", out.lower())
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("default-src 'none'", out)

    def test_english_and_empty_model(self):
        out = render_html(Model(), run_engines(Model()), lang="en")
        self.assertIn("plant report", out)

    def test_results_payload_counts(self):
        m = Model()
        m.upsert_asset(id="a")
        p = results_payload(m, run_engines(m))
        self.assertEqual(p["summary"]["assets"], 1)
        self.assertEqual(p["summary"]["findings"]["medium"], 1)   # activo sin zona


class DemoAndCliTests(TmpDirTest):
    def test_demo_shape(self):
        summary = demo.build(self.path("d"), log=lambda *_: None)
        self.assertEqual(sum(summary["baseline"].values()), 0)
        from atalaya import grid
        highs = 15 if grid.available() else 13         # 2 de consecuencias con pandapower; 3 de detección; 5 de proceso; 1 de acceso remoto; 2 incidentes; 1 de riesgo (subió desde la foto anterior)
        self.assertEqual((summary["incident"]["high"], summary["incident"]["medium"]), (highs, 8))
        for name in ("incident/report.html", "incident/results.json", "incident-model.json",
                     "baseline.pcap"):
            self.assertTrue(os.path.exists(self.path("d/" + name)), name)

    def test_cli_workflow(self):
        mp = self.path("m.json")
        arch = self.write("a.json", json.dumps(ARCHITECTURE))
        from atalaya import demo_traffic as t
        pcap = self.path("i.pcap")
        t.incident().write(pcap)
        self.assertEqual(main(["import", "architecture", arch, "-m", mp]), 0)
        self.assertEqual(main(["import", "capture", pcap, "-m", mp]), 0)
        self.assertEqual(main(["validate", "-m", mp]), 0)
        self.assertEqual(main(["run", "-m", mp, "-o", self.path("o")]), 1)            # hay ALTA
        self.assertEqual(main(["run", "-m", mp, "-o", self.path("o"), "--fail-on", "none"]), 0)
        self.assertEqual(main(["run", "-m", mp, "-o", self.path("o"), "-e", "drift",
                               "--fail-on", "info"]), 1)
        self.assertEqual(main(["engines"]), 0)

    def test_cli_zone_and_csv_import(self):
        mp = self.path("m.json")
        main(["zone", "OT", "--name", "Planta", "--purdue", "Nivel 1", "--cidr", "10.1.0.0/24", "-m", mp])
        act = self.write("a.csv", "name,ip,type\nPLC,10.1.0.5,plc\n")
        main(["import", "assets", act, "-m", mp])
        m = Model.load(mp)
        self.assertEqual(m.assets["plc"]["zone"], "OT")                              # por subred

    def test_cli_errors_return_2(self):
        self.assertEqual(main(["run", "-m", self.path("no-existe.json")]), 2)
        self.assertEqual(main(["import", "capture", self.path("no.pcap"), "-m", self.path("m.json")]), 2)
        bad = self.write("bad.json", "{no")
        self.assertEqual(main(["validate", "-m", bad]), 2)
        self.assertEqual(main(["run", "-m", self.write("old.json", '{"schema":"x/1"}')]), 2)
