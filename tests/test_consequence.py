import copy
import json
import os
import unittest
from unittest import mock

from atalaya import demo, grid
from atalaya import demo_traffic as traffic
from atalaya.cli import main
from atalaya.demo import ARCHITECTURE, PROCESS
from atalaya.engines import run_engines
from atalaya.importers import import_architecture, import_capture, import_process
from atalaya.model import Model, ModelError
from atalaya.render import render_html, results_payload

from helpers import TmpDirTest

needs_pp = unittest.skipUnless(grid.available(), "pandapower no está instalado")


def _model(test, cap=None, process=True):
    arch = test.write("a.json", json.dumps(ARCHITECTURE))
    m = Model()
    import_architecture(arch, m)
    if cap is not None:
        pcap = test.path("c.pcap")
        cap.write(pcap)
        import_capture([pcap], m)
    m.assign_zones()
    m.infer_levels()
    if process:
        m.process = copy.deepcopy(PROCESS)
    return m


def _run(m):
    return run_engines(m, ["consequence"])["consequence"]


class ProcessValidationTests(TmpDirTest):
    """No necesitan pandapower."""

    def test_demo_process_is_valid(self):
        m = _model(self)
        self.assertEqual(grid.check_process(m.process, set(m.assets)), [])
        self.assertEqual(m.validate(), [])

    def test_problems_are_reported(self):
        m = _model(self)
        m.process["bindings"].append({"asset": "fantasma", "trips": ["line:L1"]})
        m.process["bindings"].append({"asset": "plc-1", "trips": ["line:NOEXISTE"]})
        m.process["bindings"].append({"asset": "plc-2", "trips": ["bus:B1"]})
        m.process["bindings"].append({"asset": "plc-2", "trips": []})
        text = " | ".join(m.validate())
        self.assertIn("fantasma", text)
        self.assertIn("NOEXISTE", text)
        self.assertIn("'bus:B1'", text)
        self.assertIn("lista no vacía", text)

    def test_grid_spec_errors(self):
        bad = copy.deepcopy(PROCESS["grid"])
        bad["lines"][0]["to"] = "NO-EXISTE"
        bad["ext_grids"] = []
        problems = " | ".join(grid.check_spec(bad))
        self.assertIn("NO-EXISTE", problems)
        self.assertIn("ext_grids", problems)
        self.assertIn("process.grid", " ".join(grid.check_process({"bindings": []}, set())))

    def test_no_process_means_no_findings(self):
        self.assertEqual(list(_run(_model(self, process=False))), [])

    def test_missing_pandapower_is_reported_not_fatal(self):
        with mock.patch.object(grid, "available", return_value=False):
            found = list(_run(_model(self)))
        self.assertEqual([f.id for f in found], ["conseq:no-pandapower"])
        self.assertEqual(found[0].severity, "info")

    def test_invalid_process_gives_config_finding(self):
        m = _model(self)
        m.process["bindings"][0]["asset"] = "fantasma"
        found = list(_run(m))
        self.assertEqual([f.id for f in found], ["conseq:config"])

    def test_import_process_embeds_grid_file(self):
        self.write("red.json", json.dumps(PROCESS["grid"]))
        proc = dict(PROCESS, grid={"file": "red.json"})
        path = self.write("p.json", json.dumps(proc))
        m = _model(self, process=False)
        self.assertEqual(import_process(path, m), [])
        self.assertEqual(m.process["grid"]["name"], PROCESS["grid"]["name"])   # incrustada

    def test_import_process_rejects_bad_files(self):
        m = Model()
        with self.assertRaises(ModelError):
            import_process(self.write("x.json", "[1]"), m)
        with self.assertRaises(ModelError):
            import_process(self.write("y.json", json.dumps({"grid": {"file": "no-existe.json"}})), m)

    def test_import_before_architecture_warns(self):
        path = self.write("p.json", json.dumps(PROCESS))
        warnings = import_process(path, Model())
        self.assertTrue(any("plc-1" in w for w in warnings))


@needs_pp
class ConsequenceEngineTests(TmpDirTest):
    def test_baseline_has_no_findings_but_has_data(self):
        r = _run(_model(self, traffic.baseline()))
        self.assertEqual(list(r), [])
        by_id = {s["id"]: s for s in r.extra["scenarios"]}
        self.assertEqual(r.extra["base_mw"], 7.3)
        self.assertEqual(by_id["direct:subestacion"]["unserved_pct"], 100.0)
        self.assertEqual(by_id["direct:plc-s7"]["unserved_mw"], 1.5)
        self.assertFalse(any(s["kind"] == "entry" for s in r.extra["scenarios"]))

    def test_n_minus_1_overload_without_load_loss(self):
        by_id = {s["id"]: s for s in _run(_model(self, traffic.baseline())).extra["scenarios"]}
        s = by_id["direct:plc-1"]
        self.assertEqual(s["unserved_mw"], 0)             # la carga sigue servida por el enlace
        self.assertEqual(s["new_overloads"], ["line:L2"])  # pero el otro alimentador se sobrecarga
        self.assertEqual(s["severity"], "medium")

    def test_incident_exposed_entries(self):
        r = _run(_model(self, traffic.incident()))
        found = {f.id: f for f in r}
        self.assertEqual(set(found), {"conseq:entry:h-10-10-1-99", "conseq:entry:h-93-184-216-34"})
        unknown = found["conseq:entry:h-10-10-1-99"]
        self.assertEqual(unknown.severity, "high")
        self.assertIn("7.3 MW sin servicio (100% de la carga)", unknown.detail)
        self.assertIn("no figura en el inventario", unknown.detail)
        public = found["conseq:entry:h-93-184-216-34"]
        self.assertIn("IP pública", public.detail)
        self.assertEqual(sorted(public.flows), ["gateway>subestacion:2404", "h-93-184-216-34>gateway:4840"])
        self.assertIn("gateway", public.detail)

    def test_hops_limit_the_blast_radius(self):
        m = _model(self, traffic.incident())
        m.process["assumptions"] = {"max_hops": 1, "conduits": False, "same_zone": False}
        found = {f.id: f for f in _run(m)}
        # sin conductos ni zonas, el IP pública solo llega a la pasarela, que no opera la red
        self.assertNotIn("conseq:entry:h-93-184-216-34", found)

    def test_explicit_entry_point(self):
        m = _model(self, traffic.baseline())
        m.process["entries"] = ["hmi"]
        found = {f.id: f for f in _run(m)}
        self.assertEqual(found["conseq:entry:hmi"].severity, "high")

    def test_unknown_element_is_a_config_finding(self):
        m = _model(self)
        m.process = {"kind": "power", "grid": {"builtin": "cigre_mv"},
                     "bindings": [{"asset": "plc-1", "trips": ["line:999"]}]}
        found = list(_run(m))
        self.assertEqual([f.id for f in found], ["conseq:config"])
        self.assertIn("999", found[0].detail)

    def test_builtin_grid_runs(self):
        m = _model(self)
        m.process = {"kind": "power", "grid": {"builtin": "cigre_mv"},
                     "bindings": [{"asset": "plc-1", "trips": ["trafo:0"]}]}
        r = _run(m)
        scenario = r.extra["scenarios"][0]
        self.assertEqual(scenario["id"], "direct:plc-1")
        self.assertGreater(scenario["unserved_mw"], 0)

    def test_severity_thresholds(self):
        from atalaya.engines.consequence import _severity
        base = {"collapsed": False, "new_overloads": [], "voltage_violations": [], "unserved_mw": 0}
        self.assertIsNone(_severity(dict(base, unserved_pct=0)))
        self.assertEqual(_severity(dict(base, unserved_mw=0.1, unserved_pct=1)), "low")
        self.assertEqual(_severity(dict(base, unserved_mw=1, unserved_pct=5)), "medium")
        self.assertEqual(_severity(dict(base, unserved_mw=1, unserved_pct=20)), "high")
        self.assertEqual(_severity(dict(base, collapsed=True, unserved_pct=100)), "high")
        self.assertEqual(_severity(dict(base, new_overloads=["line:1"], unserved_pct=0)), "medium")

    def test_report_and_json_include_consequences(self):
        m = _model(self, traffic.incident())
        results = run_engines(m)
        payload = results_payload(m, results)
        self.assertEqual(payload["engines"]["consequence"]["extra"]["base_mw"], 7.3)
        page = render_html(m, results)
        self.assertIn("Consecuencias físicas", page)
        self.assertIn("entrada expuesta", page)
        self.assertIn("sobrecarga: line:L2", page)
        self.assertIn("Physical consequences", render_html(m, results, lang="en"))
        self.assertNotIn("Consecuencias físicas</h2>", render_html(_model(self, process=False),
                                                                   run_engines(_model(self, process=False))))

    def test_cli_imports_process_and_runs(self):
        mp = self.path("m.json")
        pcap = self.path("i.pcap")
        traffic.incident().write(pcap)
        self.assertEqual(main(["import", "architecture", self.write("a.json", json.dumps(ARCHITECTURE)),
                               "-m", mp]), 0)
        self.assertEqual(main(["import", "process", self.write("p.json", json.dumps(PROCESS)),
                               "-m", mp]), 0)
        self.assertEqual(main(["import", "capture", pcap, "-m", mp]), 0)
        self.assertEqual(main(["validate", "-m", mp]), 0)
        self.assertEqual(main(["run", "-m", mp, "-o", self.path("o"), "-e", "consequence"]), 1)
        self.assertTrue(os.path.exists(self.path("o/report.html")))

    def test_demo_includes_consequences(self):
        summary = demo.build(self.path("d"), log=lambda *_: None)
        self.assertEqual(sum(summary["baseline"].values()), 0)
        self.assertEqual((summary["incident"]["high"], summary["incident"]["medium"]), (15, 8))
        self.assertTrue(os.path.exists(self.path("d/process.json")))


if __name__ == "__main__":
    unittest.main()
