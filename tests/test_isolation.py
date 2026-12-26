import copy
import json
import os
import unittest

from atalaya import functions as fn
from atalaya import runbook
from atalaya.cli import main
from atalaya.demo import ARCHITECTURE, FUNCTIONS
from atalaya.engines import run_engines
from atalaya.importers import import_architecture, import_functions
from atalaya.model import Model, ModelError
from atalaya.render import render_html

from helpers import TmpDirTest


def _model(test, funcs=None, extra_flows=()):
    arch = copy.deepcopy(ARCHITECTURE)
    arch["flows"] += list(extra_flows)
    m = Model()
    import_architecture(test.write("a.json", json.dumps(arch)), m)
    m.assign_zones()
    m.infer_levels()
    import_functions(test.write("f.json", json.dumps(FUNCTIONS if funcs is None else funcs)), m)
    return m


def _run(m):
    return run_engines(m, ["isolation"])["isolation"]


class RecordValidationTests(unittest.TestCase):
    def test_valid_record_is_normalized(self):
        rec = fn.normalize({"id": "x"})
        self.assertEqual(rec["criticality"], "medium")
        self.assertEqual(rec["requires"], {"assets": [], "flows": []})
        self.assertFalse(rec["manual_fallback"])

    def test_bad_records_are_rejected(self):
        bad = [
            "texto", {}, {"id": ""}, {"id": 5}, {"id": "x" * 65},
            {"id": "a", "criticality": "critica"},
            {"id": "a", "manual_fallback": "si"},
            {"id": "a", "rto_minutes": -1},
            {"id": "a", "rto_minutes": True},
            {"id": "a", "recovery_minutes": "10"},
            {"id": "a", "requires": []},
            {"id": "a", "requires": {"assets": "plc-1"}},
            {"id": "a", "depends_on": [1]},
            {"id": "a", "name": "n" * 501},
        ]
        for raw in bad:
            with self.subTest(raw=raw):
                self.assertTrue(fn.check_record(raw))

    def test_load_records_rejects_duplicates_and_non_lists(self):
        with self.assertRaises(ModelError):
            fn.load_records([{"id": "a"}, {"id": "a"}])
        with self.assertRaises(ModelError):
            fn.load_records({"id": "a"})
        with self.assertRaises(ModelError):
            fn.load_records([{"id": "a"}] * 1 + [{"id": f"f{i}"} for i in range(fn.MAX_FUNCTIONS)])


class FunctionModelTests(TmpDirTest):
    def test_demo_functions_validate_and_roundtrip(self):
        m = _model(self)
        self.assertEqual(m.validate(), [])
        path = self.path("m.json")
        m.save(path)
        again = Model.load(path)
        self.assertEqual(again.functions, m.functions)

    def test_old_model_without_functions_loads(self):
        data = Model().to_dict()
        del data["functions"]
        self.assertEqual(Model(data).functions, {})

    def test_malformed_functions_in_model_file_are_rejected(self):
        data = Model().to_dict()
        data["functions"] = [{"id": "a", "rto_minutes": "mucho"}]
        with self.assertRaises(ModelError):
            Model(data)

    def test_cross_reference_problems(self):
        funcs = copy.deepcopy(FUNCTIONS)
        funcs[1]["requires"]["assets"].append("fantasma")
        funcs[1]["requires"]["flows"].append("a>b:1")
        funcs[1]["depends_on"].append("nada")
        text = " | ".join(_model(self, funcs).validate())
        self.assertIn("fantasma", text)
        self.assertIn("a>b:1", text)
        self.assertIn("nada", text)

    def test_import_functions_variants_and_duplicates(self):
        m = _model(self, [])
        path = self.write("g.json", json.dumps({"functions": [{"id": "a", "name": "A"}]}))
        self.assertEqual(import_functions(path, m), [])
        warnings = import_functions(path, m)
        self.assertTrue(any("ya existe" in w for w in warnings))
        with self.assertRaises(ModelError):
            import_functions(self.write("h.json", "{no es json"), m)
        with self.assertRaises(ModelError):
            import_functions(self.write("i.json", json.dumps([{"id": 1}])), m)


class EvaluationTests(TmpDirTest):
    def test_isolating_dmz_degrades_the_chain(self):
        m = _model(self)
        st = fn.evaluate(m, fn.Scenario("x", zones=["DMZ"]))
        self.assertEqual(st["energia"]["status"], fn.DEGRADED)
        self.assertIn("flujo gateway>subestacion:2404 cortado", st["energia"]["reasons"])
        for dependent in ("bombeo", "filtrado", "dosificacion"):
            self.assertEqual(st[dependent]["status"], fn.DEGRADED, dependent)
        self.assertEqual(st["reportes"]["status"], fn.OK)

    def test_no_fallback_means_lost_and_lost_dependency_propagates(self):
        funcs = copy.deepcopy(FUNCTIONS)
        funcs[0]["manual_fallback"] = False              # energia sin respaldo manual
        st = fn.evaluate(_model(self, funcs), fn.Scenario("x", zones=["DMZ"]))
        self.assertEqual(st["energia"]["status"], fn.LOST)
        self.assertEqual(st["filtrado"]["status"], fn.LOST)        # sin respaldo: se pierde
        self.assertEqual(st["bombeo"]["status"], fn.DEGRADED)      # con respaldo: solo degrada
        self.assertEqual(st["dosificacion"]["status"], fn.DEGRADED)  # depende de filtrado, pero tiene respaldo
        funcs[3]["manual_fallback"] = False
        st = fn.evaluate(_model(self, funcs), fn.Scenario("x", zones=["DMZ"]))
        self.assertEqual(st["dosificacion"]["status"], fn.LOST)    # sin respaldo, arrastrada por filtrado

    def test_shutdown_hits_required_assets_and_cuts_flows(self):
        m = _model(self)
        sc = fn.Scenario("x", shutdown=["plc-logix"])
        st = fn.evaluate(m, sc)
        self.assertEqual(st["dosificacion"]["status"], fn.DEGRADED)
        self.assertIn("plc-logix apagado", st["dosificacion"]["reasons"])
        self.assertIn("hmi>plc-logix:44818", sc.cut_flows(m))

    def test_isolated_group_keeps_internal_flows(self):
        m = _model(self)
        cut = fn.Scenario("x", zones=["SUP", "CTRL"]).cut_flows(m)
        self.assertNotIn("hmi>plc-1:502", cut)            # los dos del lado aislado
        self.assertIn("gateway>plc-1:502", cut)           # cruza el límite

    def test_isolating_an_asset_does_not_stop_it(self):
        m = _model(self)
        st = fn.evaluate(m, fn.Scenario("x", isolate_assets=["plc-s7"]))
        self.assertEqual(st["filtrado"]["status"], fn.OK)  # sigue andando en local

    def test_recovery_order_and_critical_path(self):
        plan = fn.recovery(_model(self).functions)
        order = plan["order"]
        self.assertLess(order.index("energia"), order.index("bombeo"))
        self.assertLess(order.index("filtrado"), order.index("dosificacion"))
        self.assertEqual(plan["finish"]["dosificacion"], 85)       # 25 + 40 + 20
        self.assertEqual(plan["chains"]["dosificacion"], ["energia", "filtrado", "dosificacion"])
        self.assertEqual(plan["cycle"], [])

    def test_cycles_are_detected_and_do_not_loop(self):
        funcs = [{"id": "a", "depends_on": ["b"]}, {"id": "b", "depends_on": ["a"]},
                 {"id": "c", "depends_on": ["a"]}, {"id": "d"}]
        m = _model(self, funcs)
        self.assertEqual(fn.recovery(m.functions)["cycle"], ["a", "b", "c"])
        self.assertTrue(any("circulares" in p for p in m.validate()))
        fn.evaluate(m, fn.Scenario("x", zones=["DMZ"]))            # no se cuelga

    def test_self_dependency_is_a_problem(self):
        m = _model(self, [{"id": "a", "depends_on": ["a"]}])
        self.assertTrue(any("sí misma" in p for p in m.validate()))


class IsolationEngineTests(TmpDirTest):
    def test_no_functions_no_findings(self):
        self.assertEqual(list(_run(_model(self, []))), [])

    def test_demo_plant_can_island_and_meets_rto(self):
        r = _run(_model(self))
        self.assertEqual(list(r), [])
        island = next(s for s in r.extra["scenarios"] if s["id"] == "island")
        self.assertEqual(island["counts"], {"ok": 6, "degradada": 0, "perdida": 0})
        self.assertTrue(all(row["met"] for row in r.extra["recovery"]))

    def test_dependency_on_it_breaks_island(self):
        funcs = FUNCTIONS + [{"id": "hist", "name": "Histórico", "criticality": "high",
                              "requires": {"flows": ["erp>scada:4840"]}}]
        flow = {"id": "F10", "src": "erp", "dst": "scada", "protocol": "OPC UA", "port": 4840}
        found = {f.id: f for f in _run(_model(self, funcs, [flow]))}
        f = found["iso:island:hist"]
        self.assertEqual(f.severity, "high")                 # perdida y crítica
        self.assertIn("No tiene operación manual declarada", f.detail)
        self.assertEqual(f.flows, ["erp>scada:4840"])
        self.assertIn("CI Fortify", " ".join(f.refs))

    def test_island_severity_scales_with_criticality_and_fallback(self):
        flow = {"id": "F10", "src": "erp", "dst": "scada", "protocol": "OPC UA", "port": 4840}
        req = {"flows": ["erp>scada:4840"]}
        funcs = [{"id": "a", "criticality": "low", "requires": req},
                 {"id": "b", "criticality": "high", "requires": req, "manual_fallback": True},
                 {"id": "c", "criticality": "low", "requires": req, "manual_fallback": True}]
        found = {f.id: f.severity for f in _run(_model(self, funcs, [flow]))}
        self.assertEqual(found, {"iso:island:a": "medium", "iso:island:b": "medium",
                                 "iso:island:c": "low"})

    def test_rto_violation(self):
        funcs = copy.deepcopy(FUNCTIONS)
        funcs[3]["rto_minutes"] = 60                          # dosificación tarda 85
        found = {f.id: f for f in _run(_model(self, funcs))}
        f = found["iso:rto:dosificacion"]
        self.assertEqual(f.severity, "high")
        self.assertIn("energia → filtrado → dosificacion", f.detail)
        self.assertIn("85", f.detail)

    def test_cycle_and_bad_reference_findings(self):
        m = _model(self, [{"id": "a", "depends_on": ["b"]}, {"id": "b", "depends_on": ["a"]}])
        self.assertEqual([f.id for f in _run(m)], ["iso:config"])      # el ciclo es una definición inválida
        m2 = _model(self, [{"id": "a", "requires": {"assets": ["fantasma"]}}])
        self.assertEqual([f.id for f in _run(m2)], ["iso:config"])

    def test_scenarios_cover_zones_and_exposed_assets(self):
        m = _model(self)
        m.upsert_asset(id="raro", ip="203.0.113.9")                  # IP pública, sin zona
        ids = {s["id"] for s in _run(m).extra["scenarios"]}
        self.assertTrue({"island", "zone:DMZ", "zone:SUP", "contain:raro", "contain:erp"} <= ids)


class RunbookTests(TmpDirTest):
    def test_runbook_content(self):
        m = _model(self)
        out = runbook.render_runbook(m, runbook.build_scenario(m, zones=["DMZ"]))
        self.assertIn("# Runbook de contención: Aislar zona DMZ", out)
        self.assertIn("| `gateway>subestacion:2404` | `gateway` | `subestacion` | iec 104 | `C7` |", out)
        self.assertIn("**Bombeo de agua**: Arranque y parada desde la botonera local", out)
        self.assertIn("No ejecuta ningún cambio", out)
        self.assertLess(out.index("Telecontrol de la subestación | 25"), out.index("Dosificación | 20"))

    def test_build_scenario_validates_input(self):
        m = _model(self)
        for kwargs in ({"zones": ["NOEXISTE"]}, {"assets": ["x"]}, {"shutdown": ["y"]}, {}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                runbook.build_scenario(m, **kwargs)
        sc = runbook.build_scenario(m, outside=True, shutdown=["scada"])
        self.assertIn("IT, terceros y exterior", sc.label)
        self.assertIn("apagar scada", sc.label)

    def test_untrusted_text_cannot_inject_markdown_or_html(self):
        evil = "<script>alert(1)</script> | **x** [a](http://evil) `\n# Titulo"
        funcs = [{"id": "f1", "name": evil, "manual_fallback": True, "fallback_note": evil,
                  "requires": {"flows": ["hmi>plc-1:502"]}, "recovery_minutes": 5}]
        m = _model(self, funcs)
        m.assets["plc-1"]["name"] = evil
        m.meta["name"] = evil
        out = runbook.render_runbook(m, runbook.build_scenario(m, zones=["SUP"]))
        self.assertNotIn("<script>", out)
        self.assertNotIn("[a](http", out)
        self.assertNotIn("\n# Titulo", out)
        table_lines = [ln for ln in out.splitlines() if ln.startswith("|")]
        self.assertTrue(all(ln.count("\n") == 0 for ln in table_lines))
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("\\|", out)

    def test_code_span_handles_backticks(self):
        self.assertEqual(runbook.code("a`b"), "``a`b``")
        self.assertEqual(runbook.code("`x`"), "`` `x` ``")
        self.assertNotIn("\n", runbook.code("a\nb"))
        self.assertLessEqual(len(runbook.text("x" * 1000)), runbook.LIMIT + 1)

    def test_cli_runbook(self):
        mp = self.path("m.json")
        _model(self).save(mp)
        out = self.path("rb.md")
        self.assertEqual(main(["runbook", "-m", mp, "--isolate-zone", "SUP", "-o", out]), 0)
        with open(out, encoding="utf-8") as f:
            self.assertIn("Aislar zona SUP", f.read())
        self.assertEqual(main(["runbook", "-m", mp, "--isolate-zone", "NOEXISTE", "-o", out]), 2)
        self.assertEqual(main(["runbook", "-m", mp, "-o", out]), 2)

    def test_cli_import_functions(self):
        mp = self.path("m.json")
        self.assertEqual(main(["import", "architecture", self.write("a.json", json.dumps(ARCHITECTURE)),
                               "-m", mp]), 0)
        self.assertEqual(main(["import", "functions", self.write("f.json", json.dumps(FUNCTIONS)),
                               "-m", mp]), 0)
        self.assertEqual(main(["validate", "-m", mp]), 0)
        self.assertEqual(main(["run", "-m", mp, "-o", self.path("o"), "-e", "isolation"]), 0)
        self.assertTrue(os.path.exists(self.path("o/report.html")))


class ReportTests(TmpDirTest):
    def test_report_shows_isolation_and_escapes(self):
        funcs = copy.deepcopy(FUNCTIONS)
        funcs[1]["name"] = "<img src=x onerror=alert(1)>"
        m = _model(self, funcs)
        page = render_html(m, run_engines(m))
        self.assertIn("Aislamiento y recuperación", page)
        self.assertIn("Aislar la zona DMZ", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x", page)
        self.assertIn("Isolation and recovery", render_html(m, run_engines(m), lang="en"))


if __name__ == "__main__":
    unittest.main()
