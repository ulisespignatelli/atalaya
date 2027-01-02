import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from helpers import TmpDirTest  # noqa: E402

from atalaya.capture.protocols import canonical_protocol  # noqa: E402
from atalaya.cli import main  # noqa: E402
from atalaya.coverage import TECHNIQUES, analyze, kind_of, suggestion, techniques_in  # noqa: E402
from atalaya.coverage.suggest import _rid  # noqa: E402
from atalaya.demo import build  # noqa: E402
from atalaya.detect import parse_rule  # noqa: E402
from atalaya.detect.store import DetectionError, normalize  # noqa: E402
from atalaya.engines import run_engines  # noqa: E402
from atalaya.model import Model, ModelError  # noqa: E402


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class DemoCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        build(cls.tmp.name, "es", log=lambda *_: None)
        cls.path = os.path.join(cls.tmp.name, "incident-model.json")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def model(self):
        return Model.load(self.path)


class CatalogTests(unittest.TestCase):
    def test_kind_of(self):
        cases = {"PLC": "controller", "RTU": "controller", "IED": "controller", "HMI": "supervisory",
                 "Servidor SCADA": "supervisory", "Pasarela de protocolo": "gateway",
                 "PC de ingeniería": "engineering", "Servidor corporativo": "other", "": "other", None: "other"}
        for t, k in cases.items():
            self.assertEqual(kind_of(t), k, t)

    def test_techniques_in_refs(self):
        self.assertEqual(techniques_in(["MITRE ATT&CK for ICS T0855 (Unauthorized Command Message)"]), ["T0855"])
        self.assertEqual(techniques_in(["T0888 (descubrimiento)", "T0846 otra vez"]), ["T0846"])  # alias, sin repetir
        self.assertEqual(techniques_in(["T9999 no existe", "sin técnica", ""]), [])
        self.assertEqual(techniques_in(["xT0855y"]), [])

    def test_canonical_protocol(self):
        for raw, want in {"IEC 104": "iec104", "Modbus/TCP": "modbus", "S7comm": "s7comm", "EtherNet/IP": "enip",
                          "OPC UA": "opcua", "DNP3": "dnp3", "HTTPS": "https", "": "", None: ""}.items():
            self.assertEqual(canonical_protocol(raw), want, raw)


class ScopeTests(unittest.TestCase):
    def rule(self, match, **kw):
        return parse_rule({"schema": "atalaya.rule/1", "id": "r", "title": "t", "severity": "high", "match": match, **kw})

    def test_scope_of_rules(self):
        r = self.rule({"protocol": ["modbus", "dnp3"], "dst": {"asset": ["plc-1"], "zone": ["CTRL"], "public": False}})
        self.assertEqual(r.scope(), [{"event": "request", "protocols": ["dnp3", "modbus"],
                                      "dst": {"assets": ["plc-1"], "zones": ["CTRL"], "public": False}}])
        r = self.rule({"any_of": [{"src": {"public": True}}, {"dst": {"public": True}}]})
        self.assertEqual([b.get("dst") for b in r.scope()], [None, {"public": True}])

    def test_store_roundtrip_and_rejections(self):
        r = self.rule({"protocol": "modbus", "dst": {"asset": ["plc-1"]}})
        d = {"rules": [r.meta()]}
        self.assertEqual(normalize(json.loads(json.dumps(d)))["rules"][0]["scope"], r.scope())
        old = {"rules": [{k: v for k, v in r.meta().items() if k != "scope"}]}
        self.assertEqual(normalize(old)["rules"][0]["scope"], [])  # modelos viejos siguen cargando
        for bad in ("x", [1], [{"event": "otro"}], [{"event": "request", "dst": "x"}],
                    [{"event": "request", "dst": {"public": "si"}}], [{"event": "request"}] * 30,
                    [{"event": "request", "protocols": "modbus"}]):
            d = {"rules": [dict(r.meta(), scope=bad)]}
            with self.assertRaises(DetectionError, msg=str(bad)[:40]):
                normalize(d)


class AnalysisTests(DemoCase):
    def test_ranking_and_shape(self):
        res = analyze(self.model())
        m = self.model()  # sin resultados previos del motor de consecuencias: se usan los vínculos del proceso
        self.assertEqual(res["impact_source"], "bindings" if m.process else "none")
        ids = [a["id"] for a in res["assets"]]
        self.assertNotIn("erp", ids)                         # IT no se evalúa
        self.assertNotIn("h-10-10-1-99", ids)                # equipo fuera de inventario tampoco
        prios = [a["priority"] for a in res["assets"]]
        self.assertEqual(prios, sorted(prios, reverse=True))
        s = res["summary"]
        self.assertEqual(s["covered"], sum(len(a["covered"]) for a in res["assets"]))
        self.assertEqual(s["expected"], sum(len(a["expected"]) for a in res["assets"]))
        self.assertIn("voltage-in-range", s["untagged"])
        for a in res["assets"]:
            self.assertEqual(set(a["gaps"]) | set(a["covered"]), set(a["expected"]))
            self.assertFalse(set(a["gaps"]) & set(a["covered"]))
            self.assertTrue(0 <= a["priority"] <= 100 and 0 <= a["coverage_pct"] <= 100)

    def test_known_coverage(self):
        by = {a["id"]: a for a in analyze(self.model())["assets"]}
        # modbus-write-from-unknown-host cubre la orden no autorizada en un PLC que habla modbus
        self.assertIn("modbus-write-from-unknown-host", [d["id"] for d in by["plc-1"]["covered"]["T0855"]])
        # la regla de IEC 104 cubre la subestación y no las que no hablan ese protocolo
        self.assertIn("T0855", by["subestacion"]["covered"])
        self.assertIn("T0855", by["plc-s7"]["gaps"])
        # las invariantes físicas cubren solo el equipo que informa la señal
        self.assertIn("T0831", by["rtu-1"]["covered"])
        self.assertIn("T0831", by["plc-1"]["gaps"])

    def test_outbound_only_client_is_covered_for_internet_exposure(self):
        by = {a["id"]: a for a in analyze(self.model())["assets"]}
        self.assertIn("T0883", by["eng-ws"]["covered"])  # no recibe tráfico, pero sí habla con otros

    def test_rule_without_observed_traffic_is_unverified(self):
        m = self.model()
        a = m.assets["plc-1"]
        a["sources"] = [s for s in a["sources"] if not s.startswith("captura:")]
        x = {a["id"]: a for a in analyze(m)["assets"]}["plc-1"]
        self.assertFalse(x["observed"])
        self.assertNotIn("T0855", x["covered"])
        self.assertIn("T0855", x["unverified"])
        self.assertIn("T0855", x["gaps"])

    def test_closing_a_gap_improves_coverage(self):
        m = self.model()
        before = {a["id"]: a for a in analyze(m)["assets"]}["subestacion"]
        self.assertIn("T0836", before["gaps"])
        sg = suggestion(m, "subestacion", "T0836")
        rule = parse_rule(sg["rule"])
        m.detections = normalize({"rules": m.detections["rules"] + [rule.meta()]})
        after = {a["id"]: a for a in analyze(m)["assets"]}["subestacion"]
        self.assertNotIn("T0836", after["gaps"])
        self.assertGreater(after["coverage_pct"], before["coverage_pct"])
        self.assertLess(after["priority"], before["priority"])

    def test_no_detectors_means_every_expected_technique_is_a_gap(self):
        m = self.model()
        m.detections = normalize(None)
        m.physical = __import__("atalaya.process.store", fromlist=["empty"]).empty()
        res = analyze(m)
        self.assertEqual(res["summary"]["covered"], 0)
        self.assertTrue(all(a["coverage_pct"] == 0 for a in res["assets"]))

    def test_empty_model(self):
        res = analyze(Model())
        self.assertEqual((res["assets"], res["summary"]["pct"]), ([], 0.0))
        self.assertEqual(list(run_engines(Model(), ["coverage"])["coverage"]), [])


class SuggestionTests(DemoCase):
    def test_skeletons_are_valid_rules_without_tests(self):
        m = self.model()
        made = 0
        for a in analyze(m)["assets"]:
            for t in a["gaps"]:
                sg = suggestion(m, a["id"], t)
                self.assertTrue(sg["text"])
                if TECHNIQUES[t]["via"] == "physical":
                    self.assertIsNone(sg["rule"])
                elif sg["rule"]:
                    r = parse_rule(sg["rule"])
                    self.assertEqual(r.tests, [])
                    made += 1
        self.assertGreater(made, 5)

    def test_rule_ids_are_safe(self):
        for aid in ("../../etc/passwd", "a b/c", "A\x00B", "x" * 200, ""):
            rid = _rid(aid, "T0855")
            self.assertRegex(rid, r"^[a-z0-9][a-z0-9-]{0,63}$")
            self.assertNotIn("/", rid)
            self.assertLessEqual(len(rid), 64)


class EngineTests(DemoCase):
    def test_findings_only_for_high_priority_gaps_and_never_above_low(self):
        res = run_engines(self.model(), ["coverage"])["coverage"]
        self.assertTrue(res)
        self.assertTrue(all(f.severity == "low" and f.id.startswith("cov:") for f in res))
        by = {a["id"]: a for a in res.extra["assets"]}
        for f in res:
            self.assertGreaterEqual(by[f.assets[0]]["priority"], 25)
        self.assertEqual(res.extra["kind"], "coverage")
        from atalaya import grid
        self.assertEqual(res.extra["impact_source"],
                         "consequence" if grid.available() else ("bindings" if self.model().process else "none"))
        self.assertEqual(res.extra["summary"]["assets"], len(res.extra["assets"]))

    def test_running_alone_pulls_its_dependency(self):
        res = run_engines(self.model(), ["coverage"])
        self.assertEqual(list(res), ["coverage"])  # no agrega 'consequence' a lo pedido

    def test_suggestions_are_capped_and_attached(self):
        res = run_engines(self.model(), ["coverage"])["coverage"]
        top = res.extra["assets"][0]
        self.assertEqual([s["technique"] for s in top["suggestions"]], top["gaps"])


class CliTests(DemoCase, TmpDirTest):
    def test_report_and_skeletons(self):
        code, out, _ = cli("coverage", "-m", self.path, "--top", "3")
        self.assertEqual(code, 0)
        self.assertIn("PRIORIDAD", out)
        self.assertEqual(len([line for line in out.splitlines() if re.match(r"^\s+[\d.]+\s+[\d.]+%", line)]), 3)
        d = self.path_in("sug")
        code, out, _ = cli("coverage", "-m", self.path, "--top", "3", "--write-rules", d)
        self.assertEqual(code, 0)
        files = sorted(os.listdir(d))
        self.assertTrue(files and all(f.endswith(".rule.json") for f in files))
        self.assertEqual(cli("rules", "validate", d)[0], 0)
        def leer():
            with open(os.path.join(d, files[0]), encoding="utf-8") as fh:
                return fh.read()
        before = leer()
        code, out, _ = cli("coverage", "-m", self.path, "--top", "3", "--write-rules", d)
        self.assertIn("0 esqueleto(s)", out)
        self.assertEqual(leer(), before)  # no pisa nada
        self.assertEqual(cli("rules", "test", d)[0], 1)  # sin pruebas todavía: rules test lo rechaza

    def test_errors(self):
        code, _, err = cli("coverage", "-m", self.path_in("no-existe.json"))
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def path_in(self, name):
        return os.path.join(self.tmp_dir(), name)

    def tmp_dir(self):
        if not hasattr(self, "_td"):
            self._td = tempfile.mkdtemp()
            self.addCleanup(lambda: __import__("shutil").rmtree(self._td, ignore_errors=True))
        return self._td


class RegressionTests(unittest.TestCase):
    def test_unhashable_function_ids_are_errors_not_crashes(self):
        from atalaya.functions import load_records
        for bad_id in (["x"], {"a": 1}, 5, None):
            with self.assertRaises(ModelError):
                load_records([{"id": bad_id, "name": "n", "criticality": "high"}])

    def test_garbage_process_block_does_not_break_coverage(self):
        m = Model()
        m.upsert_asset(id="plc-1", type="PLC", source="arquitectura")
        for junk in (5, [1], {"bindings": 5}, {"bindings": [None]}, {"assumptions": []}, {"entries": [[]]}):
            m.process = junk
            analyze(m)
            run_engines(m, ["coverage"])


class ImporterTests(TmpDirTest):
    def test_architecture_flows_use_capture_protocol_names(self):
        from atalaya.demo import ARCHITECTURE
        from atalaya.importers import import_architecture
        p = self.write("a.json", json.dumps(ARCHITECTURE))
        m = Model()
        import_architecture(p, m)
        self.assertIn("iec104", {f["protocol"] for f in m.flows.values()})
        self.assertNotIn("iec 104", {f["protocol"] for f in m.flows.values()})


if __name__ == "__main__":
    unittest.main()
