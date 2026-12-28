import json
import os
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from helpers import TmpDirTest  # noqa: E402

from atalaya import demo_traffic as traffic  # noqa: E402
from atalaya.capture.pcap import PcapError  # noqa: E402
from atalaya.cli import main  # noqa: E402
from atalaya.detect import RuleError, load_rules, parse_rule, run_rule_tests, run_rules  # noqa: E402
from atalaya.detect.events import iter_events  # noqa: E402
from atalaya.detect.store import DetectionError, normalize  # noqa: E402
from atalaya.detect.testing import safe_join  # noqa: E402
from atalaya.engines import run_engines  # noqa: E402
from atalaya.model import Model, ModelError  # noqa: E402

RULES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "atalaya", "rules")
CAPS = os.path.join(RULES, "captures")


def wj(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


def wt(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def rj(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def rule(**over):
    base = {"schema": "atalaya.rule/1", "id": "r1", "title": "t", "severity": "high",
            "match": {"protocol": "modbus", "state_changing": True}}
    base.update(over)
    return base


def planta():
    return Model.load(os.path.join(CAPS, "planta.json"))


class BuiltinRulesTests(unittest.TestCase):
    def test_every_builtin_rule_passes_its_own_tests(self):
        rules = load_rules(RULES)
        self.assertGreaterEqual(len(rules), 7)
        results = run_rule_tests(rules, RULES)
        failed = [r for r in results if not r["ok"]]
        self.assertEqual(failed, [])
        for r in rules:
            kinds = {t["alerts"] > 0 for t in r.tests}
            self.assertEqual(kinds, {True, False}, f"{r.id} necesita pruebas con y sin alertas")

    def test_a_regression_in_a_rule_makes_its_tests_fail(self):
        # control negativo: si la regla deja de filtrar a la estación de ingeniería, la prueba lo nota
        d = self.enterContext_tmp()
        shutil.copytree(RULES, d, dirs_exist_ok=True)
        p = os.path.join(d, "ot-critical-function-outside-engineering.rule.json")
        data = rj(p)
        data["match"] = {"critical": True}
        wj(p, data)
        bad = [r for r in run_rule_tests(load_rules(d), d) if not r["ok"]]
        self.assertTrue(bad)
        self.assertTrue(all(r["rule"] == "ot-critical-function-outside-engineering" for r in bad))

    def enterContext_tmp(self):
        import tempfile
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        return t.name

    def test_incident_alerts_and_baseline_is_quiet(self):
        rules = load_rules(RULES)
        quiet = run_rules(rules, [os.path.join(CAPS, "benign.pcap")], planta())
        self.assertEqual(quiet["alerts"], [])
        loud = run_rules(rules, [os.path.join(CAPS, "incident.pcap")], planta())
        self.assertEqual({a["rule"] for a in loud["alerts"]},
                         {"modbus-write-from-unknown-host", "ot-connection-scan",
                          "ot-critical-function-outside-engineering", "ot-traffic-with-public-ip"})


class RuleValidationTests(unittest.TestCase):
    def bad(self, data, *needles):
        with self.assertRaises(RuleError) as cm:
            parse_rule(data)
        for n in needles:
            self.assertIn(n, str(cm.exception))

    def test_valid_minimal_rule(self):
        r = parse_rule(rule())
        self.assertEqual((r.id, r.severity, r.threshold), ("r1", "high", None))

    def test_unknown_keys_and_hints(self):
        self.bad(rule(severty="high"), "clave desconocida")
        self.bad(rule(match={"protocl": "modbus"}), "clave desconocida", "protocol")
        self.bad(rule(match={"protocol": "modbus", "src": {"asets": ["a"]}}), "clave desconocida")

    def test_typos_do_not_become_silent_rules(self):
        self.bad(rule(match={"protocol": "modbuss"}), "protocolo desconocido")
        self.bad(rule(match={"protocol": "s7comm", "function": "PLC Stopp"}), "función desconocida", "PLC Stop")
        self.bad(rule(severity="critical"), "severity")

    def test_unhashable_values_are_rule_errors_not_crashes(self):
        # regresión encontrada por el fuzzing: listas u objetos donde va un texto
        for junk in ({"a": 1}, [[1]], [{}], None, True):
            for field in ("protocol", "function", "port", "event", "transport"):
                with self.assertRaises(RuleError, msg=(field, junk)):
                    parse_rule(rule(match={field: junk}))
        self.bad(rule(severity={"a": 1}), "severity")
        self.bad(rule(severity=["high"]), "severity")
        self.bad(rule(threshold={"count": 3, "window_s": 5, "group_by": [{}]}), "debe ser una de")

    def test_types_and_limits(self):
        self.bad(rule(id="Mayúsculas"), "id inválido")
        self.bad(rule(id="x" * 80), "id inválido")
        self.bad(rule(title=""), "title")
        self.bad(rule(title="a" * 400), "demasiado largo")
        self.bad(rule(title="a\x00b"), "control")
        self.bad(rule(match={"port": 70000}), "entero")
        self.bad(rule(match={"port": True}), "entero")
        self.bad(rule(match={"state_changing": "si"}), "verdadero o falso")
        self.bad(rule(match={"src": {"cidr": ["no-es-ip"]}}), "subred inválida")
        self.bad(rule(match={"src": {}}), "vacío")
        self.bad(rule(match={}), "condiciones")
        self.bad(rule(match={"event": "request"}), "condiciones")
        self.bad(rule(match={"protocol": ["modbus"] * 500}), "demasiados")
        self.bad(rule(schema="atalaya.rule/9"), "esquema")
        self.bad("no es un objeto", "objeto")

    def test_match_shapes(self):
        self.bad(rule(match={"any_of": [{"protocol": "modbus"}], "protocol": "modbus"}), "any_of")
        self.bad(rule(match={"any_of": ["x"]}), "objeto")
        self.bad(rule(match={"event": "connect", "function": "PLC Stop"}), "connect")
        parse_rule(rule(match={"any_of": [{"src": {"public": True}}, {"dst": {"public": True}}]}))

    def test_threshold_validation(self):
        self.bad(rule(threshold={"count": 1, "window_s": 10}), "entero")
        self.bad(rule(threshold={"count": 3}), "window_s")
        self.bad(rule(threshold={"count": 3, "window_s": 0}), "número")
        self.bad(rule(threshold={"count": 3, "window_s": float("nan")}), "número")
        self.bad(rule(threshold={"count": 3, "window_s": 10, "group_by": ["host"]}), "debe ser una de")
        self.bad(rule(threshold={"count": 3, "window_s": 10, "extra": 1}), "clave desconocida")

    def test_tests_validation(self):
        self.bad(rule(tests=[{"name": "a", "capture": "x.pcap"}]), "expect")
        self.bad(rule(tests=[{"name": "a", "capture": "x.pcap", "expect": {}}]), "alerts")
        self.bad(rule(tests=[{"name": "a", "capture": "x.pcap", "expect": {"alerts": -1}}]), "entero")
        self.bad(rule(tests=[{"name": "a", "capture": "x.pcap", "expect": {"alerts": 1, "foo": 1}}]), "clave desconocida")
        self.bad(rule(tests=[{"name": "a", "capture": "x", "expect": {"alerts": 1}}] * 50), "pruebas")

    def test_hostile_strings_are_plain_data(self):
        evil = ["__import__('os').system('x')", "${jndi:ldap://x}", "(a+)+$", "<script>", "../../etc/passwd"]
        r = parse_rule(rule(match={"protocol": "modbus", "src": {"asset": evil}}, title="; rm -rf /"))
        self.assertIn("rm -rf", r.title)  # es solo un texto
        out = run_rules([r], [os.path.join(CAPS, "benign.pcap")], planta())
        self.assertEqual(out["alerts"], [])

    def test_files_and_directories(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuleError):
                load_rules(os.path.join(d, "no-existe"))
            with self.assertRaises(RuleError):
                load_rules(d)  # sin reglas
            wt(os.path.join(d, "a.rule.json"), "{no es json")
            with self.assertRaises(ModelError):
                load_rules(d)
            os.remove(os.path.join(d, "a.rule.json"))
            for name in ("a.rule.json", "b.rule.json"):
                wj(os.path.join(d, name), rule())
            with self.assertRaises(RuleError) as cm:
                load_rules(d)
            self.assertIn("ya lo usa", str(cm.exception))
            wt(os.path.join(d, "big.rule.json"), " " * (300 * 1024))
            os.remove(os.path.join(d, "b.rule.json"))
            with self.assertRaises(RuleError) as cm:
                load_rules(d)
            self.assertIn("demasiado grande", str(cm.exception))


class PathSafetyTests(TmpDirTest):
    def test_paths_cannot_escape_the_rules_folder(self):
        self.write("ok.pcap", "x")
        self.assertTrue(safe_join(self.dir, "ok.pcap", 100).endswith("ok.pcap"))
        for bad in ("../x", "/etc/passwd", "a/../../x", "\\windows", "C:\\x", "ok\x00.pcap", "", "nada.pcap"):
            with self.assertRaises(RuleError, msg=bad):
                safe_join(self.dir, bad, 100)
        with self.assertRaises(RuleError):
            safe_join(self.dir, "ok.pcap", 0)  # demasiado grande

    def test_symlinks_that_leave_the_folder_are_rejected(self):
        outside = self.path("outside")
        os.makedirs(outside)
        wt(os.path.join(outside, "secret.pcap"), "x")
        inside = self.path("rules")
        os.makedirs(inside)
        try:
            os.symlink(os.path.join(outside, "secret.pcap"), os.path.join(inside, "link.pcap"))
        except (OSError, NotImplementedError):
            self.skipTest("no se pueden crear enlaces simbólicos acá")
        with self.assertRaises(RuleError):
            safe_join(inside, "link.pcap", 100)

    def test_a_rule_pointing_outside_fails_its_test(self):
        d = self.path("r")
        os.makedirs(d)
        wj(os.path.join(d, "r1.rule.json"),
           rule(tests=[{"name": "x", "capture": "../x.pcap", "expect": {"alerts": 0}}]))
        res = run_rule_tests(load_rules(d), d)
        self.assertFalse(all(r["ok"] for r in res))
        self.assertIn("ruta", " ".join(r["detail"] for r in res))


class EngineSemanticsTests(TmpDirTest):
    def capture(self, builder):
        cap = traffic.Capture()
        builder(cap)
        p = self.path("c.pcap")
        cap.write(p)
        return p

    def writes(self, n, gap, sport=44000):
        def build(cap):
            for k in range(n):
                cap.exchange(k * gap, traffic.ENG_WS, traffic.PLC1, 502,
                             traffic.modbus(k, 6, b"\x00\x08\x01\xf4"), traffic.modbus(k, 6, b"\x00\x08\x01\xf4"),
                             sport=sport)
        return build

    def test_threshold_boundaries(self):
        r = parse_rule(rule(threshold={"count": 5, "window_s": 10, "group_by": ["src"]}))
        self.assertEqual(len(run_rules([r], [self.capture(self.writes(4, 1))])["alerts"]), 0)
        self.assertEqual(len(run_rules([r], [self.capture(self.writes(5, 1))])["alerts"]), 1)
        # cinco escrituras, pero separadas por más que la ventana: no alerta
        self.assertEqual(len(run_rules([r], [self.capture(self.writes(5, 3))])["alerts"]), 0)

    def test_a_burst_alerts_once_and_a_second_burst_alerts_again(self):
        r = parse_rule(rule(threshold={"count": 3, "window_s": 5, "group_by": ["src"]}))
        out = run_rules([r], [self.capture(self.writes(6, 1))])
        self.assertEqual(len(out["alerts"]), 2)  # dos tandas de 3
        self.assertEqual([a["count"] for a in out["alerts"]], [3, 3])

    def test_repeated_events_collapse_into_one_alert(self):
        r = parse_rule(rule(suppress_s=60))
        out = run_rules([r], [self.capture(self.writes(30, 1))])
        self.assertEqual(len(out["alerts"]), 1)
        self.assertEqual(out["alerts"][0]["count"], 30)
        r0 = parse_rule(rule(suppress_s=0.5))
        self.assertEqual(len(run_rules([r0], [self.capture(self.writes(5, 1))])["alerts"]), 5)

    def test_alert_volume_is_capped(self):
        def many(cap):
            for k in range(400):
                src = ("10.9.%d.%d" % (k // 200, k % 200 + 1), "02:00:00:00:09:01")
                cap.exchange(float(k), src, traffic.PLC1, 502, traffic.modbus(k, 6, b"\x00\x08\x01\xf4"), None,
                             sport=45000)
        from atalaya.detect.run import MAX_ALERTS_PER_RULE
        out = run_rules([parse_rule(rule())], [self.capture(many)])
        self.assertEqual(len(out["alerts"]), MAX_ALERTS_PER_RULE)
        self.assertEqual(out["suppressed"]["r1"], 400 - MAX_ALERTS_PER_RULE)

    def test_rules_that_need_a_model_say_so(self):
        r = parse_rule(rule(match={"protocol": "modbus", "src": {"unknown": True}}))
        self.assertTrue(r.needs_model)
        with self.assertRaises(ValueError):
            run_rules([r], [os.path.join(CAPS, "benign.pcap")], None)
        res = [x for x in run_rule_tests([r], self.dir)]
        self.assertFalse(res[0]["ok"])

    def test_selectors(self):
        m = planta()
        inc = os.path.join(CAPS, "incident.pcap")

        def n(match):
            return len(run_rules([parse_rule(rule(match=match))], [inc], m)["alerts"])
        self.assertEqual(n({"protocol": "modbus", "state_changing": True, "src": {"unknown": False}}), 0 + n(
            {"protocol": "modbus", "state_changing": True, "src": {"asset": ["eng-ws"]}}))
        self.assertGreater(n({"protocol": "modbus", "state_changing": True, "src": {"unknown": True}}), 0)
        self.assertGreater(n({"protocol": "modbus", "src": {"zone": ["SUP"]}, "dst": {"zone": ["CTRL"]}}), 0)
        self.assertEqual(n({"protocol": "modbus", "src": {"not_zone": ["SUP"]}, "dst": {"zone": ["SUBE"]}}), 0)
        self.assertGreater(n({"protocol": "modbus", "src": {"cidr": ["10.10.1.0/24"]}}), 0)
        self.assertEqual(n({"protocol": "modbus", "src": {"not_cidr": ["10.10.0.0/16"]}}), 0)
        self.assertGreater(n({"port": [502, 102], "transport": "tcp"}), 0)

    def test_events(self):
        evs = list(iter_events(os.path.join(CAPS, "incident.pcap")))
        kinds = {e.kind for e in evs}
        self.assertEqual(kinds, {"request", "connect"})
        self.assertEqual(sum(1 for e in evs if e.kind == "connect"), 3)
        stops = [e for e in evs if e.function == "PLC Stop"]
        self.assertEqual(len(stops), 1)
        self.assertTrue(stops[0].critical and stops[0].state_changing)

    def test_bad_captures_fail_cleanly(self):
        p = self.write("bad.pcap", "esto no es una captura")
        with self.assertRaises(PcapError):
            run_rules([parse_rule(rule())], [p])
        self.assertEqual(main(["detect", p, "-m", self.write("m.json", json.dumps(planta().to_dict()))]), 2)


class StoreAndEngineTests(TmpDirTest):
    def result(self):
        return run_rules(load_rules(RULES), [os.path.join(CAPS, "incident.pcap")], planta())

    def test_normalize_rejects_bad_shapes(self):
        good = self.result()
        normalize(good)
        for mutate in (
            lambda d: d.update(alerts="x"),
            lambda d: d.update(rules=[1]),
            lambda d: d["alerts"][0].update(severity="critical"),
            lambda d: d["alerts"][0].update(rule="otra-regla"),
            lambda d: d["alerts"][0].update(ts="hoy"),
            lambda d: d["alerts"][0].update(count=float("inf")),
            lambda d: d["alerts"][0].update(count=True),
            lambda d: d.update(suppressed=[]),
            lambda d: d.update(alerts=d["alerts"] * 2000),
        ):
            d = json.loads(json.dumps(good))
            mutate(d)
            with self.assertRaises(DetectionError):
                normalize(d)
        self.assertEqual(normalize(None)["alerts"], [])

    def test_text_in_alerts_is_truncated(self):
        d = self.result()
        d["alerts"][0]["function"] = "x" * 5000
        self.assertLessEqual(len(normalize(d)["alerts"][0]["function"]), 60)

    def test_model_roundtrip_and_rejection(self):
        m = planta()
        m.detections = normalize(self.result())
        p = self.path("m.json")
        m.save(p)
        again = Model.load(p)
        self.assertEqual(len(again.detections["alerts"]), len(m.detections["alerts"]))
        data = rj(p)
        data["detections"]["alerts"][0]["rule"] = "no-existe"
        with self.assertRaises(ModelError):
            Model(data)
        plain = planta()
        self.assertNotIn("detections", plain.to_dict())

    def test_engine_groups_alerts_into_findings(self):
        m = planta()
        self.assertEqual(len(run_engines(m, ["detection"])["detection"]), 0)
        m.detections = normalize(self.result())
        found = run_engines(m, ["detection"])["detection"]
        self.assertEqual(len(found), 4)
        by_id = {f.id: f for f in found}
        f = by_id["det:modbus-write-from-unknown-host:10.10.1.99"]
        self.assertEqual(f.severity, "high")
        self.assertIn("3 evento(s)", f.detail)
        self.assertEqual(found.extra["kind"], "detection")
        self.assertEqual(found.extra["total_alerts"], 4)
        quiet = [r for r in found.extra["rules"] if r["alerts"] == 0]
        self.assertEqual(len(quiet), 3)

    def test_findings_carry_untrusted_text_only_as_data(self):
        m = planta()
        d = self.result()
        d["alerts"][0]["function"] = "<img src=x onerror=1>"
        m.detections = normalize(d)
        from atalaya.render import render_html
        html = render_html(m, run_engines(m))
        self.assertNotIn("<img src=x", html)


class CliTests(TmpDirTest):
    def test_rules_validate_and_test(self):
        self.assertEqual(main(["rules", "validate"]), 0)
        self.assertEqual(main(["rules", "test"]), 0)
        self.assertEqual(main(["rules", "validate", self.path("no-existe")]), 2)

    def test_rules_test_fails_when_an_expectation_breaks(self):
        d = self.path("r")
        shutil.copytree(RULES, d)
        p = os.path.join(d, "dnp3-restart-or-stop.rule.json")
        data = rj(p)
        data["tests"][0]["expect"]["alerts"] = 5
        wj(p, data)
        self.assertEqual(main(["rules", "test", d]), 1)

    def test_rules_without_tests_are_flagged(self):
        d = self.path("r")
        os.makedirs(d)
        wj(os.path.join(d, "r1.rule.json"), rule())
        self.assertEqual(main(["rules", "validate", d]), 0)
        self.assertEqual(main(["rules", "test", d]), 1)

    def test_detect_stores_alerts_and_run_reports_them(self):
        m = self.write("m.json", json.dumps(planta().to_dict()))
        inc = os.path.join(CAPS, "incident.pcap")
        self.assertEqual(main(["detect", inc, "-m", m]), 0)
        self.assertEqual(len(Model.load(m).detections["alerts"]), 4)
        out = self.path("o")
        main(["run", "-m", m, "-o", out, "-e", "detection", "--fail-on", "none"])
        res = rj(os.path.join(out, "results.json"))
        self.assertEqual(len(res["engines"]["detection"]["findings"]), 4)
        self.assertIn("Detección en la red", _read(os.path.join(out, "report.html")))

    def test_detect_with_custom_rules_folder(self):
        m = self.write("m.json", json.dumps(planta().to_dict()))
        d = self.path("r")
        os.makedirs(d)
        wj(os.path.join(d, "r1.rule.json"), rule(match={"protocol": "s7comm", "function": "PLC Stop"}))
        self.assertEqual(main(["detect", os.path.join(CAPS, "incident.pcap"), "-m", m, "-r", d]), 0)
        self.assertEqual({a["rule"] for a in Model.load(m).detections["alerts"]}, {"r1"})

    def test_detect_without_model_file_is_an_error(self):
        self.assertEqual(main(["detect", os.path.join(CAPS, "benign.pcap"), "-m", self.path("nope.json")]), 2)


if __name__ == "__main__":
    unittest.main()
