import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from helpers import TmpDirTest  # noqa: E402

from atalaya.cli import main  # noqa: E402
from atalaya.engines import run_engines  # noqa: E402
from atalaya.model import Model, ModelError  # noqa: E402
from atalaya.process import (InvariantError, SeriesError, learn_invariants, load_invariants,  # noqa: E402
                             load_series, parse_invariants, run_invariants, synth)
from atalaya.process.store import PhysicsError, normalize  # noqa: E402

FEEDER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "atalaya", "invariants",
                      "feeder.inv.json")


def doc(*items):
    return {"schema": "atalaya.invariants/1", "invariants": list(items)}


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class SeriesTests(TmpDirTest):
    def test_reads_numbers_and_ignores_garbage_cells(self):
        p = self.write("a.csv", "t,x,y\n0,1,2\n1,abc,3\n2,inf,nan\n3,4,5\n")
        s = load_series(p, time_col="t")
        self.assertEqual(s.rows, 4)
        self.assertEqual(s.data["x"][0], 1.0)
        for v in (s.data["x"][1], s.data["x"][2], s.data["y"][2]):
            self.assertNotEqual(v, v)  # nan

    def test_time_formats(self):
        p = self.write("a.csv", "t,x\n2024-01-01 00:00:00,1\n2024-01-01 00:00:10,2\n")
        self.assertEqual(load_series(p, time_col="t").times[1] - load_series(p, time_col="t").times[0], 10)
        p = self.write("b.csv", "t,x\n01/01/24 00,1\n01/01/24 01,2\n")
        self.assertEqual(load_series(p, time_col="t", time_format="%d/%m/%y %H").times[1] -
                         load_series(p, time_col="t", time_format="%d/%m/%y %H").times[0], 3600)

    def test_bad_inputs_are_clear_errors(self):
        cases = {
            "t,x\n1,1\n0,2\n": "no es creciente",
            "t,x\nhoy,1\nmañana,2\n": "ilegible",
            "x,x\n1,2\n3,4\n": "repetidas",
            "x\n1\n": "al menos 2 filas",
            "": "vacío",
        }
        for text, msg in cases.items():
            p = self.write("c.csv", text)
            with self.assertRaises(SeriesError) as cx:
                load_series(p, time_col="t" if "t," in text else None)
            self.assertIn(msg, str(cx.exception))

    def test_missing_files_columns_and_bad_step(self):
        with self.assertRaises(SeriesError):
            load_series(self.path("no-existe.csv"))
        p = self.write("a.csv", "x\n1\n2\n")
        with self.assertRaises(SeriesError):
            load_series(p, columns=["y"])
        for step in (0, -1, 1e9, True, float("nan")):
            with self.assertRaises(SeriesError):
                load_series(p, step=step)

    def test_binary_and_huge_cells_do_not_crash(self):
        p = self.path("bin.csv")
        with open(p, "wb") as f:
            f.write(b"x\n1\n2\n" + b"9" * 500 + b"\n")
        s = load_series(p)
        self.assertEqual(s.rows, 3)
        with open(p, "wb") as f:
            f.write(b"\xff\xfe\x00bad")
        with self.assertRaises(SeriesError):
            load_series(p)

    def test_row_cap(self):
        from atalaya.process import series
        old = series.MAX_CELLS
        series.MAX_CELLS = 5
        try:
            p = self.write("a.csv", "x\n" + "1\n" * 10)
            with self.assertRaises(SeriesError):
                load_series(p)
        finally:
            series.MAX_CELLS = old


class InvariantValidationTests(unittest.TestCase):
    def test_builtin_file_is_valid(self):
        self.assertEqual(len(load_invariants(FEEDER)), 7)

    def test_unknown_key_gets_a_hint(self):
        with self.assertRaises(InvariantError) as cx:
            parse_invariants(doc({"id": "a", "type": "range", "signal": "x", "max": 1, "mx": 3}))
        self.assertIn("clave desconocida", str(cx.exception))
        with self.assertRaises(InvariantError) as cx:
            parse_invariants(doc({"id": "a", "type": "range", "signal": "x", "mx": 3}))
        self.assertIn("quisiste decir 'max'", str(cx.exception))

    def test_rejects_malformed(self):
        bad = [
            {"id": "a", "type": "nope"},
            {"id": "A B", "type": "range", "signal": "x", "max": 1},
            {"id": "a", "type": "range", "signal": "x"},
            {"id": "a", "type": "range", "signal": "x", "min": 5, "max": 1},
            {"id": "a", "type": "range", "signal": "x", "max": float("nan")},
            {"id": "a", "type": "range", "signal": "x", "max": True},
            {"id": "a", "type": "range", "signal": "x", "max": 1e30},
            {"id": "a", "type": "range", "signal": ["x"], "max": 1},
            {"id": "a", "type": "rate", "signal": "x", "max_per_s": -1},
            {"id": "a", "type": "relation", "y": "x", "x": "x", "slope": 1, "tol": 1},
            {"id": "a", "type": "implies", "if": {"signal": "x", "op": "ne", "value": 1}, "then": {"signal": "y", "op": "gt", "value": 1}},
            {"id": "a", "type": "balance", "inputs": [], "outputs": ["x"], "tol": 1},
            {"id": "a", "type": "range", "signal": "x", "max": 1, "severity": "enorme"},
            {"id": "a", "type": "range", "signal": "x", "max": 1, "title": "x" * 400},
            {"id": "a", "type": "range", "signal": "x", "max": 1, "title": "mal\x00"},
            {"id": "a", "type": "range", "signal": " x", "max": 1},
            {"id": "a", "type": "implies", "if": {"signal": "x", "op": ["gt"], "value": 1}, "then": {"signal": "y", "op": {}, "value": 1}},
            {"id": "a", "type": ["range"], "signal": "x", "max": 1},
            {"id": "a", "type": "range", "signal": "x", "max": 1, "severity": ["high"]},
            "no soy un objeto", None, 5, [],
        ]
        for item in bad:
            with self.assertRaises(InvariantError, msg=str(item)[:60]):
                parse_invariants(doc(item))

    def test_document_level_errors(self):
        for d in (None, [], {"schema": "otro", "invariants": []}, {"schema": "atalaya.invariants/1"},
                  doc(), {"schema": "atalaya.invariants/1", "invariants": "x"},
                  doc({"id": "a", "type": "range", "signal": "x", "max": 1},
                      {"id": "a", "type": "range", "signal": "y", "max": 1})):
            with self.assertRaises(InvariantError):
                parse_invariants(d)


def run_cols(inv_items, cols, step=1.0, **kw):
    """Corre invariantes sobre columnas en memoria escribiendo un CSV temporal."""
    import tempfile
    names = list(cols)
    n = len(cols[names[0]])
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "s.csv")
        with open(p, "w", encoding="utf-8") as f:
            f.write(",".join(names) + "\n")
            for i in range(n):
                f.write(",".join(str(cols[c][i]) for c in names) + "\n")
        return run_invariants(parse_invariants(doc(*inv_items)), [p], step=step, **kw)


class SemanticsTests(unittest.TestCase):
    def test_range(self):
        r = run_cols([{"id": "r", "type": "range", "signal": "x", "min": 0, "max": 10, "min_samples": 1, "merge_s": 0}],
                     {"x": [5, 5, 11, 5, -2, 5]})
        self.assertEqual([(a["start"], a["peak"]) for a in r["alerts"]], [(2.0, 1.0), (4.0, 2.0)])

    def test_episodes_merge_and_min_samples(self):
        items = [{"id": "r", "type": "range", "signal": "x", "max": 10, "min_samples": 3, "merge_s": 2}]
        r = run_cols(items, {"x": [0, 11, 0, 11, 11, 0, 0, 0, 0, 0, 11, 0]})
        self.assertEqual(len(r["alerts"]), 1)  # t=1,3,4 se juntan (hueco de 2 s); el último suelto no llega a 3
        self.assertEqual(r["alerts"][0]["samples"], 3)

    def test_rate_uses_time_step(self):
        items = [{"id": "r", "type": "rate", "signal": "x", "max_per_s": 5, "min_samples": 1}]
        self.assertEqual(len(run_cols(items, {"x": [0, 8]}, step=1)["alerts"]), 1)
        self.assertEqual(len(run_cols(items, {"x": [0, 8]}, step=2)["alerts"]), 0)

    def test_flatline(self):
        items = [{"id": "f", "type": "flatline", "signal": "x", "window_s": 3, "min_samples": 1}]
        r = run_cols(items, {"x": [1, 2, 3, 3, 3, 3, 3, 4, 5]})
        self.assertEqual(len(r["alerts"]), 1)
        self.assertEqual(run_cols(items, {"x": [1, 2, 3, 3, 3, 4, 5, 6]})["alerts"], [])

    def test_relation(self):
        items = [{"id": "r", "type": "relation", "y": "y", "x": "x", "slope": 2, "intercept": 1, "tol": 0.5,
                  "min_samples": 1}]
        r = run_cols(items, {"x": [1, 2, 3, 4], "y": [3, 5, 9, 9.2]})
        self.assertEqual([a["start"] for a in r["alerts"]], [2.0])

    def test_implies(self):
        items = [{"id": "i", "type": "implies", "if": {"signal": "a", "op": "gt", "value": 20},
                  "then": {"signal": "b", "op": "ge", "value": 0.5}, "min_samples": 1}]
        r = run_cols(items, {"a": [0, 30, 30, 5], "b": [0, 1, 0, 0]})
        self.assertEqual([a["start"] for a in r["alerts"]], [2.0])

    def test_balance(self):
        items = [{"id": "b", "type": "balance", "inputs": ["a", "b"], "outputs": ["c"], "tol": 0.2, "min_samples": 1}]
        r = run_cols(items, {"a": [1, 1, 1], "b": [2, 2, 2], "c": [3, 3.1, 4]})
        self.assertEqual([a["start"] for a in r["alerts"]], [2.0])

    def test_missing_data_is_not_a_violation(self):
        items = [{"id": "r", "type": "range", "signal": "x", "max": 1, "min_samples": 1}]
        self.assertEqual(run_cols(items, {"x": ["", "abc", "nan", 1]})["alerts"], [])

    def test_missing_columns_are_reported(self):
        with self.assertRaises(SeriesError) as cx:
            run_cols([{"id": "r", "type": "range", "signal": "nada", "max": 1}], {"x": [1, 2, 3]})
        self.assertIn("nada", str(cx.exception))

    def test_alert_caps(self):
        from atalaya.process import run as prun
        old = prun.MAX_ALERTS_PER_INV
        prun.MAX_ALERTS_PER_INV = 3
        try:
            items = [{"id": "r", "type": "range", "signal": "x", "max": 0, "min_samples": 1, "merge_s": 0}]
            r = run_cols(items, {"x": [1, 0] * 20})
            self.assertEqual(len(r["alerts"]), 3)
            self.assertEqual(r["suppressed"]["r"], 17)
        finally:
            prun.MAX_ALERTS_PER_INV = old


class EvaluationAndLearningTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.normal = self.path("normal.csv")
        self.other = self.path("normal2.csv")
        self.attack = self.path("attack.csv")
        synth.write_csv(self.normal, seed=1, hours=6)
        synth.write_csv(self.other, seed=3, hours=6)
        synth.write_csv(self.attack, seed=2, hours=6, attacks=True)

    def test_builtin_invariants_detect_all_attacks_without_false_alarms(self):
        invs = load_invariants(FEEDER)
        self.assertEqual(run_invariants(invs, [self.normal, self.other], time_col="time_s")["alerts"], [])
        ev = run_invariants(invs, [self.attack], time_col="time_s", label_col="attack")["evaluation"]
        self.assertEqual((ev["attacks"], ev["detected"], ev["false_episodes"]), (5, 5, 0))
        self.assertGreater(ev["precision"], 0.99)
        self.assertGreater(ev["recall"], 0.8)
        self.assertEqual(len(ev["segments"]), 5)

    def test_learned_invariants_are_valid_and_detect(self):
        d = learn_invariants(self.normal, time_col="time_s", exclude=("attack",), asset="rtu-1")
        invs = parse_invariants(d)  # válido
        self.assertEqual(len({i.id for i in invs}), len(invs))
        self.assertTrue({"range", "rate", "flatline", "relation"} <= {i.type for i in invs})
        self.assertEqual(run_invariants(invs, [self.other], time_col="time_s")["alerts"], [])
        ev = run_invariants(invs, [self.attack], time_col="time_s", label_col="attack")["evaluation"]
        self.assertEqual(ev["detected"], 5)

    def test_learn_rejects_bad_margin_and_empty_data(self):
        for m in (-1, 99, True, "x"):
            with self.assertRaises(ValueError):
                learn_invariants(self.normal, time_col="time_s", margin=m)
        with self.assertRaises(ValueError):
            learn_invariants(self.write("tiny.csv", "x\n1\n2\n3\n"))

    def test_learn_on_hostile_names(self):
        p = self.write("h.csv", "a b,<script>,a-b\n" + "\n".join(f"{i},{i*2},{i%3}" for i in range(60)) + "\n")
        parse_invariants(learn_invariants(p))


class StoreEngineAndModelTests(TmpDirTest):
    def result(self):
        p = self.path("attack.csv")
        synth.write_csv(p, seed=2, hours=6, attacks=True)
        return run_invariants(load_invariants(FEEDER), [p], time_col="time_s", label_col="attack")

    def test_normalize_roundtrip_and_rejections(self):
        r = self.result()
        n = normalize(r)
        self.assertEqual(normalize(json.loads(json.dumps(n))), n)
        self.assertEqual(normalize(None)["invariants"], [])
        bad = json.loads(json.dumps(n))
        bad["alerts"][0]["invariant"] = "no-existe"
        with self.assertRaises(PhysicsError):
            normalize(bad)
        bad = json.loads(json.dumps(n))
        bad["alerts"][0]["peak"] = float("nan")
        with self.assertRaises(PhysicsError):
            normalize(bad)
        for junk in ([], "x", 5, {"invariants": "x"}, {"invariants": [5]},
                     {"invariants": [{"id": "a", "title": "t", "severity": "x", "type": "range"}]}):
            with self.assertRaises(PhysicsError):
                normalize(junk)

    def test_model_validates_physical_block_on_load(self):
        m = Model()
        m.physical = normalize(self.result())
        data = m.to_dict()
        self.assertIn("physical", data)
        self.assertEqual(Model(json.loads(json.dumps(data))).physical, m.physical)
        data["physical"]["alerts"][0]["invariant"] = "fantasma"
        with self.assertRaises(ModelError):
            Model(data)

    def test_engine_makes_findings_linked_to_assets(self):
        m = Model()
        m.upsert_asset(id="rtu-1", ip="10.10.1.7", source="test")
        m.physical = normalize(self.result())
        res = run_engines(m)["physics"]
        ids = {f.id for f in res}
        self.assertIn("phy:feeder-power-matches-current", ids)
        self.assertIn("phy:breaker-open-means-no-current", ids)
        self.assertEqual(res.extra["kind"], "physics")
        self.assertEqual(res.extra["evaluation"]["detected"], 5)
        sev = {f.id: f.severity for f in res}
        self.assertEqual(sev["phy:voltage-sensor-not-frozen"], "medium")
        self.assertEqual(res[0].assets, ["rtu-1"])

    def test_engine_is_silent_without_data(self):
        self.assertEqual(list(run_engines(Model())["physics"]), [])


class CliTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.normal = self.path("normal.csv")
        self.attack = self.path("attack.csv")
        synth.write_csv(self.normal, seed=1, hours=6)
        synth.write_csv(self.attack, seed=2, hours=6, attacks=True)

    def test_validate_learn_detect(self):
        code, out, _ = cli("physics", "validate", FEEDER)
        self.assertEqual(code, 0)
        self.assertIn("7 invariante(s) válidas", out)
        learned = self.path("learned.json")
        code, out, _ = cli("physics", "learn", self.normal, "-o", learned, "--time-col", "time_s", "--exclude", "attack")
        self.assertEqual(code, 0)
        self.assertEqual(cli("physics", "validate", learned)[0], 0)
        model = self.path("m.json")
        code, out, _ = cli("physics", "detect", self.attack, "-m", model, "-i", FEEDER, "--time-col", "time_s",
                           "--label", "attack")
        self.assertEqual(code, 0)
        self.assertIn("5 de 5 ataque(s) detectados", out)
        self.assertGreater(len(Model.load(model).physical["alerts"]), 0)

    def test_errors_exit_2_without_traceback(self):
        cases = [
            ("physics", "validate", self.path("nada.json")),
            ("physics", "validate", self.write("x.json", "{no json")),
            ("physics", "validate", self.write("y.json", json.dumps({"schema": "atalaya.invariants/1", "invariants": [{"id": "a"}]}))),
            ("physics", "learn", self.normal),
            ("physics", "detect", self.attack),
            ("physics", "detect", self.path("nada.csv"), "-i", FEEDER),
            ("physics", "detect", self.attack, "-i", FEEDER, "--time-col", "no-existe"),
            ("physics", "validate", FEEDER, FEEDER),
        ]
        for argv in cases:
            code, _, err = cli(*argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("error:", err)
            self.assertNotIn("Traceback", err)


class DemoTests(unittest.TestCase):
    def test_demo_physics(self):
        import tempfile
        from atalaya.demo import build
        with tempfile.TemporaryDirectory() as d:
            build(d, "es", log=lambda *_: None)
            base = Model.load(os.path.join(d, "baseline-model.json"))
            inc = Model.load(os.path.join(d, "incident-model.json"))
            self.assertEqual(base.physical["alerts"], [])
            self.assertEqual(len({a["invariant"] for a in inc.physical["alerts"]}), 6)
            self.assertEqual(inc.physical["evaluation"]["detected"], 5)


if __name__ == "__main__":
    unittest.main()
