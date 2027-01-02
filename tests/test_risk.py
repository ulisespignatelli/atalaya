import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from helpers import TmpDirTest  # noqa: E402

from atalaya import grid, risk  # noqa: E402
from atalaya.cli import main  # noqa: E402
from atalaya.demo import build  # noqa: E402
from atalaya.engines import Finding, FindingList, run_engines  # noqa: E402
from atalaya.model import Model, ModelError  # noqa: E402
from atalaya.risk import report, score  # noqa: E402
from atalaya.risk.store import COMPONENTS, RiskError, normalize  # noqa: E402

try:
    from fastapi.testclient import TestClient
except ImportError:  # extra opcional
    TestClient = None

T0 = 1_800_000_000.0
DAY = 86400.0


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def model_with(findings_by_engine=None, extra=None):
    m = Model()
    m.upsert_zone("SUP", name="SUP", cidrs=["10.0.3.0/24"])
    m.upsert_asset(id="a1", ip="10.0.3.9", type="HMI", zone="SUP")
    m.upsert_asset(id="a2", ip="10.0.3.10", type="PC", zone="SUP")
    prior = {}
    for eng in ("segmentation", "drift", "consequence", "coverage", "access", "actions", "incidents", "physics"):
        fl = FindingList()
        for i, (sev, assets) in enumerate((findings_by_engine or {}).get(eng, [])):
            fl.append(Finding(f"{eng}:{i}", sev, f"hallazgo {eng} {i}", "", assets=assets))
        fl.extra = (extra or {}).get(eng)
        prior[eng] = fl
    return m, prior


class StoreTests(unittest.TestCase):
    def test_empty_and_defaults(self):
        x = normalize(None)
        self.assertEqual(x["snapshots"], [])
        self.assertAlmostEqual(sum(x["policy"]["weights"].values()), 1.0)

    def test_weights_must_sum_to_one_and_cover_components(self):
        w = {c: 0.2 for c in COMPONENTS}
        self.assertEqual(normalize({"policy": {"weights": w}})["policy"]["weights"], w)
        for bad in ({**w, "exposure": 0.5}, {c: 0.25 for c in COMPONENTS[:4]}, {**w, "extra": 0.0}, {**w, "exposure": -0.2, "alerts": 0.6}):
            with self.assertRaises(RiskError):
                normalize({"policy": {"weights": bad}})

    def test_rejects_bad_policy_values(self):
        for pol in ({"cost_per_mwh": -1}, {"cost_per_mwh": float("nan")}, {"cost_per_mwh": True}, {"cost_per_mwh": "5"},
                    {"restore_hours": 0}, {"currency": "<script>"}, {"currency": "x" * 20}, 5):
            with self.assertRaises(RiskError, msg=str(pol)):
                normalize({"policy": pol})

    def test_snapshots_validated_and_ordered(self):
        snap = {"ts": 1.0, "index": 40, "components": {c: 10 for c in COMPONENTS}, "zones": {"SUP": 5}, "cost": None, "label": "a", "by": "ana"}
        self.assertEqual(len(normalize({"snapshots": [snap]})["snapshots"]), 1)
        for bad in ({**snap, "index": 101}, {**snap, "components": {"exposure": 1}}, {**snap, "by": "a b"}, {**snap, "label": "x" * 200},
                    {**snap, "zones": {"": 1}}, {**snap, "ts": "1"}):
            with self.assertRaises(RiskError):
                normalize({"snapshots": [bad]})
        with self.assertRaises(RiskError):
            normalize({"snapshots": [{**snap, "ts": 5.0}, snap]})
        with self.assertRaises(RiskError):
            normalize({"snapshots": [snap] * 1001})

    def test_model_load_error_is_model_error(self):
        m = Model()
        d = m.to_dict()
        d["risk"] = {"policy": {"cost_per_mwh": -3}}
        with self.assertRaises(ModelError):
            Model(d)


class ScoreTests(unittest.TestCase):
    def index(self, fb=None, extra=None):
        m, prior = model_with(fb, extra)
        return score.build(m, prior)

    def test_quiet_model_is_low(self):
        info = self.index()
        self.assertLess(info["index"], 25)
        self.assertEqual(info["level"], "low")

    def test_more_findings_never_lower_the_index(self):
        a = self.index({"segmentation": [("high", ["a1"])]})["index"]
        b = self.index({"segmentation": [("high", ["a1"]), ("high", ["a2"])], "access": [("medium", [])]})["index"]
        self.assertGreater(a, 0)
        self.assertGreaterEqual(b, a)

    def test_bounds_and_saturation(self):
        info = self.index({"segmentation": [("high", ["a1"])] * 500, "access": [("high", [])] * 500})
        self.assertLessEqual(info["index"], 100)
        for c in info["components"]:
            self.assertTrue(0 <= c["value"] <= 100)

    def test_weakest_link_floor(self):
        cons = {"scenarios": [{"id": "entry:x", "kind": "entry", "label": "x", "unserved_mw": 5, "unserved_pct": 100.0, "collapsed": False, "severity": "high"}]}
        m, prior = model_with(extra={"consequence": cons})
        info = score.build(m, prior)
        self.assertEqual(info["weakest_link"]["component"], "consequence")
        self.assertTrue(info["weakest_link"]["applies"])
        self.assertAlmostEqual(info["index"], 70.0, places=1)
        self.assertGreater(info["index"], info["raw"])

    def test_cost_only_with_policy(self):
        cons = {"scenarios": [{"id": "entry:x", "kind": "entry", "label": "x", "unserved_mw": 5, "unserved_pct": 50.0, "collapsed": False, "severity": "high"}]}
        m, prior = model_with(extra={"consequence": cons})
        self.assertIsNone(score.build(m, prior)["cost"])
        m.risk = normalize({"policy": {"cost_per_mwh": 100, "currency": "USD", "restore_hours": 10}})
        c = score.build(m, prior)["cost"]
        self.assertEqual(c["amount"], 5000.0)
        self.assertEqual(c["currency"], "USD")

    def test_direct_scenarios_count_half(self):
        cons = {"scenarios": [{"id": "direct:x", "kind": "direct", "label": "x", "unserved_mw": 5, "unserved_pct": 80.0, "collapsed": False, "severity": "high"}]}
        info = self.index(extra={"consequence": cons})
        self.assertEqual(next(c for c in info["components"] if c["id"] == "consequence")["value"], 40.0)

    def test_plan_is_cumulative_and_never_increases(self):
        fb = {"segmentation": [("high", ["a1"]), ("medium", ["a2"])], "drift": [("high", ["a2"])], "access": [("medium", [])]}
        info = self.index(fb)
        steps = [info["index"]] + [w["index_after"] for w in info["plan"]]
        self.assertTrue(all(b <= a + 1e-9 for a, b in zip(steps, steps[1:])))
        self.assertTrue(info["plan"])
        self.assertLess(info["plan"][-1]["index_after"], info["index"])

    def test_zones_and_assets(self):
        info = self.index({"segmentation": [("high", ["a1"])]})
        self.assertIn("SUP", info["zones"])
        self.assertEqual(info["assets"][0]["id"], "a1")

    def test_garbage_extra_does_not_break(self):
        info = self.index(extra={"consequence": {"scenarios": []}, "coverage": {"summary": {}}, "incidents": {"incidents": []}})
        self.assertIn("index", info)


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.m, self.prior = model_with({"segmentation": [("high", ["a1"])]})
        self.info = score.build(self.m, self.prior)

    def test_import_config(self):
        risk.import_config(self.m, {"schema": "atalaya.risk/1", "policy": {"cost_per_mwh": 50}})
        self.assertEqual(self.m.risk["policy"]["cost_per_mwh"], 50.0)
        for bad in ({"schema": "x"}, {"schema": "atalaya.risk/1", "otro": 1}, [], None):
            with self.assertRaises(RiskError):
                risk.import_config(self.m, bad)

    def test_snapshot_and_trend(self):
        risk.snapshot(self.m, self.info, T0, "ana", "inicio")
        self.assertEqual(self.m.risk["snapshots"][0]["index"], self.info["index"])
        m2, p2 = model_with({"segmentation": [("high", ["a1"])] * 6, "access": [("high", [])] * 3})
        m2.risk = self.m.risk
        info2 = score.build(m2, p2)
        self.assertGreater(info2["trend"]["delta"], 0)
        self.assertEqual(info2["trend"]["series"][0]["label"], "inicio")

    def test_snapshot_clock_and_label(self):
        risk.snapshot(self.m, self.info, T0)
        with self.assertRaises(RiskError):
            risk.snapshot(self.m, self.info, T0 - 1)
        with self.assertRaises(RiskError):
            risk.snapshot(self.m, self.info, T0 + 1, "", "x" * 200)
        with self.assertRaises(RiskError):
            risk.snapshot(self.m, self.info, T0 + 1, "a b")

    def test_roundtrip_through_model_file(self):
        risk.snapshot(self.m, self.info, T0, "ana")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "m.json")
            self.m.save(p)
            self.assertEqual(Model.load(p).risk["snapshots"][0]["by"], "ana")


class EngineTests(unittest.TestCase):
    def test_no_assets_no_output(self):
        self.assertEqual(len(run_engines(Model(), ["risk"])["risk"]), 0)

    def test_registered_and_depends_on_others(self):
        from atalaya.engines import REGISTRY
        self.assertIn("risk", REGISTRY)
        self.assertNotIn("risk", REGISTRY["risk"].needs)


class ReportTests(unittest.TestCase):
    def info(self):
        m, prior = model_with({"segmentation": [("high", ["a1"])]})
        prior["segmentation"][0].title = "Flujo <script>alert(1)</script> | `x`"
        m.risk = normalize({"policy": {"cost_per_mwh": 10, "currency": "USD"}})
        return score.build(m, prior)

    def test_exec_and_tech_escape_model_text(self):
        i = self.info()
        for body in (report.executive(i, "Planta <b>x</b>"), report.technical(i, "Planta <b>x</b>")):
            self.assertNotIn("<script>", body)
            self.assertNotIn("<b>x</b>", body)
            self.assertIn("Riesgo OT", body)

    def test_exec_is_short(self):
        self.assertLess(len(report.executive(self.info()).splitlines()), 40)


class CliDemoTests(TmpDirTest):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        build(cls.tmp.name, "es", log=lambda *_: None)
        cls.base = os.path.join(cls.tmp.name, "baseline-model.json")
        cls.inc = os.path.join(cls.tmp.name, "incident-model.json")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_demo_story(self):
        b = run_engines(Model.load(self.base), ["risk"])["risk"].extra
        i = run_engines(Model.load(self.inc), ["risk"])["risk"]
        self.assertLess(b["index"], i.extra["index"])
        self.assertEqual(len(i.extra["trend"]["series"]), 2)
        self.assertGreaterEqual(i.extra["trend"]["delta"], 10)
        self.assertEqual([f.id for f in i], ["risk:worsened"])
        self.assertEqual(b["trend"]["delta"], None)
        if grid.available():
            self.assertIsNotNone(i.extra["cost"])

    def test_cli_flow(self):
        mp = self.path("m.json")
        Model.load(self.inc).save(mp)
        self.assertEqual(cli("risk", "show", "-m", mp)[0], 0)
        self.assertIn("Índice", cli("risk", "show", "-m", mp)[1])
        self.assertEqual(cli("risk", "snapshot", "--by", "ana", "--label", "hoy", "-m", mp)[0], 0)
        self.assertEqual(len(Model.load(mp).risk["snapshots"]), 3)
        code, out, _ = cli("risk", "history", "-m", mp)
        self.assertIn("hoy", out)
        for aud in ("exec", "tech"):
            o = self.path(f"{aud}.md")
            self.assertEqual(cli("risk", "report", "--audience", aud, "-o", o, "-m", mp)[0], 0)
            self.assertTrue(os.path.getsize(o) > 100)
        cfg = self.path("r.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"schema": "atalaya.risk/1", "policy": {"cost_per_mwh": 7}}, f)
        self.assertEqual(cli("risk", "import", cfg, "-m", mp)[0], 0)
        self.assertEqual(Model.load(mp).risk["policy"]["cost_per_mwh"], 7.0)

    def test_cli_rejects_bad_input(self):
        mp = self.path("m.json")
        Model.load(self.inc).save(mp)
        cfg = self.path("bad.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"schema": "atalaya.risk/1", "policy": {"cost_per_mwh": -1}}, f)
        self.assertNotEqual(cli("risk", "import", cfg, "-m", mp)[0], 0)
        self.assertNotEqual(cli("risk", "snapshot", "--by", "a b", "-m", mp)[0], 0)

    def test_worsened_only_when_index_rose(self):
        m = Model.load(self.inc)
        now = run_engines(m, ["risk"])["risk"].extra["index"]

        def with_last(idx):
            m.risk = normalize({"snapshots": [{"ts": 1.0, "index": idx, "components": {c: 1 for c in COMPONENTS}, "zones": {}, "cost": None, "label": "", "by": ""}]})
            return [f.id for f in run_engines(m, ["risk"])["risk"]]
        self.assertEqual(with_last(max(now - 30, 0)), ["risk:worsened"])
        self.assertEqual(with_last(now), [])
        self.assertEqual(with_last(min(now + 20, 100)), [])

    def test_html_report_has_risk_section(self):
        with open(os.path.join(self.tmp.name, "incident", "report.html"), encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("Riesgo OT", html)

    @unittest.skipIf(TestClient is None, "falta fastapi")
    def test_api_hides_risk_block(self):
        from atalaya.api import create_app
        client = TestClient(create_app(Model.load(self.inc)))
        self.assertNotIn("risk", client.get("/api/plant").json()["plant"])
        self.assertEqual(client.get("/api/results").json()["engines"]["risk"]["extra"]["kind"], "risk")


if __name__ == "__main__":
    unittest.main()
