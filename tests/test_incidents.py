import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from helpers import TmpDirTest  # noqa: E402

from atalaya import grid  # noqa: E402
from atalaya import incidents as inc  # noqa: E402
from atalaya.access import audit  # noqa: E402
from atalaya.cli import main  # noqa: E402
from atalaya.demo import build  # noqa: E402
from atalaya.detect.store import normalize as norm_det  # noqa: E402
from atalaya.engines import Finding, FindingList, run_engines  # noqa: E402
from atalaya.incidents import correlate, report  # noqa: E402
from atalaya.incidents.analyze import analyze  # noqa: E402
from atalaya.incidents.store import IncidentError, normalize  # noqa: E402
from atalaya.model import Model, ModelError  # noqa: E402

T0 = 1_800_000_000.0
MIN = 60.0

CFG = {"schema": "atalaya.incidents/1", "policy": {"gap_minutes": 30},
       "people": [{"id": "lead", "roles": ["analyst", "lead"]}, {"id": "ana", "roles": ["analyst"]},
                  {"id": "old", "roles": ["analyst"], "expires": T0 - 10}, {"id": "nobody", "roles": []}]}

RULES = [{"id": "scan", "title": "Escaneo", "severity": "medium", "refs": ["MITRE ATT&CK for ICS T0846 (Remote System Discovery)"]},
         {"id": "write", "title": "Escritura", "severity": "high", "refs": ["MITRE ATT&CK for ICS T0855 (Unauthorized Command Message)", "T0999"]},
         {"id": "stop", "title": "Parada", "severity": "high", "refs": ["T0816"]}]


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def alert(rule, src, dst, ts, sev="high", dur=1.0, capture="c.pcap"):
    return {"rule": rule, "severity": sev, "ts": T0 + ts, "last_ts": T0 + ts + dur, "count": 1, "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2",
            "src": src, "dst": dst, "protocol": "modbus", "port": 502, "function": "Write", "capture": capture}


def make_model(alerts, cfg=CFG):
    m = Model()
    for z, c in (("SUP", "10.0.3.0/24"), ("CTRL", "10.0.2.0/24")):
        m.upsert_zone(z, name=z, cidrs=[c])
    for aid, ip, typ, zone in (("evil", "10.0.3.99", "PC", "SUP"), ("plc1", "10.0.2.5", "PLC", "CTRL"), ("plc2", "10.0.2.6", "PLC", "CTRL"),
                               ("hmi", "10.0.3.9", "HMI", "SUP"), ("other", "10.0.3.50", "PC", "SUP")):
        m.upsert_asset(id=aid, ip=ip, type=typ, zone=zone)
    m.detections = norm_det({"rules": RULES, "alerts": alerts, "captures": ["c.pcap"], "events": len(alerts), "suppressed": {}})
    if cfg:
        inc.import_config(m, cfg, T0 - 1000)
    return m


BASIC = [alert("scan", "evil", "plc1", 0, "medium"), alert("write", "evil", "plc2", 60), alert("stop", "evil", "plc1", 120)]


class StoreTests(unittest.TestCase):
    def test_defaults_and_roundtrip(self):
        x = normalize(None)
        self.assertEqual((x["policy"]["gap_minutes"], x["people"], x["cases"], x["events"]), (30, [], [], []))
        m = make_model(BASIC)
        iid = correlate.cluster(m)[0]["id"]
        inc.take(m, iid, "ana", T0 + 500)
        again = Model(json.loads(json.dumps(m.to_dict())))
        self.assertEqual(again.incidents, m.incidents)
        self.assertNotIn("incidents", Model().to_dict())

    def test_rejects_malformed(self):
        bad = [[], "x", {"people": "x"}, {"people": [{"id": "a b"}]}, {"people": [{"id": "a", "roles": ["dios"]}]},
               {"people": [{"id": "a"}, {"id": "a"}]}, {"policy": {"gap_minutes": 0}}, {"policy": {"gap_minutes": True}},
               {"policy": {"close_high_needs_lead": 1}}, {"cases": [{"id": "x"}]},
               {"cases": [{"id": "INC-0000abcd", "status": "closed", "opened": 1}]},
               {"cases": [{"id": "INC-0000abcd", "status": "investigating", "opened": 1, "closed": {"by": "a", "ts": 1, "resolution": "true_positive"}}]},
               {"cases": [{"id": "INC-0000abcd", "status": "closed", "opened": 1, "closed": {"by": "a", "ts": 1, "resolution": "nada"}}]},
               {"events": [{"seq": 1, "ts": 1, "action": "x", "prev": "a", "hash": "b"}]}]
        for b in bad:
            with self.assertRaises(IncidentError, msg=str(b)[:80]):
                normalize(b)

    def test_model_wraps_errors(self):
        with self.assertRaises(ModelError):
            Model({"schema": "atalaya.plant/1", "incidents": {"policy": {"gap_minutes": 0}}})


class ClusterTests(unittest.TestCase):
    def test_groups_by_shared_asset_and_time(self):
        m = make_model(BASIC + [alert("write", "other", "hmi", 30 * MIN * 5)])  # lejos y sin equipos en común
        cs = correlate.cluster(m)
        self.assertEqual([len(c["alerts"]) for c in cs], [3, 1])

    def test_transitive_and_gap(self):
        a = [alert("scan", "evil", "plc1", 0), alert("write", "other", "plc1", 25 * MIN), alert("stop", "other", "hmi", 50 * MIN)]
        self.assertEqual(len(correlate.cluster(make_model(a))), 1)  # evil-plc1, plc1-other y other-hmi encadenan
        b = [alert("scan", "evil", "plc1", 0), alert("write", "evil", "plc1", 45 * MIN)]
        self.assertEqual(len(correlate.cluster(make_model(b))), 2)  # más de 30 min de pausa
        m = make_model(b)
        m.incidents["policy"]["gap_minutes"] = 60
        self.assertEqual(len(correlate.cluster(m)), 1)

    def test_same_time_without_common_asset_stays_apart(self):
        a = [alert("scan", "evil", "plc1", 0), alert("scan", "other", "hmi", 1)]
        self.assertEqual(len(correlate.cluster(make_model(a))), 2)

    def test_id_is_stable_and_ignores_unrelated_alerts(self):
        base = correlate.cluster(make_model(BASIC))[0]["id"]
        self.assertRegex(base, r"^INC-[0-9a-f]{8}$")
        more = correlate.cluster(make_model(BASIC + [alert("scan", "other", "hmi", 10 * 3600)]))
        self.assertIn(base, [c["id"] for c in more])
        self.assertEqual(base, correlate.cluster(make_model(list(reversed(BASIC))))[0]["id"])
        later = correlate.cluster(make_model(BASIC + [alert("write", "evil", "plc1", 600)]))[0]["id"]
        self.assertEqual(base, later)  # sumar alertas después no cambia el id

    def test_unknown_source_uses_ip(self):
        a = dict(alert("scan", "", "plc1", 0), src="", src_ip="9.9.9.9")
        row = correlate.build(make_model([a]))[0]
        self.assertEqual(row["actors"], ["9.9.9.9"])

    def test_no_alerts_no_incidents(self):
        self.assertEqual(correlate.cluster(make_model([])), [])


def fake_prior(m):
    cons = FindingList()
    cons.extra = {"scenarios": [{"id": "entry:evil", "unserved_mw": 4.5, "unserved_pct": 60.0, "severity": "high", "collapsed": False,
                                 "assets": ["plc1", "plc2", "hmi"]}, {"id": "direct:plc1", "unserved_mw": 1.0, "unserved_pct": 13.0, "severity": "medium",
                                                                    "collapsed": False, "assets": ["plc1"]}]}
    iso = FindingList()
    iso.extra = {"scenarios": [{"id": "contain:evil", "status": {"f1": {"status": "degraded", "reasons": []}, "f2": {"status": "lost", "reasons": []}}}]}
    seg = FindingList([Finding("seg:x", "high", "Salto de niveles", "d", assets=["evil", "plc1"]), Finding("seg:y", "high", "Otro", "d", assets=["hmi"])])
    acts = FindingList()
    acts.extra = {"suggestions": [{"flow": "evil>plc1:502", "risk": "low"}, {"flow": "other>hmi:443", "risk": "low"}]}
    return {"consequence": cons, "isolation": iso, "segmentation": seg, "actions": acts}


class BuildTests(unittest.TestCase):
    def test_enrichment(self):
        m = make_model(BASIC)
        m.physical = {"invariants": [], "alerts": [{"invariant": "p1", "severity": "high", "asset": "plc2", "start": 0, "end": 1, "samples": 5, "peak": 1.0,
                                                    "signals": [], "source": "x"}, {"invariant": "p2", "severity": "high", "asset": "hmi", "start": 0, "end": 1,
                                                                                    "samples": 5, "peak": 1.0, "signals": [], "source": "x"}],
                      "files": [], "rows": 0, "suppressed": {}, "evaluation": None}
        row = correlate.build(m, fake_prior(m))[0]
        self.assertEqual((row["severity"], row["actors"], row["targets"], row["zones"]), ("high", ["evil"], ["plc1", "plc2"], ["CTRL", "SUP"]))
        tids = [t["id"] for t in row["techniques"]]
        self.assertEqual(tids, ["T0846", "T0855", "T0816", "T0999"])  # en el orden de la cadena de ataque; lo desconocido al final
        self.assertEqual(row["techniques"][-1]["tactic"], "Other")
        self.assertEqual((row["impact"]["unserved_mw"], row["impact"]["reach"]), (4.5, ["hmi", "plc1", "plc2"]))
        self.assertEqual([p["invariant"] for p in row["physics"]], ["p1", "p2"])  # hmi entra por el alcance del atacante
        self.assertEqual([r["id"] for r in row["related"]], ["seg:x"])
        kinds = [s["kind"] for s in row["steps"]]
        self.assertEqual(kinds[:2], ["contain", "block"])
        self.assertIn("verify", kinds)
        self.assertIn("evidence", kinds)
        self.assertEqual([e["kind"] for e in row["timeline"]], ["alert"] * 3)

    def test_impact_falls_back_to_direct_and_none(self):
        m = make_model(BASIC)
        p = fake_prior(m)
        p["consequence"].extra["scenarios"] = p["consequence"].extra["scenarios"][1:]
        self.assertEqual(correlate.build(m, p)[0]["impact"]["unserved_mw"], 1.0)
        self.assertIsNone(correlate.build(m, {})[0]["impact"])

    def test_sessions_and_actions_join_the_timeline(self):
        from atalaya import access
        from atalaya import actions as ac
        m = make_model(BASIC)
        access.import_config(m, {"schema": "atalaya.access/1", "people": [{"id": "ven", "kind": "internal", "roles": ["requester", "approver"]},
                                                                          {"id": "ap2", "kind": "internal", "roles": ["approver"]}]}, T0 - 500)
        r = access.request_access(m, "ven", "plc1", "https", "Revisión de lógica del PLC", T0 - 200, 120, T0 - 300)
        access.approve(m, r["id"], "ap2", T0 - 190)
        m.remote_access["requests"][0]["required"] = 1
        m.remote_access["requests"][0]["status"] = "approved"
        tok, _ = access.issue_credential(m, r["id"], T0 - 180)
        access.start_session(m, r["id"], tok, T0 - 100, "9.9.9.9")
        ac.import_config(m, {"schema": "atalaya.actions/1", "people": [{"id": "ven", "kind": "internal", "roles": ["requester", "approver"]}]}, T0 - 90)
        row = correlate.build(m)[0]
        self.assertEqual([s["id"] for s in row["sessions"]], ["S-0001"])
        self.assertEqual(row["timeline"][0]["kind"], "session")
        self.assertIn("evaluar cortarla", [s["text"] for s in row["steps"] if s["kind"] == "revoke"][0])

    def test_actions_join_the_timeline(self):
        from atalaya import actions as ac
        m = make_model(BASIC)
        m.upsert_flow("evil", "plc1", port=502, protocol="modbus", observed=True)
        ac.import_config(m, {"schema": "atalaya.actions/1", "people": [{"id": "ven", "kind": "internal", "roles": ["requester"]}]}, T0 - 90)
        ac.propose(m, "ven", "block_flow", {"flow": "evil>plc1:502"}, "Cerrar el flujo del atacante", T0 + 100)
        ac.propose(m, "ven", "block_flow", {"flow": "evil>plc1:502"}, "Otra propuesta anterior al incidente", T0 - 5000)
        row = correlate.build(m)[0]
        self.assertEqual([a["id"] for a in row["actions"]], ["AC-0001"])  # la vieja no es de este incidente
        self.assertIn("action", [e["kind"] for e in row["timeline"]])

    def test_commands_are_shell_quoted(self):
        m = make_model([])
        m.upsert_asset(id="x;rm -rf ~", ip="10.0.3.77", type="PC", zone="SUP")
        m.detections = norm_det({"rules": RULES, "alerts": [alert("scan", "x;rm -rf ~", "plc1", 0)], "captures": [], "events": 1, "suppressed": {}})
        iso = FindingList()
        iso.extra = {"scenarios": [{"id": "contain:x;rm -rf ~", "status": {}}]}
        row = correlate.build(m, {"isolation": iso})[0]
        cmd = [s["command"] for s in row["steps"] if s["kind"] == "contain"][0]
        self.assertIn("'x;rm -rf ~'", cmd)


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.m = make_model(BASIC)
        self.iid = correlate.cluster(self.m)[0]["id"]

    def test_lifecycle_and_audit(self):
        inc.take(self.m, self.iid, "ana", T0 + 300)
        inc.note(self.m, self.iid, "ana", "Se revisó el tráfico del equipo", T0 + 400)
        inc.set_status(self.m, self.iid, "ana", "contained", T0 + 500)
        inc.close(self.m, self.iid, "lead", "true_positive", "Se bloqueó y se revisaron los PLC", T0 + 600)
        case = self.m.incidents["cases"][0]
        self.assertEqual((case["status"], case["closed"]["resolution"], len(case["notes"])), ("closed", "true_positive", 1))
        inc.reopen(self.m, self.iid, "ana", "volvió a aparecer el equipo", T0 + 700)
        self.assertEqual((self.m.incidents["cases"][0]["status"], self.m.incidents["cases"][0]["closed"]), ("investigating", None))
        self.assertEqual([e["action"] for e in self.m.incidents["events"]],
                         ["config_imported", "taken", "noted", "status", "closed", "reopened"])
        self.assertEqual(audit.verify(self.m.incidents["events"]), [])

    def test_rules(self):
        with self.assertRaises(IncidentError):
            inc.take(self.m, "INC-deadbeef", "ana", T0)  # no existe
        for who in ("nadie", "nobody", "old"):
            with self.assertRaises(IncidentError, msg=who):
                inc.take(self.m, self.iid, who, T0)
        with self.assertRaises(IncidentError):
            inc.note(self.m, self.iid, "ana", "sin tomar todavía el caso", T0)
        inc.take(self.m, self.iid, "ana", T0, assignee="lead")
        self.assertEqual(self.m.incidents["cases"][0]["assignee"], "lead")
        with self.assertRaises(IncidentError):
            inc.take(self.m, self.iid, "ana", T0, assignee="nobody")
        with self.assertRaises(IncidentError):
            inc.note(self.m, self.iid, "ana", "corta", T0)
        with self.assertRaises(IncidentError):
            inc.set_status(self.m, self.iid, "ana", "closed", T0)
        with self.assertRaises(IncidentError):
            inc.reopen(self.m, self.iid, "ana", "no estaba cerrado", T0)

    def test_closing_high_needs_a_lead(self):
        inc.take(self.m, self.iid, "ana", T0)
        with self.assertRaises(IncidentError) as cm:
            inc.close(self.m, self.iid, "ana", "false_positive", "Era una prueba autorizada", T0 + 1)
        self.assertIn("responsable", str(cm.exception))
        with self.assertRaises(IncidentError):
            inc.close(self.m, self.iid, "lead", "no-vale", "Era una prueba autorizada", T0 + 1)
        with self.assertRaises(IncidentError):
            inc.close(self.m, self.iid, "lead", "false_positive", "corto", T0 + 1)
        self.m.incidents["policy"]["close_high_needs_lead"] = False
        inc.close(self.m, self.iid, "ana", "false_positive", "Era una prueba autorizada", T0 + 2)
        with self.assertRaises(IncidentError):
            inc.take(self.m, self.iid, "ana", T0 + 3)  # cerrado: hay que reabrir
        with self.assertRaises(IncidentError):
            inc.close(self.m, self.iid, "ana", "false_positive", "Otra vez cerrado", T0 + 4)

    def test_config_keeps_history(self):
        inc.take(self.m, self.iid, "ana", T0)
        with self.assertRaises(IncidentError):
            inc.import_config(self.m, {"schema": "otro"}, T0)
        with self.assertRaises(IncidentError):
            inc.import_config(self.m, dict(CFG, people=[{"id": "x y"}]), T0)
        inc.import_config(self.m, CFG, T0 + 1)
        self.assertEqual((len(self.m.incidents["cases"]), len(self.m.incidents["people"])), (1, 4))


def run(m):
    out = run_engines(m, ["incidents"])["incidents"]
    return out


class EngineTests(unittest.TestCase):
    def test_empty_does_nothing(self):
        out = run_engines(Model(), ["incidents"])["incidents"]
        self.assertEqual((len(out), getattr(out, "extra", None)), (0, None))

    def test_one_finding_per_incident_and_states(self):
        m = make_model(BASIC + [alert("scan", "other", "hmi", 10 * 3600, "medium")])
        out = run(m)
        self.assertEqual(sorted(f.severity for f in out), ["high", "medium"])
        self.assertEqual(out.extra["summary"]["new"], 2)
        iid = [r["id"] for r in out.extra["incidents"] if r["severity"] == "high"][0]
        inc.take(m, iid, "ana", T0 + 20000)
        inc.close(m, iid, "lead", "true_positive", "Se trató y se cerró el caso", T0 + 40000)
        out = run(m)
        self.assertEqual(sorted(f.severity for f in out if f.id.startswith("inc:INC")), ["info", "medium"])  # lo cerrado ya no suma
        row = [r for r in out.extra["incidents"] if r["id"] == iid][0]
        self.assertEqual((row["state"], row["closed"]["resolution"]), ("closed", "true_positive"))
        self.assertGreater(row["close_minutes"], row["ack_minutes"])

    def test_activity_after_closing_reopens(self):
        m = make_model(BASIC)
        iid = correlate.cluster(m)[0]["id"]
        inc.take(m, iid, "ana", T0 + 300)
        inc.close(m, iid, "lead", "false_positive", "Se creyó una prueba autorizada", T0 + 400)
        m.detections = norm_det({"rules": RULES, "alerts": BASIC + [alert("write", "evil", "plc1", 900)], "captures": [], "events": 4, "suppressed": {}})
        out = run(m)
        self.assertEqual(out.extra["incidents"][0]["state"], "reopened")
        self.assertIn(f"inc:reopened:{iid}", {f.id for f in out})

    def test_tampering_and_role_and_orphans(self):
        m = make_model(BASIC)
        iid = correlate.cluster(m)[0]["id"]
        inc.take(m, iid, "ana", T0 + 300)
        m.incidents["events"][1]["actor"] = "otro"
        self.assertIn("inc:audit-chain", {f.id for f in run(m)})
        m = make_model(BASIC)
        inc.take(m, iid, "ana", T0 + 300)
        m.incidents["cases"][0].update(status="closed", closed={"by": "ana", "ts": T0 + 400, "text": "x" * 9, "resolution": "true_positive"})
        self.assertIn(f"inc:close-role:{iid}", {f.id for f in run(m)})
        m.incidents["cases"].append({"id": "INC-00000000", "status": "investigating", "assignee": "fantasma", "opened": T0, "notes": [], "closed": None})
        ids = {f.id for f in run(m)}
        self.assertIn("inc:orphans", ids)

    def test_unknown_assignee(self):
        m = make_model(BASIC)
        iid = correlate.cluster(m)[0]["id"]
        inc.take(m, iid, "ana", T0 + 300)
        m.incidents["cases"][0]["assignee"] = "fantasma"
        self.assertIn(f"inc:assignee:{iid}", {f.id for f in run(m)})

    def test_payload_has_no_internal_records(self):
        m = make_model(BASIC)
        inc.take(m, correlate.cluster(m)[0]["id"], "ana", T0 + 300)
        raw = json.dumps(run(m).extra)
        for k in ('"prev"', '"cases"', '"seq"'):
            self.assertNotIn(k, raw)

    def test_analyze_is_pure(self):
        m = make_model(BASIC)
        before = copy.deepcopy(m.to_dict())
        analyze(m, {})
        self.assertEqual(m.to_dict(), before)


class ReportTests(unittest.TestCase):
    def test_markdown_is_escaped(self):
        m = make_model(BASIC)
        iid = correlate.cluster(m)[0]["id"]
        inc.take(m, iid, "ana", T0 + 300)
        inc.note(m, iid, "ana", "<script>alert(1)</script> | tabla | [x](http://malo)", T0 + 400)
        row = run(m).extra["incidents"][0]
        md = report.render(row, "Planta <b>x</b>")
        self.assertNotIn("<script>", md)
        self.assertNotIn("<b>", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertIn("Línea de tiempo", md)
        self.assertIn("T0846", md)


class CliTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.mp = self.path("m.json")
        make_model(BASIC, cfg=None).save(self.mp)
        self.cfg = self.path("cfg.json")
        with open(self.cfg, "w", encoding="utf-8") as f:
            json.dump(CFG, f)
        self.run_cli("import", self.cfg)
        self.iid = correlate.cluster(Model.load(self.mp))[0]["id"]

    def run_cli(self, *a):
        return cli("incidents", *a, "-m", self.mp)

    def test_full_flow(self):
        code, out, _ = self.run_cli("list")
        self.assertEqual(code, 0)
        self.assertIn(self.iid, out)
        self.assertEqual(self.run_cli("take", self.iid, "--by", "ana")[0], 0)
        self.assertEqual(self.run_cli("note", self.iid, "--by", "ana", "--text", "Se revisó el tráfico")[0], 0)
        self.assertEqual(self.run_cli("status", self.iid, "--by", "ana", "--state", "contained")[0], 0)
        self.assertEqual(self.run_cli("close", self.iid, "--by", "ana", "--resolution", "true_positive", "--text", "Se cerró el caso")[0], 2)  # alta: falta el responsable
        self.assertEqual(self.run_cli("close", self.iid, "--by", "lead", "--resolution", "true_positive", "--text", "Se cerró el caso")[0], 0)
        self.assertEqual(self.run_cli("verify")[0], 0)
        out_md = self.path("f.md")
        self.assertEqual(self.run_cli("report", self.iid, "-o", out_md)[0], 0)
        self.assertIn("## Cierre", read(out_md))
        code, out, _ = self.run_cli("show", self.iid)
        self.assertEqual(code, 0)
        self.assertIn("Línea de tiempo", out)
        self.assertEqual(self.run_cli("reopen", self.iid, "--by", "ana", "--reason", "Volvió a aparecer")[0], 0)
        self.assertEqual(cli("run", "-m", self.mp, "-o", self.path("o"), "-e", "incidents", "--fail-on", "none")[0], 0)

    def test_errors_are_clean(self):
        for args in (("take", "INC-deadbeef", "--by", "ana"), ("take", self.iid, "--by", "nadie"), ("show", "INC-deadbeef"),
                     ("note", self.iid, "--by", "ana", "--text", "sin tomar aún el caso"), ("import", self.path("no.json"))):
            code, _o, err = self.run_cli(*args)
            self.assertEqual(code, 2, args)
            self.assertTrue(err.startswith("error:"), args)

    def test_verify_fails_on_tampering(self):
        self.run_cli("take", self.iid, "--by", "ana")
        data = json.loads(read(self.mp))
        data["incidents"]["events"][1]["detail"] = "otra cosa"
        with open(self.mp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        code, out, _ = self.run_cli("verify")
        self.assertEqual(code, 1)
        self.assertIn("PROBLEMA", out)


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        build(cls.tmp.name, "es", log=lambda *_: None)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def extra(self, name):
        return json.loads(read(os.path.join(self.tmp.name, name, "results.json")))["engines"]["incidents"]

    def test_baseline_has_none(self):
        b = self.extra("baseline")
        self.assertEqual(b["findings"], [])
        self.assertEqual(b["extra"]["incidents"], [])

    def test_incident_story(self):
        i = self.extra("incident")["extra"]
        self.assertEqual(i["summary"]["incidents"], 2)
        states = {r["state"] for r in i["incidents"]}
        self.assertEqual(states, {"new", "investigating"})
        main_inc = [r for r in i["incidents"] if "h-10-10-1-99" in r["actors"]][0]
        self.assertEqual([t["tactic"] for t in main_inc["techniques"]][0], "Discovery")
        self.assertTrue(main_inc["sessions"] and main_inc["actions"] and main_inc["steps"])
        if grid.available():  # el daño posible y el vínculo con la señal física salen de la simulación con pandapower
            self.assertGreater(main_inc["impact"]["unserved_mw"], 0)
            self.assertTrue(main_inc["physics"])
        else:
            self.assertIsNone(main_inc["impact"])
        self.assertTrue(i["audit"]["ok"])

    def test_report_and_files(self):
        html = read(os.path.join(self.tmp.name, "incident", "report.html"))
        self.assertIn("Incidentes", html)
        self.assertTrue(os.path.exists(os.path.join(self.tmp.name, "incidents.json")))


try:
    from fastapi.testclient import TestClient  # noqa: F401
    HAVE_API = True
except ImportError:
    HAVE_API = False


@unittest.skipUnless(HAVE_API, "faltan fastapi o httpx2")
class ApiTests(unittest.TestCase):
    def test_plant_does_not_expose_incidents(self):
        from atalaya.api import create_app
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        build(tmp.name, "es", log=lambda *_: None)
        client = TestClient(create_app(Model.load(os.path.join(tmp.name, "incident-model.json"))))
        self.assertNotIn("incidents", client.get("/api/plant").json()["plant"])
        self.assertEqual(client.get("/api/results").json()["engines"]["incidents"]["extra"]["kind"], "incidents")


if __name__ == "__main__":
    unittest.main()
