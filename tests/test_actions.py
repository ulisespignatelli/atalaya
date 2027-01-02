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

from atalaya import actions as ac  # noqa: E402
from atalaya import functions as fn  # noqa: E402
from atalaya.access import audit  # noqa: E402
from atalaya.actions import simulate as sim  # noqa: E402
from atalaya.actions.store import ActionError, normalize  # noqa: E402
from atalaya.cli import main  # noqa: E402
from atalaya.demo import build  # noqa: E402
from atalaya.engines import run_engines  # noqa: E402
from atalaya.model import Model, ModelError  # noqa: E402

T0 = 1_800_000_000.0
H = 3600.0

CFG = {"schema": "atalaya.actions/1",
       "policy": {"critical_approvals": 2, "critical_zones": ["CTRL"], "expire_minutes": 60, "max_per_hour": 2,
                  "autonomy": {"default": "approve", "zones": {"EMP": "automatic", "SUP": "recommend", "OBS": "observe"}}},
       "people": [
           {"id": "boss", "name": "Jefa", "kind": "internal", "roles": ["approver", "requester"]},
           {"id": "boss2", "name": "Jefe 2", "kind": "internal", "roles": ["approver"]},
           {"id": "eng", "name": "Ingeniería", "kind": "internal", "roles": ["requester"]},
           {"id": "ven", "name": "Proveedor", "kind": "third_party", "roles": ["requester", "approver"]},
           {"id": "old", "name": "Vencido", "kind": "internal", "roles": ["requester"], "expires": T0 - 10}]}


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def make_model(cfg=CFG, functions=True):
    m = Model()
    for z, cidr in (("EMP", "10.0.0.0/24"), ("DMZ", "10.0.1.0/24"), ("CTRL", "10.0.2.0/24"), ("SUP", "10.0.3.0/24"), ("OBS", "10.0.4.0/24")):
        m.upsert_zone(z, name=z, cidrs=[cidr])
    for aid, ip, typ, zone in (("erp", "10.0.0.5", "Servidor", "EMP"), ("gw", "10.0.1.5", "Pasarela de protocolo", "DMZ"),
                               ("plc", "10.0.2.5", "PLC", "CTRL"), ("hmi", "10.0.3.9", "HMI", "SUP"), ("cam", "10.0.4.9", "Cámara", "OBS")):
        m.upsert_asset(id=aid, ip=ip, type=typ, zone=zone)
    m.upsert_flow("erp", "hmi", port=443, protocol="https", observed=True)     # IT a planta: sin función que dependa
    m.upsert_flow("hmi", "plc", port=502, protocol="modbus", observed=True)    # lo usa la función "control"
    m.upsert_flow("gw", "plc", port=502, protocol="modbus", observed=True)
    if functions:
        m.functions = {r["id"]: r for r in fn.load_records([
            {"id": "control", "name": "Control", "criticality": "high", "requires": {"assets": ["plc"], "flows": ["hmi>plc:502"]}},
            {"id": "reportes", "name": "Reportes", "criticality": "low", "requires": {"assets": ["erp"], "flows": ["erp>hmi:443"]},
             "manual_fallback": True}])}
    if cfg:
        ac.import_config(m, cfg, T0 - 1000)
    return m


def full_cycle(m, flow="gw>plc:502", now=T0):
    a = ac.propose(m, "eng", "block_flow", {"flow": flow}, "Cerrar el flujo de la pasarela", now)
    ac.approve(m, a["id"], "boss", now + 10)
    ac.approve(m, a["id"], "boss2", now + 20)
    return a


class StoreTests(unittest.TestCase):
    def test_defaults_and_roundtrip(self):
        a = normalize(None)
        self.assertEqual((a["policy"]["mode"], a["policy"]["frozen"], a["people"], a["actions"], a["events"]), ("lab", False, [], [], []))
        m = make_model()
        full_cycle(m)
        again = Model(json.loads(json.dumps(m.to_dict())))
        self.assertEqual(again.actions, m.actions)
        self.assertNotIn("actions", Model().to_dict())

    def test_rejects_malformed(self):
        bad = [[], "x", {"people": "x"}, {"people": [{"id": "a b"}]}, {"actions": "x"}, {"actions": [{"id": "1"}]},
               {"policy": {"mode": "production"}}, {"policy": {"autonomy": {"default": "god"}}},
               {"policy": {"autonomy": {"zones": {"A": "x"}}}}, {"policy": {"autonomy": []}}, {"policy": {"max_per_hour": 0}},
               {"policy": {"max_per_hour": True}}, {"policy": {"critical_approvals": 1, "min_approvals": 3}},
               {"policy": {"frozen": "si"}}, {"policy": {"expire_minutes": 0}},
               {"events": [{"seq": 1, "ts": 1, "action": "x", "prev": "a", "hash": "b"}]}]
        for b in bad:
            with self.assertRaises(ActionError, msg=str(b)[:80]):
                normalize(b)

    def test_duplicate_ids_and_caps(self):
        m = make_model()
        full_cycle(m)
        d = copy.deepcopy(m.actions)
        d["actions"].append(copy.deepcopy(d["actions"][0]))
        with self.assertRaises(ActionError):
            normalize(d)
        with self.assertRaises(ActionError):
            normalize({"people": [{"id": f"p{i}"} for i in range(501)]})

    def test_model_wraps_errors(self):
        with self.assertRaises(ModelError):
            Model({"schema": "atalaya.plant/1", "actions": {"policy": {"mode": "production"}}})


class SimulationTests(unittest.TestCase):
    def test_cost_is_measured_on_functions(self):
        m = make_model()
        self.assertEqual(sim.simulate(m, "block_flow", {"flow": "erp>hmi:443"})["degraded"], ["reportes"])
        r = sim.simulate(m, "block_flow", {"flow": "hmi>plc:502"})
        self.assertEqual((r["risk"], r["lost"]), ("high", ["control"]))
        self.assertEqual(sim.simulate(m, "block_flow", {"flow": "gw>plc:502"})["risk"], "low")

    def test_isolation_scenarios(self):
        m = make_model()
        r = sim.simulate(m, "isolate", {"zones": ["EMP"], "assets": [], "outside": False})
        self.assertEqual((r["risk"], r["degraded"]), ("low", ["reportes"]))
        self.assertEqual(sim.simulate(m, "isolate", {"zones": ["CTRL"], "assets": [], "outside": False})["risk"], "high")

    def test_unmeasurable_is_unknown(self):
        m = make_model(functions=False)
        r = sim.simulate(m, "block_flow", {"flow": "gw>plc:502"})
        self.assertEqual((r["risk"], r["measured"]), ("unknown", False))

    def test_unknown_targets_are_errors(self):
        m = make_model()
        for typ, params in (("block_flow", {"flow": "a>b:1"}), ("isolate", {"zones": ["NOPE"], "assets": [], "outside": False}),
                            ("isolate", {"zones": [], "assets": [], "outside": False}), ("revoke_access", {"request": "AR-9"})):
            with self.assertRaises(ActionError, msg=typ):
                sim.simulate(m, typ, params)

    def test_worse(self):
        a = {"risk": "low", "lost": [], "cut_flows": ["x"]}
        self.assertFalse(sim.worse(a, a))
        self.assertTrue(sim.worse(dict(a, risk="medium"), a))
        self.assertTrue(sim.worse(dict(a, lost=["f"]), a))
        self.assertTrue(sim.worse(dict(a, cut_flows=["x", "y"]), a))
        self.assertFalse(sim.worse(dict(a, cut_flows=[]), a))


class LifecycleTests(unittest.TestCase):
    def test_critical_action_full_cycle_and_audit(self):
        m = make_model()
        a = full_cycle(m)
        self.assertEqual((a["status"], a["critical"], a["required"], a["level"]), ("approved", True, 2, "approve"))
        ac.execute(m, a["id"], "boss", T0 + 30)
        self.assertEqual(m.actions["actions"][0]["executed"]["change"], ["gw>plc:502"])
        self.assertEqual(ac.applied(m.actions)[0]["id"], a["id"])
        ac.rollback(m, a["id"], "boss2", "termina la prueba de laboratorio", T0 + 60)
        self.assertEqual(m.actions["actions"][0]["status"], "rolled_back")
        self.assertEqual(ac.applied(m.actions), [])
        self.assertEqual([e["action"] for e in m.actions["events"]],
                         ["config_imported", "proposed", "approved", "approved", "executed", "rolled_back"])
        self.assertEqual(audit.verify(m.actions["events"]), [])

    def test_propose_rules(self):
        m = make_model()
        ok = dict(proposer="eng", typ="block_flow", params={"flow": "gw>plc:502"}, reason="Cerrar el flujo de la pasarela", now=T0)
        for change, why in ((dict(proposer="nadie"), "desconocido"), (dict(proposer="boss2"), "sin rol"), (dict(proposer="ven"), "externo"),
                            (dict(proposer="old"), "cuenta vencida"), (dict(typ="hackear"), "tipo"), (dict(reason="corto"), "motivo"),
                            (dict(params={"flow": "no>existe:1"}), "flujo")):
            with self.assertRaises(ActionError, msg=why):
                ac.propose(m, **dict(ok, **change))
        self.assertEqual(m.actions["actions"], [])
        ac.propose(m, **ok)

    def test_params_are_validated(self):
        m = make_model()
        for params in ({"flow": 5}, {}, {"flow": "x" * 500}):
            with self.assertRaises(ActionError):
                ac.propose(m, "eng", "block_flow", params, "Cerrar el flujo de la pasarela", T0)

    def test_autonomy_levels(self):
        m = make_model()
        # observar: no se admiten propuestas; recomendar: queda como recomendación; automático: se ejecuta sola
        with self.assertRaises(ActionError):
            ac.propose(m, "eng", "isolate", {"zones": ["OBS"]}, "Aislar la zona de observación", T0)
        a = ac.propose(m, "eng", "isolate", {"zones": ["SUP"]}, "Aislar la planta de supervisión", T0)
        self.assertEqual(a["status"], "recommended")
        with self.assertRaises(ActionError):
            ac.approve(m, a["id"], "boss", T0)
        with self.assertRaises(ActionError):
            ac.execute(m, a["id"], "boss", T0)
        b = ac.propose(m, "eng", "isolate", {"zones": ["EMP"]}, "Aislar la red corporativa", T0 + 1)
        self.assertEqual((b["status"], b["executed"]["by"], b["executed"]["mode"]), ("executed", "auto", "lab"))

    def test_most_restrictive_zone_wins(self):
        pol = make_model().actions["policy"]
        self.assertEqual(ac.level_for(pol, ["EMP"]), "automatic")
        self.assertEqual(ac.level_for(pol, ["EMP", "SUP"]), "recommend")
        self.assertEqual(ac.level_for(pol, ["EMP", "OBS"]), "observe")
        self.assertEqual(ac.level_for(pol, []), "approve")

    def test_automatic_never_runs_risky_or_critical_or_unmeasured(self):
        m = make_model()
        m.actions["policy"]["autonomy"]["zones"].update({"CTRL": "automatic", "SUP": "automatic"})
        a = ac.propose(m, "eng", "block_flow", {"flow": "hmi>plc:502"}, "Cortar el control del PLC", T0)  # riesgo alto
        self.assertEqual(a["status"], "pending")
        b = ac.propose(m, "eng", "block_flow", {"flow": "gw>plc:502"}, "Cerrar el flujo de la pasarela", T0 + 1)  # crítica por zona
        self.assertEqual(b["status"], "pending")
        m2 = make_model(functions=False)
        m2.actions["policy"]["autonomy"]["zones"]["EMP"] = "automatic"
        c = ac.propose(m2, "eng", "isolate", {"zones": ["EMP"]}, "Aislar la red corporativa", T0)  # sin medir: desconocido
        self.assertEqual((c["status"], c["critical"]), ("pending", True))

    def test_approval_rules(self):
        m = make_model()
        a = ac.propose(m, "boss", "block_flow", {"flow": "gw>plc:502"}, "Cerrar el flujo de la pasarela", T0)
        for who, why in (("boss", "autoaprobación"), ("eng", "sin rol"), ("ven", "externo"), ("nadie", "desconocido")):
            with self.assertRaises(ActionError, msg=why):
                ac.approve(m, a["id"], who, T0 + 1)
        ac.approve(m, a["id"], "boss2", T0 + 1)
        with self.assertRaises(ActionError):
            ac.approve(m, a["id"], "boss2", T0 + 2)  # no cuenta dos veces
        self.assertEqual(m.actions["actions"][0]["status"], "pending")  # falta una
        with self.assertRaises(ActionError):
            ac.execute(m, a["id"], "boss", T0 + 3)  # con una sola aprobación no se ejecuta

    def test_reject_and_expiry(self):
        m = make_model()
        a = ac.propose(m, "eng", "block_flow", {"flow": "gw>plc:502"}, "Cerrar el flujo de la pasarela", T0)
        ac.reject(m, a["id"], "boss", "no hoy", T0 + 1)
        self.assertEqual(m.actions["actions"][0]["status"], "rejected")
        with self.assertRaises(ActionError):
            ac.approve(m, a["id"], "boss2", T0 + 2)
        b = full_cycle(m, now=T0 + 10)
        with self.assertRaises(ActionError):
            ac.execute(m, b["id"], "boss", T0 + 10 + 2 * H)  # venció
        self.assertEqual(m.actions["actions"][-1]["status"], "expired")
        c = ac.propose(m, "eng", "block_flow", {"flow": "gw>plc:502"}, "Cerrar el flujo de la pasarela", T0 + 3 * H)
        self.assertEqual(ac.sweep(m, T0 + 6 * H), 1)
        self.assertEqual(m.actions["actions"][-1]["status"], "expired")
        self.assertEqual(c["id"], m.actions["actions"][-1]["id"])

    def test_stale_simulation_blocks_execution(self):
        m = make_model()
        a = full_cycle(m)
        m.functions["control"]["requires"]["flows"].append("gw>plc:502")  # ahora ese flujo sí importa
        with self.assertRaises(ActionError) as cm:
            ac.execute(m, a["id"], "boss", T0 + 30)
        self.assertIn("empeoró", str(cm.exception))
        self.assertEqual(m.actions["actions"][0]["status"], "expired")
        self.assertIn("stale_simulation", [e["action"] for e in m.actions["events"]])

    def test_rate_limit_and_freeze(self):
        m = make_model()
        m.actions["policy"]["expire_minutes"] = 180  # que la ventana alcance para esperar a que pase la hora
        ids = [full_cycle(m, flow=f, now=T0 + i)["id"] for i, f in enumerate(("gw>plc:502",) * 3)]
        ac.execute(m, ids[0], "boss", T0 + 100)
        ac.execute(m, ids[1], "boss", T0 + 110)
        with self.assertRaises(ActionError) as cm:
            ac.execute(m, ids[2], "boss", T0 + 120)
        self.assertIn("tope", str(cm.exception))
        ac.execute(m, ids[2], "boss", T0 + 100 + H + 1)  # pasó la hora
        ac.freeze(m, "boss", "incidente en curso", T0 + 2 * H)
        d = full_cycle(m, now=T0 + 2 * H + 5)
        with self.assertRaises(ActionError):
            ac.execute(m, d["id"], "boss", T0 + 2 * H + 40)
        with self.assertRaises(ActionError):
            ac.freeze(m, "eng", "sin permiso", T0 + 2 * H + 41)
        ac.thaw(m, "boss2", "se normalizó", T0 + 2 * H + 50)
        ac.execute(m, d["id"], "boss", T0 + 2 * H + 60)

    def test_frozen_blocks_automatic(self):
        m = make_model()
        ac.freeze(m, "boss", "prueba", T0)
        a = ac.propose(m, "eng", "isolate", {"zones": ["EMP"]}, "Aislar la red corporativa", T0 + 1)
        self.assertEqual(a["status"], "pending")
        self.assertIn("auto_blocked", [e["action"] for e in m.actions["events"]])

    def test_rollback_rules(self):
        m = make_model()
        a = full_cycle(m)
        with self.assertRaises(ActionError):
            ac.rollback(m, a["id"], "boss", "todavía no se ejecutó", T0 + 30)
        ac.execute(m, a["id"], "boss", T0 + 30)
        with self.assertRaises(ActionError):
            ac.rollback(m, a["id"], "eng", "sin permiso para esto", T0 + 40)
        with self.assertRaises(ActionError):
            ac.rollback(m, a["id"], "boss", "corto", T0 + 40)
        ac.rollback(m, a["id"], "boss", "motivo suficiente", T0 + 40)
        with self.assertRaises(ActionError):
            ac.rollback(m, a["id"], "boss", "otra vez el mismo", T0 + 50)

    def test_mark_done(self):
        m = make_model()
        a = ac.propose(m, "eng", "isolate", {"zones": ["SUP"]}, "Aislar la planta de supervisión", T0)
        with self.assertRaises(ActionError):
            ac.mark_done(m, a["id"], "ven", "no es interno", T0 + 1)
        ac.mark_done(m, a["id"], "boss", "hecho a mano en el firewall", T0 + 2)
        self.assertEqual(m.actions["actions"][0]["status"], "done_manual")
        with self.assertRaises(ActionError):
            ac.mark_done(m, a["id"], "boss", "otra vez", T0 + 3)

    def test_production_mode_cannot_be_set_or_used(self):
        m = make_model()
        a = full_cycle(m)
        m.actions["policy"]["mode"] = "production"  # alguien editó el archivo
        with self.assertRaises(ActionError):
            ac.execute(m, a["id"], "boss", T0 + 30)
        with self.assertRaises(ModelError):
            Model(json.loads(json.dumps(m.to_dict())))

    def test_config_import_keeps_history(self):
        m = make_model()
        full_cycle(m)
        with self.assertRaises(ActionError):
            ac.import_config(m, {"schema": "otro"}, T0)
        with self.assertRaises(ActionError):
            ac.import_config(m, dict(CFG, people=[{"id": "x y"}]), T0)
        ac.import_config(m, CFG, T0 + 99)
        self.assertEqual(len(m.actions["actions"]), 1)
        self.assertEqual(len(m.actions["people"]), 5)

    def test_revoke_access_action_cuts_the_session(self):
        from atalaya import access
        m = make_model()
        access.import_config(m, {"schema": "atalaya.access/1", "policy": {"critical_approvals": 2}, "people": [
            {"id": "boss", "kind": "internal", "roles": ["approver", "requester"]},
            {"id": "boss2", "kind": "internal", "roles": ["approver"]}]}, T0 - 500)
        r = access.request_access(m, "boss", "plc", "https", "Revisión de lógica del PLC", T0 - 100, 120, T0 - 200)
        access.approve(m, r["id"], "boss2", T0 - 90)
        m.remote_access["requests"][0]["required"] = 1
        m.remote_access["requests"][0]["status"] = "approved"
        token, _ = access.issue_credential(m, r["id"], T0 - 50)
        access.start_session(m, r["id"], token, T0 - 40, "10.0.1.7")
        a = ac.propose(m, "eng", "revoke_access", {"request": r["id"]}, "Hay alertas durante la sesión", T0)
        self.assertEqual((a["sim"]["risk"], a["zones"]), ("low", ["CTRL"]))
        ac.approve(m, a["id"], "boss", T0 + 1)
        ac.approve(m, a["id"], "boss2", T0 + 2)
        ac.execute(m, a["id"], "boss", T0 + 3)
        self.assertEqual((m.remote_access["requests"][0]["status"], m.remote_access["sessions"][0]["status"]), ("revoked", "revoked"))
        with self.assertRaises(ActionError):
            ac.rollback(m, a["id"], "boss", "no se puede deshacer", T0 + 4)
        with self.assertRaises(ActionError):
            ac.propose(m, "eng", "revoke_access", {"request": r["id"]}, "Ya estaba revocada", T0 + 5)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.m = make_model()
        a = full_cycle(self.m)
        ac.execute(self.m, a["id"], "boss", T0 + 30)
        self.ev = self.m.actions["events"]

    def test_chain_detects_tampering(self):
        self.assertEqual(audit.verify(self.ev), [])
        e = copy.deepcopy(self.ev)
        e[2]["actor"] = "otro"
        self.assertTrue(audit.verify(e))
        e = copy.deepcopy(self.ev)
        del e[2]
        self.assertTrue(audit.verify(e))

    def test_events_cap(self):
        a = make_model().actions
        a["events"] = []
        for i in range(audit.MAX_EVENTS):
            audit.append(a, T0 + i, "x", "a")
        m = make_model()
        m.actions["events"] = a["events"]
        with self.assertRaises(ActionError):
            ac.freeze(m, "boss", "tope", T0)


def findings(m, prefix=""):
    out = run_engines(m, ["actions"])["actions"]
    return [f for f in out if f.id.startswith(prefix)], out


class EngineTests(unittest.TestCase):
    def test_empty_does_nothing(self):
        out = run_engines(Model(), ["actions"])["actions"]
        self.assertEqual((len(out), getattr(out, "extra", None)), (0, None))

    def test_clean_history(self):
        m = make_model()
        a = full_cycle(m)
        ac.execute(m, a["id"], "boss", T0 + 30)
        ac.propose(m, "eng", "isolate", {"zones": ["EMP"]}, "Aislar la red corporativa", T0 + 40)
        f, out = findings(m)
        self.assertEqual(f, [])
        self.assertEqual((out.extra["summary"]["executed"], out.extra["audit"]["ok"]), (2, True))

    def test_tampered_audit(self):
        m = make_model()
        full_cycle(m)
        m.actions["events"][1]["actor"] = "otro"
        self.assertEqual([x.severity for x in findings(m, "act:audit-chain")[0]], ["high"])

    def edit_executed(self, **changes):
        m = make_model()
        a = full_cycle(m)
        ac.execute(m, a["id"], "boss", T0 + 30)
        act = m.actions["actions"][0]
        for k, v in changes.items():
            if k == "approvals":
                act["approvals"] = v
            elif k == "executed":
                act["executed"].update(v)
            else:
                act[k] = v
        return m, a["id"]

    def ids(self, m):
        return {f.id for f in findings(m)[0]}

    def test_missing_approvals_and_lowered_requirement(self):
        m, aid = self.edit_executed(approvals=[{"by": "boss", "ts": T0}], required=1)
        ids = self.ids(m)
        self.assertIn(f"act:required:{aid}", ids)
        self.assertIn(f"act:approvals:{aid}", ids)

    def test_self_approval_and_unauthorized_approver(self):
        m, aid = self.edit_executed(approvals=[{"by": "eng", "ts": T0}, {"by": "ven", "ts": T0}])
        ids = self.ids(m)
        self.assertIn(f"act:self:{aid}", ids)
        self.assertIn(f"act:approver:{aid}:ven", ids)

    def test_critical_flag_lowered(self):
        m, aid = self.edit_executed(critical=False)
        self.assertIn(f"act:critical:{aid}", self.ids(m))

    def test_production_mode_unknown_executor_and_late(self):
        m, aid = self.edit_executed(executed={"mode": "production", "by": "fantasma", "ts": T0 + 99 * H})
        ids = self.ids(m)
        self.assertTrue({f"act:mode:{aid}", f"act:executor:{aid}", f"act:late:{aid}"} <= ids)

    def test_auto_that_should_not_have_run(self):
        m, aid = self.edit_executed(executed={"by": "auto"})
        self.assertIn(f"act:auto:{aid}", self.ids(m))

    def test_recommend_level_executed(self):
        m, aid = self.edit_executed(level="recommend")
        self.assertIn(f"act:level:{aid}", self.ids(m))

    def test_unknown_proposer(self):
        m, aid = self.edit_executed(proposer="fantasma")
        self.assertIn(f"act:proposer:{aid}", self.ids(m))

    def test_rate_above_policy(self):
        m = make_model()
        for i in range(3):
            full_cycle(m, now=T0 + i)
            act = m.actions["actions"][-1]
            act["status"] = "executed"
            act["executed"] = {"by": "boss", "ts": T0 + 100 + i, "mode": "lab", "change": []}
        self.assertIn("act:rate", self.ids(m))

    def test_suggestions_from_segmentation(self):
        m = make_model()
        m.add_conduit("EMP", "SUP", port=443, protocol="https")
        m.add_conduit("SUP", "CTRL", port=502, protocol="modbus")
        m.upsert_asset(id="ext", ip="8.8.8.8", type="Servidor")
        m.upsert_flow("ext", "gw", port=502, protocol="modbus", observed=True)
        ac.import_config(m, CFG, T0)
        prior = run_engines(m, ["segmentation"])
        problems, extra = __import__("atalaya.actions.analyze", fromlist=["analyze"]).analyze(m, prior)
        keys = [g["flow"] for g in extra["suggestions"]]
        self.assertIn("ext>gw:502", keys)
        self.assertTrue(all(g["risk"] in ("low", "medium", "high", "unknown") for g in extra["suggestions"]))
        ac.propose(m, "eng", "block_flow", {"flow": "ext>gw:502"}, "Cortar el tráfico desde una IP pública", T0 + 1)
        _p, extra2 = __import__("atalaya.actions.analyze", fromlist=["analyze"]).analyze(m, prior)
        self.assertNotIn("ext>gw:502", [g["flow"] for g in extra2["suggestions"]])

    def test_payload_has_no_internal_records(self):
        m = make_model()
        full_cycle(m)
        _f, out = findings(m)
        self.assertEqual(out.extra["kind"], "actions")
        raw = json.dumps(out.extra)
        for k in ("\"prev\"", "\"hash\"", "\"params\""):
            self.assertNotIn(k, raw)


class CliTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.mp = self.path("m.json")
        make_model(cfg=None).save(self.mp)
        self.cfg = self.path("cfg.json")
        with open(self.cfg, "w", encoding="utf-8") as f:
            json.dump(CFG, f)

    def run_cli(self, *a):
        return cli("actions", *a, "-m", self.mp)

    def test_full_flow(self):
        self.assertEqual(self.run_cli("import", self.cfg)[0], 0)
        code, out, _ = self.run_cli("propose", "--by", "eng", "--type", "block_flow", "--flow", "gw>plc:502", "--reason", "Cerrar el flujo de la pasarela")
        self.assertEqual(code, 0)
        self.assertIn("AC-0001", out)
        self.assertIn("Riesgo low", out)
        self.assertEqual(self.run_cli("execute", "AC-0001", "--by", "boss")[0], 2)  # sin aprobar
        self.assertEqual(self.run_cli("approve", "AC-0001", "--by", "boss")[0], 0)
        self.assertIn("Aprobada", self.run_cli("approve", "AC-0001", "--by", "boss2")[1])
        code, out, _ = self.run_cli("execute", "AC-0001", "--by", "boss")
        self.assertEqual(code, 0)
        self.assertIn("no se tocó ningún equipo", out)
        self.assertEqual(self.run_cli("verify")[0], 0)
        self.assertIn("1 ejecutada", self.run_cli("list")[1])
        self.assertEqual(self.run_cli("rollback", "AC-0001", "--by", "boss2", "--reason", "fin de la prueba")[0], 0)
        self.assertEqual(self.run_cli("freeze", "--by", "boss", "--reason", "prueba")[0], 0)
        self.assertEqual(self.run_cli("thaw", "--by", "boss")[0], 0)
        self.assertEqual(self.run_cli("sweep")[0], 0)
        self.assertEqual(cli("run", "-m", self.mp, "-o", self.path("o"), "-e", "actions")[0], 0)

    def test_suggest_and_isolate(self):
        self.run_cli("import", self.cfg)
        code, out, _ = self.run_cli("suggest")
        self.assertEqual(code, 0)
        self.assertIn("sugerida", out)
        code, out, _ = self.run_cli("propose", "--by", "eng", "--type", "isolate", "--zone", "EMP", "--reason", "Aislar la red corporativa")
        self.assertEqual(code, 0)
        self.assertIn("se ejecutó sola", out)

    def test_errors_are_clean(self):
        self.run_cli("import", self.cfg)
        for args in (("approve", "AC-9", "--by", "boss"), ("propose", "--by", "eng", "--type", "block_flow", "--flow", "a>b:1", "--reason", "Cerrar el flujo"),
                     ("propose", "--by", "eng", "--type", "block_flow", "--reason", "Cerrar el flujo"),
                     ("propose", "--by", "eng", "--type", "isolate", "--zone", "OBS", "--reason", "Aislar la zona entera"),
                     ("import", self.path("no-existe.json")), ("rollback", "AC-9", "--by", "boss", "--reason", "no existe")):
            code, _o, err = self.run_cli(*args)
            self.assertEqual(code, 2, args)
            self.assertTrue(err.startswith("error:"), args)

    def test_verify_fails_on_tampering(self):
        self.run_cli("import", self.cfg)
        self.run_cli("propose", "--by", "eng", "--type", "block_flow", "--flow", "gw>plc:502", "--reason", "Cerrar el flujo de la pasarela")
        data = json.loads(read(self.mp))
        data["actions"]["events"][1]["detail"] = "otra cosa"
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
        raw = json.loads(read(os.path.join(self.tmp.name, name, "results.json")))
        return raw["engines"]["actions"]

    def test_baseline_is_in_order(self):
        b = self.extra("baseline")
        self.assertEqual(b["findings"], [])
        s = b["extra"]["summary"]
        self.assertEqual((s["executed"], s["rolled_back"], s["done_manual"]), (1, 1, 1))
        self.assertTrue(b["extra"]["audit"]["ok"])

    def test_incident_shows_pending_work_and_suggestions(self):
        i = self.extra("incident")
        self.assertEqual(i["findings"], [])
        s = i["extra"]["summary"]
        self.assertEqual((s["pending"], s["rejected"], s["expired"]), (2, 1, 1))
        self.assertTrue(i["extra"]["suggestions"])
        titles = {a["title"] for a in i["extra"]["actions"]}
        self.assertIn("Revocar el acceso AR-0003", titles)

    def test_report_and_no_leak(self):
        html = read(os.path.join(self.tmp.name, "incident", "report.html"))
        self.assertIn("Acciones de contención", html)
        self.assertTrue(os.path.exists(os.path.join(self.tmp.name, "actions.json")))


try:
    from fastapi.testclient import TestClient  # noqa: F401
    HAVE_API = True
except ImportError:
    HAVE_API = False


@unittest.skipUnless(HAVE_API, "faltan fastapi o httpx2")
class ApiTests(unittest.TestCase):
    def test_plant_does_not_expose_actions(self):
        from atalaya.api import create_app
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        build(tmp.name, "es", log=lambda *_: None)
        client = TestClient(create_app(Model.load(os.path.join(tmp.name, "incident-model.json"))))
        self.assertNotIn("actions", client.get("/api/plant").json()["plant"])
        self.assertEqual(client.get("/api/results").json()["engines"]["actions"]["extra"]["kind"], "actions")


if __name__ == "__main__":
    unittest.main()
