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

from atalaya import access  # noqa: E402
from atalaya.access import audit  # noqa: E402
from atalaya.access.store import AccessError, normalize  # noqa: E402
from atalaya.cli import main  # noqa: E402
from atalaya.demo import build  # noqa: E402
from atalaya.engines import run_engines  # noqa: E402
from atalaya.model import Model, ModelError  # noqa: E402

T0 = 1_800_000_000.0
H = 3600.0


def cli(*argv, env=None, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    old_env = dict(os.environ)
    old_in = sys.stdin
    try:
        if env:
            os.environ.update(env)
        if stdin is not None:
            sys.stdin = io.StringIO(stdin)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    finally:
        os.environ.clear()
        os.environ.update(old_env)
        sys.stdin = old_in
    return code, out.getvalue(), err.getvalue()


CFG = {"schema": "atalaya.access/1",
       "policy": {"max_minutes": 120, "critical_approvals": 2, "broker_zone": "DMZ", "methods": ["rdp", "https"]},
       "people": [
           {"id": "boss", "name": "Jefa", "kind": "internal", "roles": ["approver", "requester"]},
           {"id": "boss2", "name": "Jefe 2", "kind": "internal", "roles": ["approver"]},
           {"id": "eng", "name": "Ingeniería", "kind": "internal", "roles": ["requester"]},
           {"id": "ven", "name": "Proveedor", "org": "ACME", "kind": "third_party", "roles": ["requester"], "expires": T0 + 30 * 24 * H},
           {"id": "ven2", "name": "Otro proveedor", "kind": "third_party", "roles": ["requester"]}]}


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def make_model(cfg=CFG):
    m = Model()
    for z, cidr in (("DMZ", "10.0.1.0/24"), ("CTRL", "10.0.2.0/24"), ("SUP", "10.0.3.0/24"), ("EMP", "10.0.0.0/24")):
        m.upsert_zone(z, name=z, cidrs=[cidr])
    m.upsert_asset(id="plc", ip="10.0.2.5", type="PLC", zone="CTRL")
    m.upsert_asset(id="hist", ip="10.0.3.9", type="Historiador", zone="SUP")
    m.upsert_asset(id="gw", ip="10.0.1.5", type="Pasarela de protocolo", zone="DMZ")
    m.add_conduit("DMZ", "CTRL", port=443, protocol="https")
    if cfg:
        access.import_config(m, cfg, T0 - 1000)
    return m


def full_cycle(m, who="eng", target="plc", method="https", now=T0, minutes=60, **kw):
    """Solicita, aprueba con dos personas, emite y arranca la sesión."""
    r = access.request_access(m, who, target, method, "Revisión de lógica del equipo", now + 600, minutes, now,
                              work_order=kw.get("wo", "OT-1"))
    access.approve(m, r["id"], "boss", now + 10)
    access.approve(m, r["id"], "boss2", now + 20)
    token, _ = access.issue_credential(m, r["id"], now + 600)
    s = access.start_session(m, r["id"], token, now + 660, "10.0.1.7")
    return r, token, s


class StoreTests(unittest.TestCase):
    def test_empty_and_defaults(self):
        ra = normalize(None)
        self.assertEqual((ra["people"], ra["requests"], ra["sessions"], ra["events"]), ([], [], [], []))
        self.assertEqual(ra["policy"]["critical_approvals"], 2)
        self.assertEqual(normalize({})["policy"], ra["policy"])

    def test_rejects_malformed(self):
        bad = [[], "x", {"people": "x"}, {"people": [5]}, {"people": [{"id": "a b"}]},
               {"people": [{"id": "a", "kind": "alien"}]}, {"people": [{"id": "a", "roles": ["god"]}]},
               {"people": [{"id": "a"}, {"id": "a"}]}, {"policy": {"max_minutes": 0}}, {"policy": {"max_minutes": True}},
               {"policy": {"min_approvals": 3, "critical_approvals": 2}}, {"policy": {"methods": []}},
               {"policy": {"critical_zones": "x"}}, {"requests": [{"id": "r", "status": "weird"}]},
               {"requests": [{"id": "r", "status": "pending", "requester": "a", "target": "t", "method": "ssh",
                              "created": float("nan"), "start": 1, "end": 2}]},
               {"sessions": [{"id": "s", "request": "r", "status": "active", "start": 1, "recording_sha256": "zz"}]},
               {"events": [{"seq": 1, "ts": 1, "action": "x", "prev": "a", "hash": "b"}]}]
        for b in bad:
            with self.assertRaises(AccessError, msg=str(b)[:80]):
                normalize(b)

    def test_caps(self):
        with self.assertRaises(AccessError):
            normalize({"people": [{"id": f"p{i}"} for i in range(501)]})

    def test_model_wraps_errors_and_roundtrips(self):
        with self.assertRaises(ModelError):
            Model({"schema": "atalaya.plant/1", "remote_access": {"people": "x"}})
        m = make_model()
        r, _t, _s = full_cycle(m)
        again = Model(json.loads(json.dumps(m.to_dict())))
        self.assertEqual(again.remote_access, m.remote_access)
        self.assertNotIn("remote_access", Model().to_dict())


class BrokerTests(unittest.TestCase):
    def test_happy_path_and_audit_chain(self):
        m = make_model()
        r, token, s = full_cycle(m)
        self.assertEqual((r["required"], s["status"], s["id"]), (2, "active", "S-0001"))
        access.close_session(m, s["id"], T0 + 4000, commands=3)
        ra = m.remote_access
        self.assertEqual(ra["requests"][0]["status"], "completed")
        self.assertEqual([e["action"] for e in ra["events"]],
                         ["config_imported", "requested", "approved", "approved", "credential_issued", "session_started", "session_closed"])
        self.assertEqual(audit.verify(ra["events"]), [])

    def test_request_rules(self):
        m = make_model()
        ok = dict(requester="eng", target="plc", method="https", reason="Revisión de lógica", start=T0, minutes=30, now=T0 - 10)
        for change, why in ((dict(requester="nadie"), "solicitante"), (dict(requester="boss2"), "sin rol de solicitante"),
                            (dict(target="no-existe"), "equipo"), (dict(method="ssh"), "método"),
                            (dict(reason="corto"), "motivo"), (dict(minutes=999), "duración"), (dict(minutes=0), "duración"),
                            (dict(minutes=True), "duración"), (dict(start=float("nan")), "inicio"),
                            (dict(start="x"), "inicio"), (dict(start=T0 - 7 * H, now=T0), "ventana ya terminó"),
                            (dict(requester="ven"), "orden de trabajo")):
            with self.assertRaises(AccessError, msg=why):
                access.request_access(m, **dict(ok, **change))
        self.assertEqual(m.remote_access["requests"], [])
        access.request_access(m, **ok)

    def test_expired_account_cannot_act(self):
        m = make_model()
        with self.assertRaises(AccessError):
            access.request_access(m, "ven", "plc", "https", "Revisión de lógica", T0, 30, T0 + 31 * 24 * H, work_order="OT")

    def test_critical_assets_need_two_approvals_and_noncritical_one(self):
        m = make_model()
        r = access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 30, T0 - 10)
        self.assertEqual(r["required"], 2)
        r2 = access.request_access(m, "eng", "hist", "https", "Revisión del historiador", T0, 30, T0 - 9)
        self.assertEqual(r2["required"], 1)
        access.approve(m, r["id"], "boss", T0)
        self.assertEqual(m.remote_access["requests"][0]["status"], "pending")
        access.approve(m, r["id"], "boss2", T0 + 1)
        self.assertEqual(m.remote_access["requests"][0]["status"], "approved")
        access.approve(m, r2["id"], "boss", T0)
        self.assertEqual(m.remote_access["requests"][1]["status"], "approved")

    def test_approval_rules(self):
        m = make_model()
        r = access.request_access(m, "boss", "plc", "https", "Revisión de lógica", T0, 30, T0 - 10)
        for who, why in (("boss", "autoaprobación"), ("eng", "sin rol"), ("ven", "tercero"), ("nadie", "desconocido")):
            with self.assertRaises(AccessError, msg=why):
                access.approve(m, r["id"], who, T0)
        access.approve(m, r["id"], "boss2", T0)
        with self.assertRaises(AccessError):
            access.approve(m, r["id"], "boss2", T0 + 1)  # no cuenta dos veces
        with self.assertRaises(AccessError):
            access.approve(m, r["id"], "boss2", T0 + 3 * H)  # ventana terminada
        with self.assertRaises(AccessError):
            access.approve(m, "AR-9999", "boss2", T0)

    def test_deny(self):
        m = make_model()
        r = access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 30, T0 - 10)
        access.deny(m, r["id"], "boss", "no hoy", T0)
        self.assertEqual(m.remote_access["requests"][0]["status"], "denied")
        with self.assertRaises(AccessError):
            access.approve(m, r["id"], "boss2", T0)
        with self.assertRaises(AccessError):
            access.issue_credential(m, r["id"], T0)

    def test_credential_is_single_use_and_only_the_hash_is_stored(self):
        m = make_model()
        r, token, s = full_cycle(m)
        self.assertNotIn(token, json.dumps(m.to_dict()))
        self.assertTrue(m.remote_access["requests"][0]["cred"]["used"])
        with self.assertRaises(AccessError):
            access.start_session(m, r["id"], token, T0 + 700)  # ya se usó
        with self.assertRaises(AccessError):
            access.issue_credential(m, r["id"], T0 + 700)  # esa solicitud ya tuvo su sesión

    def test_credential_window_and_wrong_token(self):
        m = make_model()
        r = access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0 + 2 * H, 30, T0)
        access.approve(m, r["id"], "boss", T0 + 1)
        access.approve(m, r["id"], "boss2", T0 + 2)
        with self.assertRaises(AccessError):
            access.issue_credential(m, r["id"], T0 + 10)  # falta mucho para la ventana
        token, exp = access.issue_credential(m, r["id"], T0 + 2 * H - 60)  # dentro de la gracia
        self.assertEqual(exp, T0 + 2 * H + 1800)
        for bad in ("x", "", None, 5, token + "a"):
            with self.assertRaises(AccessError):
                access.start_session(m, r["id"], bad, T0 + 2 * H)
        with self.assertRaises(AccessError):
            access.start_session(m, r["id"], token, T0 + 3 * H)  # vencida
        self.assertTrue(any(e["action"] == "credential_rejected" for e in m.remote_access["events"]))

    def test_lockout_after_repeated_failures(self):
        m = make_model()
        r = access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 60, T0 - 10)
        access.approve(m, r["id"], "boss", T0)
        access.approve(m, r["id"], "boss2", T0)
        token, _ = access.issue_credential(m, r["id"], T0)
        for _ in range(5):
            with self.assertRaises(AccessError):
                access.start_session(m, r["id"], "mal", T0 + 5)
        self.assertIsNone(m.remote_access["requests"][0]["cred"])
        with self.assertRaises(AccessError):
            access.start_session(m, r["id"], token, T0 + 6)  # el token bueno ya no sirve: hay que emitir otro
        self.assertIn("credential_locked", [e["action"] for e in m.remote_access["events"]])

    def test_reissue_invalidates_previous_token(self):
        m = make_model()
        r = access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 60, T0 - 10)
        access.approve(m, r["id"], "boss", T0)
        access.approve(m, r["id"], "boss2", T0)
        old, _ = access.issue_credential(m, r["id"], T0)
        new, _ = access.issue_credential(m, r["id"], T0 + 1)
        with self.assertRaises(AccessError):
            access.start_session(m, r["id"], old, T0 + 2)
        access.start_session(m, r["id"], new, T0 + 3)

    def test_revoke_cuts_session_and_blocks_credential(self):
        m = make_model()
        r, _t, s = full_cycle(m)
        access.revoke(m, r["id"], "boss", "incidente en curso", T0 + 900)
        ra = m.remote_access
        self.assertEqual((ra["requests"][0]["status"], ra["sessions"][0]["status"], ra["requests"][0]["cred"]),
                         ("revoked", "revoked", None))
        with self.assertRaises(AccessError):
            access.revoke(m, r["id"], "boss", "otra vez", T0 + 901)
        with self.assertRaises(AccessError):
            access.revoke(m, r["id"], "eng", "sin permiso", T0 + 901)

    def test_close_records_recording_hash(self):
        import hashlib
        m = make_model()
        _r, _t, s = full_cycle(m)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "rec.bin")
            with open(p, "wb") as f:
                f.write(b"abc" * 1000)
            with self.assertRaises(AccessError):
                access.close_session(m, s["id"], T0 + 900, recording=d)  # una carpeta no es una grabación
            access.close_session(m, s["id"], T0 + 900, recording=p, commands=7)
        self.assertEqual(m.remote_access["sessions"][0]["recording_sha256"], hashlib.sha256(b"abc" * 1000).hexdigest())
        with self.assertRaises(AccessError):
            access.close_session(m, s["id"], T0 + 901)

    def test_sweep_expires_but_keeps_open_sessions_visible(self):
        m = make_model()
        r1 = access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 10, T0 - 10)
        r2, _t, s = full_cycle(m, now=T0 + 10 * H)
        e, o = access.sweep(m, T0 + 12 * H)
        self.assertEqual((e, o), (1, 1))
        st = {r["id"]: r["status"] for r in m.remote_access["requests"]}
        self.assertEqual((st[r1["id"]], st[r2["id"]]), ("expired", "approved"))

    def test_config_import_rules(self):
        m = make_model()
        with self.assertRaises(AccessError):
            access.import_config(m, {"schema": "otro"}, T0)
        with self.assertRaises(AccessError):
            access.import_config(m, dict(CFG, people=[{"id": "x y"}]), T0)
        self.assertEqual(len(m.remote_access["people"]), 5)  # lo malo no pisó lo bueno


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.m = make_model()
        full_cycle(self.m)
        self.ev = self.m.remote_access["events"]

    def kinds(self, events):
        return {k for k, _ in audit.verify(events)}

    def test_intact(self):
        self.assertEqual(audit.verify(self.ev), [])
        self.assertEqual(audit.head(self.ev), self.ev[-1]["hash"])
        self.assertEqual(audit.head([]), "0" * 64)

    def test_detects_edit_delete_reorder_insert(self):
        e = copy.deepcopy(self.ev)
        e[2]["actor"] = "otro"
        self.assertEqual(self.kinds(e), {"chain"})
        e = copy.deepcopy(self.ev)
        del e[2]
        self.assertEqual(self.kinds(e), {"chain"})
        e = copy.deepcopy(self.ev)
        e[1], e[2] = e[2], e[1]
        self.assertIn("chain", self.kinds(e))
        e = copy.deepcopy(self.ev)
        e.insert(2, copy.deepcopy(e[2]))
        self.assertIn("chain", self.kinds(e))

    def test_detects_clock_going_back(self):
        m = make_model()
        access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 30, T0)
        access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 30, T0 - 500)  # reloj atrasado
        self.assertEqual(self.kinds(m.remote_access["events"]), {"time"})

    def test_event_cap(self):
        m = make_model()
        m.remote_access["events"] = []
        for i in range(audit.MAX_EVENTS):
            audit.append(m.remote_access, T0 + i, "x", "a")
        with self.assertRaises(AccessError):
            audit.append(m.remote_access, T0, "x", "a")


def findings(m, prefix=None):
    out = run_engines(m, ["access"])["access"]
    return [f for f in out if prefix is None or f.id.startswith(prefix)], out


class EngineTests(unittest.TestCase):
    def test_without_data_it_does_nothing(self):
        out = run_engines(Model(), ["access"])["access"]
        self.assertEqual((len(out), getattr(out, "extra", None)), (0, None))

    def test_clean_history_has_no_findings(self):
        m = make_model()
        m.remote_access["people"] = [p for p in m.remote_access["people"] if p["id"] != "ven2"]  # esa cuenta sin vencimiento es a propósito
        _r, _t, s = full_cycle(m)
        access.close_session(m, s["id"], T0 + 3000, commands=2)
        self.assertEqual(findings(m)[0], [])
        _f, out = findings(m)
        self.assertTrue(out.extra["audit"]["ok"])
        self.assertEqual(out.extra["summary"]["completed"], 1)

    def test_tampered_audit_is_high(self):
        m = make_model()
        full_cycle(m)
        m.remote_access["events"][1]["actor"] = "otro"
        f, _ = findings(m, "acc:audit-chain")
        self.assertEqual([x.severity for x in f], ["high"])

    def test_self_approval_and_missing_approvals_are_high(self):
        m = make_model()
        r = access.request_access(m, "boss", "plc", "https", "Revisión de lógica", T0, 30, T0 - 10)
        ra = m.remote_access
        ra["requests"][0]["status"] = "approved"  # alguien editó el archivo a mano
        ra["requests"][0]["approvals"] = [{"by": "boss", "ts": T0}]
        ids = {f.id for f in findings(m)[0]}
        self.assertIn(f"acc:self:{r['id']}", ids)
        self.assertIn(f"acc:approvals:{r['id']}", ids)

    def test_unauthorized_approver_and_lowered_requirement(self):
        m = make_model()
        r = access.request_access(m, "eng", "plc", "https", "Revisión de lógica", T0, 30, T0 - 10)
        q = m.remote_access["requests"][0]
        q["status"], q["required"] = "approved", 1
        q["approvals"] = [{"by": "ven", "ts": T0}]
        ids = {f.id for f in findings(m)[0]}
        self.assertIn(f"acc:approver:{r['id']}:ven", ids)
        self.assertIn(f"acc:required:{r['id']}", ids)

    def test_policy_violations_in_stored_requests(self):
        m = make_model()
        r = access.request_access(m, "ven", "plc", "https", "Revisión de lógica", T0, 30, T0 - 10, work_order="OT")
        q = m.remote_access["requests"][0]
        q["method"], q["end"], q["work_order"] = "ssh", T0 + 5 * H, ""
        ids = {f.id for f in findings(m)[0]}
        self.assertTrue({f"acc:method:{r['id']}", f"acc:duration:{r['id']}", f"acc:work-order:{r['id']}"} <= ids)

    def test_third_party_account_without_expiry(self):
        f, _ = findings(make_model(), "acc:no-expiry")
        self.assertEqual([x.id for x in f], ["acc:no-expiry:ven2"])

    def test_no_declared_path_from_broker(self):
        m = make_model()
        r = access.request_access(m, "eng", "hist", "https", "Revisión del historiador", T0, 30, T0 - 10)
        access.approve(m, r["id"], "boss", T0)
        f, _ = findings(m, "acc:path")
        self.assertEqual([x.severity for x in f], ["medium"])
        m.add_conduit("DMZ", "SUP", port=443, protocol="https")
        self.assertEqual(findings(m, "acc:path")[0], [])

    def test_open_session_past_window_and_alerts_during_session(self):
        m = make_model()
        _r, _t, s = full_cycle(m, minutes=30)
        m.detections = {"rules": [{"id": "r1", "title": "t", "severity": "high", "description": "", "refs": [], "tags": [], "scope": []}],
                        "alerts": [{"rule": "r1", "severity": "high", "ts": T0 + 900, "last_ts": T0 + 901, "count": 1, "src_ip": "1.1.1.1",
                                    "dst_ip": "10.0.2.5", "src": "x", "dst": "plc", "protocol": "modbus", "port": 502, "function": "", "capture": ""},
                                   {"rule": "r1", "severity": "high", "ts": T0 - 5000, "last_ts": T0 - 5000, "count": 1, "src_ip": "1.1.1.1",
                                    "dst_ip": "10.0.2.5", "src": "x", "dst": "plc", "protocol": "modbus", "port": 502, "function": "", "capture": ""}],
                        "captures": [], "events": 0, "suppressed": {}}
        access.sweep(m, T0 + 5 * H)
        f, out = findings(m)
        ids = {x.id for x in f}
        self.assertIn(f"acc:overdue:{s['id']}", ids)
        alert = [x for x in f if x.id == f"acc:alerts:{s['id']}"][0]
        self.assertEqual(alert.severity, "high")
        self.assertIn("1 alerta", alert.detail)  # la alerta de antes de la sesión no cuenta
        row = out.extra["requests"][0]
        self.assertIsInstance(row["denial"], str)  # el frontend espera texto, no el registro interno
        self.assertEqual((row["session"]["alerts"], row["session"]["alert_severity"]), (1, "high"))

    def test_third_party_session_without_recording_and_orphan_session(self):
        m = make_model()
        _r, _t, s = full_cycle(m, who="ven")
        access.close_session(m, s["id"], T0 + 900)
        ids = {f.id for f in findings(m)[0]}
        self.assertIn(f"acc:recording:{s['id']}", ids)
        m.remote_access["sessions"].append(dict(m.remote_access["sessions"][0], id="S-0099", request="AR-0099"))
        self.assertIn("acc:orphan:S-0099", {f.id for f in findings(m)[0]})

    def test_session_without_valid_request(self):
        m = make_model()
        _r, _t, s = full_cycle(m)
        m.remote_access["requests"][0]["status"] = "denied"
        self.assertIn(f"acc:unapproved:{s['id']}", {f.id for f in findings(m)[0]})

    def test_shadow_remote_access(self):
        m = make_model()
        m.upsert_asset(id="laptop", ip="10.0.0.9", type="Notebook", zone="EMP")
        m.upsert_flow("laptop", "plc", port=22, protocol="ssh", observed=True)
        m.upsert_flow("gw", "plc", port=22, protocol="ssh", observed=True)  # el broker sí puede
        f, _ = findings(m, "acc:shadow")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].assets, ["plc"])

    def test_payload_never_carries_credentials(self):
        m = make_model()
        r, token, _s = full_cycle(m)
        _f, out = findings(m)
        raw = json.dumps(out.extra)
        self.assertNotIn(token, raw)
        self.assertNotIn(m.remote_access["requests"][0]["cred"]["hash"], raw)
        self.assertNotIn("cred", raw)


class CliTests(TmpDirTest):
    def setUp(self):
        super().setUp()
        self.mp = self.path("m.json")
        make_model(cfg=None).save(self.mp)
        self.cfg = self.path("cfg.json")
        with open(self.cfg, "w", encoding="utf-8") as f:
            json.dump(CFG, f)

    def test_full_flow(self):
        self.assertEqual(cli("access", "import", self.cfg, "-m", self.mp)[0], 0)
        code, out, _ = cli("access", "request", "-m", self.mp, "--requester", "eng", "--target", "plc", "--method", "https",
                           "--reason", "Revisión de lógica", "--minutes", "30")
        self.assertEqual(code, 0)
        self.assertIn("AR-0001", out)
        self.assertEqual(cli("access", "approve", "AR-0001", "--by", "boss", "-m", self.mp)[0], 0)
        self.assertIn("Aprobada", cli("access", "approve", "AR-0001", "--by", "boss2", "-m", self.mp)[1])
        code, out, _ = cli("access", "issue", "AR-0001", "-m", self.mp)
        self.assertEqual(code, 0)
        token = out.strip().splitlines()[-1]
        self.assertNotIn(token, read(self.mp))
        self.assertEqual(cli("access", "start", "AR-0001", "-m", self.mp)[0], 2)  # sin token no hay sesión
        self.assertEqual(cli("access", "start", "AR-0001", "-m", self.mp, env={"ATALAYA_ACCESS_TOKEN": "mal"})[0], 2)
        self.assertEqual(cli("access", "start", "AR-0001", "-m", self.mp, "--token-stdin", stdin=token + "\n")[0], 0)
        self.assertEqual(cli("access", "close", "S-0001", "-m", self.mp, "--commands", "4")[0], 0)
        self.assertEqual(cli("access", "verify", "-m", self.mp)[0], 0)
        code, out, _ = cli("access", "list", "-m", self.mp)
        self.assertEqual(code, 0)
        self.assertIn("1 completada", out)
        self.assertEqual(cli("access", "sweep", "-m", self.mp)[0], 0)
        self.assertEqual(cli("run", "-m", self.mp, "-o", self.path("o"), "-e", "access")[0], 0)

    def test_failed_attempt_is_logged(self):
        cli("access", "import", self.cfg, "-m", self.mp)
        cli("access", "request", "-m", self.mp, "--requester", "eng", "--target", "plc", "--method", "https", "--reason", "Revisión de lógica", "--minutes", "30")
        cli("access", "approve", "AR-0001", "--by", "boss", "-m", self.mp)
        cli("access", "approve", "AR-0001", "--by", "boss2", "-m", self.mp)
        cli("access", "issue", "AR-0001", "-m", self.mp)
        cli("access", "start", "AR-0001", "-m", self.mp, env={"ATALAYA_ACCESS_TOKEN": "mal"})
        self.assertIn("credential_rejected", read(self.mp))

    def test_errors_are_clean(self):
        cli("access", "import", self.cfg, "-m", self.mp)
        for args in (("approve", "AR-9", "--by", "boss"), ("request", "--requester", "eng", "--target", "nada", "--method", "https", "--reason", "Revisión de lógica", "--minutes", "5"),
                     ("request", "--requester", "eng", "--target", "plc", "--method", "https", "--reason", "Revisión de lógica", "--minutes", "5", "--start", "ayer"),
                     ("import", self.path("no-existe.json")), ("close", "S-9")):
            code, _o, err = cli("access", *args, "-m", self.mp)
            self.assertEqual(code, 2, args)
            self.assertTrue(err.startswith("error:"), args)
        self.assertEqual(cli("access", "verify", "-m", self.path("no.json"))[0], 2)

    def test_verify_fails_on_tampering(self):
        cli("access", "import", self.cfg, "-m", self.mp)
        cli("access", "request", "-m", self.mp, "--requester", "eng", "--target", "plc", "--method", "https", "--reason", "Revisión de lógica", "--minutes", "30")
        data = json.loads(read(self.mp))
        data["remote_access"]["events"][1]["detail"] = "otra cosa"
        with open(self.mp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        code, out, _ = cli("access", "verify", "-m", self.mp)
        self.assertEqual(code, 1)
        self.assertIn("PROBLEMA", out)

    def test_start_date_parsing(self):
        cli("access", "import", self.cfg, "-m", self.mp)
        code, out, _ = cli("access", "request", "-m", self.mp, "--requester", "eng", "--target", "plc", "--method", "https",
                           "--reason", "Revisión de lógica", "--minutes", "30", "--start", "2099-01-01T09:00:00Z")
        self.assertEqual(code, 0)
        self.assertIn("2099-01-01 09:00 UTC", out)


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        build(cls.tmp.name, "es", log=lambda *_: None)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def results(self, name):
        return json.loads(read(os.path.join(self.tmp.name, name, "results.json")))["engines"]["access"]

    def test_baseline_is_in_order_and_incident_shows_the_story(self):
        base = self.results("baseline")
        self.assertEqual(base["findings"], [])
        self.assertEqual(base["extra"]["summary"]["completed"], 2)
        inc = self.results("incident")
        titles = sorted(f["title"] for f in inc["findings"])
        self.assertEqual(len(titles), 3)
        self.assertTrue(any("Alertas mientras" in t for t in titles))
        self.assertTrue(any("sin vencimiento" in t for t in titles))
        self.assertTrue(any("sin cerrar" in t for t in titles))
        self.assertTrue(inc["extra"]["audit"]["ok"])

    def test_model_roundtrip_and_no_leak_in_api_plant_or_results(self):
        p = os.path.join(self.tmp.name, "incident-model.json")
        m = Model.load(p)
        self.assertEqual(len(m.remote_access["requests"]), 5)
        raw = read(os.path.join(self.tmp.name, "incident", "results.json"))
        for q in m.remote_access["requests"]:
            if q["cred"]:
                self.assertNotIn(q["cred"]["hash"], raw)
        self.assertTrue(os.path.exists(os.path.join(self.tmp.name, "access.json")))
        self.assertIn("Acceso remoto", read(os.path.join(self.tmp.name, "incident", "report.html")))


try:
    from fastapi.testclient import TestClient  # noqa: F401
    HAVE_API = True
except ImportError:
    HAVE_API = False


@unittest.skipUnless(HAVE_API, "faltan fastapi o httpx2")
class ApiTests(unittest.TestCase):
    def test_plant_does_not_expose_access_data(self):
        from atalaya.api import create_app
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        build(tmp.name, "es", log=lambda *_: None)
        client = TestClient(create_app(Model.load(os.path.join(tmp.name, "incident-model.json"))))
        self.assertNotIn("remote_access", client.get("/api/plant").json()["plant"])
        self.assertEqual(client.get("/api/results").json()["engines"]["access"]["extra"]["kind"], "access")


if __name__ == "__main__":
    unittest.main()
