import json
import unittest

from atalaya import demo_traffic as traffic
from atalaya.demo import ARCHITECTURE
from atalaya.engines import REGISTRY, run_engines
from atalaya.importers import import_architecture, import_capture
from atalaya.model import Model

from helpers import TmpDirTest


def _scenario(test, cap):
    arch = test.write("a.json", json.dumps(ARCHITECTURE))
    pcap = test.path("c.pcap")
    cap.write(pcap)
    m = Model()
    import_architecture(arch, m)
    import_capture([pcap], m)
    m.assign_zones()
    m.infer_levels()
    return m


def _by_id(results):
    return {f.id: f for fs in results.values() for f in fs}


class EngineTests(TmpDirTest):
    def test_registry_has_engines(self):
        self.assertEqual(set(REGISTRY), {"segmentation", "drift", "consequence", "isolation", "detection", "physics", "coverage", "access", "actions", "incidents", "risk"})

    def test_unknown_engine_is_rejected(self):
        with self.assertRaises(KeyError):
            run_engines(Model(), ["no-existe"])

    def test_baseline_is_clean(self):
        results = run_engines(_scenario(self, traffic.baseline()))
        counts = {k: len(v) for k, v in results.items()}
        # sin detectores cargados, lo único que dice el sistema es que no hay cobertura
        self.assertGreater(counts.pop("coverage"), 0)
        self.assertEqual(counts, {"segmentation": 0, "drift": 0, "consequence": 0, "isolation": 0, "detection": 0, "physics": 0, "access": 0, "actions": 0, "incidents": 0, "risk": 0})

    def test_incident_findings(self):
        found = _by_id(run_engines(_scenario(self, traffic.incident()), ["segmentation", "drift"]))
        self.assertEqual(found["drift:unknown-asset:h-10-10-1-99"].severity, "high")
        self.assertEqual(found["drift:unknown-asset:h-93-184-216-34"].severity, "medium")
        self.assertEqual(found["seg:public-ip:h-93-184-216-34"].severity, "high")
        self.assertEqual(found["seg:unzoned"].severity, "medium")
        probe = found["seg:noconduit:h-10-10-1-99>plc-2:20000"]
        self.assertEqual(probe.severity, "medium")            # sin respuesta: baja a media
        self.assertIn("probable sondeo", probe.detail)
        self.assertEqual(len(found), 5)

    def test_answered_flow_without_conduit_is_high(self):
        m = _scenario(self, traffic.baseline())
        m.upsert_flow("hmi", "rtu-1", 9999, observed=True, answered=True, declared=False)
        found = _by_id(run_engines(m, ["segmentation"]))
        self.assertEqual(found["seg:noconduit:hmi>rtu-1:9999"].severity, "high")

    def test_purdue_jump_from_it_to_plant(self):
        m = _scenario(self, traffic.baseline())
        m.upsert_flow("erp", "plc-1", 502, declared=True)       # conducto no existe y salta niveles
        found = _by_id(run_engines(m, ["segmentation"]))
        self.assertIn("seg:purdue-jump:erp>plc-1:502", found)
        self.assertIn("seg:noconduit:erp>plc-1:502", found)

    def test_declared_flow_without_conduit_is_medium(self):
        m = _scenario(self, traffic.baseline())
        m.upsert_flow("hmi", "plc-1", 8080, declared=True)
        f = _by_id(run_engines(m, ["segmentation"]))["seg:noconduit:hmi>plc-1:8080"]
        self.assertEqual(f.severity, "medium")

    def test_silent_declared_flows_are_info(self):
        m = _scenario(self, traffic.baseline())
        m.upsert_flow("scada", "plc-2", 502, declared=True)     # declarado pero nunca visto
        f = _by_id(run_engines(m, ["drift"]))["drift:silent-flows"]
        self.assertEqual(f.severity, "info")
        self.assertIn("scada→plc-2:502", f.detail)

    def test_undeclared_flow_between_known_assets(self):
        m = _scenario(self, traffic.baseline())
        m.upsert_flow("scada", "plc-1", 502, observed=True, answered=True, state_changing=1)
        f = _by_id(run_engines(m, ["drift"]))["drift:undeclared-flow:scada>plc-1:502"]
        self.assertEqual(f.severity, "high")

    def test_rules_without_conduits_are_the_policy(self):
        m = Model()
        for aid, zone in (("a", "Z1"), ("b", "Z2")):
            m.upsert_zone(zone, purdue="Nivel 2")
            m.upsert_asset(id=aid, zone=zone)
        m.upsert_flow("a", "b", 102, declared=True)              # regla permitida, sin conductos
        found = _by_id(run_engines(m, ["segmentation"]))
        self.assertEqual(list(found), ["seg:no-conduits-defined"])
        self.assertEqual(found["seg:no-conduits-defined"].severity, "info")
        m.upsert_flow("a", "b", 9, observed=True, answered=True)  # lo observado sí se evalúa
        self.assertIn("seg:noconduit:a>b:9", _by_id(run_engines(m, ["segmentation"])))

    def test_drift_needs_both_kinds_of_evidence(self):
        pcap = self.path("c.pcap")
        traffic.incident().write(pcap)
        m = Model()
        import_capture([pcap], m)                                # solo observado
        self.assertEqual(run_engines(m, ["drift"])["drift"], [])


if __name__ == "__main__":
    unittest.main()
