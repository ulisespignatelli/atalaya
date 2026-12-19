import json

from atalaya import demo_traffic as traffic
from atalaya.demo import ARCHITECTURE
from atalaya.importers import (import_architecture, import_assets_csv, import_capture,
                               import_otscope_json, import_rules_csv)
from atalaya.model import Model, ModelError

from helpers import TmpDirTest

ACTIVOS = """name,ip,type,level,zone,criticality,notes
PLC-Filtros,10.10.1.10,plc,,Celda Filtrado,high,Siemens
SCADA-01,10.10.2.20,scada-server,,Supervisión,high,
SIS-Cloro,10.10.9.5,sis,,,high,sin zona
,1.2.3.4,plc,,,,fila sin nombre
"""
REGLAS = """rule_id,src,dst,protocol,port,transport,action,comment
R01,SCADA-01,PLC-Filtros,s7,102,tcp,allow,operación
R02,10.10.2.20,Fantasma,modbus,502,tcp,allow,destino no inventariado
R03,any,PLC-Filtros,,102,tcp,allow,regla genérica
R04,SCADA-01,SIS-Cloro,,502,tcp,deny,bloqueo
R05,SCADA-01,SIS-Cloro,,abc,tcp,allow,puerto raro
"""


class ArchitectureTests(TmpDirTest):
    def test_import_demo_architecture(self):
        p = self.write("a.json", json.dumps(ARCHITECTURE))
        m = Model()
        self.assertEqual(import_architecture(p, m), [])
        self.assertEqual((len(m.zones), len(m.assets), len(m.conduits), len(m.flows)), (5, 11, 7, 9))
        self.assertEqual(m.meta["name"], "Distribuidora de ejemplo (ficticia)")
        self.assertTrue(all(f["declared"] and not f["observed"] for f in m.flows.values()))
        self.assertEqual(m.validate(), [])

    def test_flow_with_missing_asset_is_skipped_with_warning(self):
        arch = {"zones": [], "assets": [{"id": "a", "name": "A", "zone": "Z"}],
                "conduits": [], "flows": [{"id": "F1", "src": "a", "dst": "nadie", "port": 1}]}
        warnings = import_architecture(self.write("a.json", json.dumps(arch)), Model())
        self.assertEqual(len(warnings), 1)

    def test_malformed_architecture_raises(self):
        with self.assertRaises(ModelError):
            import_architecture(self.write("a.json", json.dumps({"assets": [{"sin": "id"}]})), Model())


class CsvTests(TmpDirTest):
    def test_assets_and_rules(self):
        m = Model()
        w1 = import_assets_csv(self.write("activos.csv", ACTIVOS), m)
        w2 = import_rules_csv(self.write("reglas.csv", REGLAS), m)
        self.assertEqual(len(w1), 1)                              # la fila sin nombre
        self.assertEqual(m.assets["plc-filtros"]["zone"], "celda-filtrado")
        self.assertEqual(m.assets["plc-filtros"]["level"], 1)     # inferido por tipo
        self.assertNotIn("zone", m.assets["sis-cloro"])
        # R01 y R02 válidas; R03 genérica se omite; R04 es denegación; R05 puerto no numérico
        self.assertEqual({f["id"] for f in m.flows.values()}, {"R01", "R02", "R05"})
        self.assertIn("fantasma", m.assets)                       # destino creado sin zona
        self.assertEqual(m.flows["R05"]["port"], 0)
        text = "\n".join(w2)
        for needle in ("genérico", "no está en el inventario", "denegación", "no numérico"):
            self.assertIn(needle, text)


class OtscopeJsonTests(TmpDirTest):
    def test_import_report(self):
        d = {"dispositivos": [{"ip": "10.0.0.1", "protocolos": ["Modbus"], "paquetes": 5},
                              {"ip": "aa:bb:cc:dd:ee:ff", "protocolos": ["GOOSE"], "paquetes": 1}],
             "hallazgos": [{"severidad": "alta", "protocolo": "Modbus", "titulo": "Escritura",
                            "origen": "10.0.0.9", "destino": "10.0.0.1"},
                           {"severidad": "media", "protocolo": "S7comm (Siemens)", "titulo": "Recon",
                            "origen": "10.0.0.9", "destino": "10.0.0.2"},
                           {"severidad": "baja", "protocolo": "GOOSE", "titulo": "x",
                            "origen": "aa:bb", "destino": "cc:dd"}]}
        m = Model()
        warnings = import_otscope_json(self.write("o.json", json.dumps(d)), m)
        self.assertTrue(any("parciales" in w for w in warnings))
        self.assertTrue(any("no es una IP" in w for w in warnings))
        self.assertEqual(len(m.assets), 3)
        ports = sorted(f["port"] for f in m.flows.values())
        self.assertEqual(ports, [102, 502])
        f = next(f for f in m.flows.values() if f["port"] == 502)
        self.assertTrue(f["observed"])
        self.assertEqual(f["external_findings"][0]["severity"], "alta")


class CaptureTests(TmpDirTest):
    def test_capture_into_declared_model(self):
        arch = self.write("a.json", json.dumps(ARCHITECTURE))
        pcap = self.path("b.pcap")
        traffic.baseline().write(pcap)
        m = Model()
        import_architecture(arch, m)
        self.assertEqual(import_capture([pcap], m), [])
        self.assertEqual(len(m.assets), 11)                      # no se duplican por IP
        self.assertTrue(all(f["declared"] and f["observed"] for f in m.flows.values()))
        self.assertEqual(m.assets["plc-s7"]["vendor"], "Siemens")
        self.assertEqual(m.assets["gateway"]["role_guess"], "gateway_or_mixed")
        cap = m.meta["captures"][0]
        self.assertEqual(cap["file"], "b.pcap")
        self.assertGreater(cap["ot_packets"], 0)

    def test_incident_creates_unknown_assets_and_writes(self):
        pcap = self.path("i.pcap")
        traffic.incident().write(pcap)
        m = Model()
        import_capture([pcap], m)
        rogue = m.assets["h-10-10-1-99"]
        self.assertEqual(rogue["role_guess"], "master_or_workstation")
        stop = [f for f in m.flows.values() if f["src"] == "h-10-10-1-99" and f["port"] == 102
                and f["answered"]]
        self.assertEqual(stop[0]["state_changing"], 1)           # PLC Stop
        probes = [f for f in m.flows.values() if f["answered"] is False]
        self.assertEqual(len(probes), 3)

    def test_empty_capture_warns(self):
        pcap = self.path("v.pcap")
        traffic.Capture().write(pcap)
        self.assertIn("no se encontró tráfico", import_capture([pcap], Model())[0])
