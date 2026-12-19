import json
import unittest

from atalaya import purdue
from atalaya.model import SCHEMA, Model, ModelError, slug

from helpers import TmpDirTest


class PurdueTests(unittest.TestCase):
    def test_rank(self):
        self.assertEqual(purdue.rank("Nivel 4"), 4)
        self.assertEqual(purdue.rank("Niveles 1-2"), 2)
        self.assertEqual(purdue.rank("Niveles 0-1"), 1)
        self.assertEqual(purdue.rank("Nivel 3.5"), 3.5)
        self.assertEqual(purdue.rank("Terceros"), 5)
        self.assertIsNone(purdue.rank(""))
        self.assertIsNone(purdue.rank("sin datos"))

    def test_infer_level_uses_whole_words(self):
        self.assertEqual(purdue.infer_level("PLC"), 1)
        self.assertEqual(purdue.infer_level("Servidor SCADA"), 2)
        self.assertEqual(purdue.infer_level("PC de oficina"), 4)
        self.assertEqual(purdue.infer_level("Pasarela de protocolo"), 3.5)
        self.assertEqual(purdue.infer_level("Inversor"), 0)
        self.assertEqual(purdue.infer_level("Servicio en la nube"), 5)
        # "sis" está en "sistema" pero no debe contar como SIS
        self.assertIsNone(purdue.infer_level("Sistema de gestión"))
        self.assertIsNone(purdue.infer_level(""))


class ModelTests(TmpDirTest):
    def test_slug(self):
        self.assertEqual(slug("Celda Filtrado"), "celda-filtrado")
        self.assertEqual(slug("Estación de ingeniería"), "estacion-de-ingenieria")
        self.assertEqual(slug("???"), "x")

    def test_upsert_asset_merges_by_ip_and_declared_wins(self):
        m = Model()
        a = m.upsert_asset(id="plc-1", ip="10.0.0.1", source="arq:x", name="PLC 1", type="PLC")
        b = m.upsert_asset(ip="10.0.0.1", source="captura:y", name="otro", mac="aa:bb", protocols=["modbus"])
        self.assertEqual(a, b)
        rec = m.assets[a]
        self.assertEqual(rec["name"], "PLC 1")           # el dato declarado no se pisa
        self.assertEqual(rec["mac"], "aa:bb")            # lo vacío se completa
        self.assertEqual(rec["sources"], ["arq:x", "captura:y"])
        self.assertEqual(len(m.assets), 1)

    def test_unique_ids_and_default_id(self):
        m = Model()
        self.assertEqual(m.upsert_asset(ip="10.0.0.9"), "h-10-0-0-9")
        self.assertEqual(m.upsert_asset(id="x", name="A"), "x")
        self.assertEqual(m.upsert_asset(id="x", name="B"), "x")   # mismo id, mismo activo

    def test_find_asset_by_id_ip_or_name(self):
        m = Model()
        m.upsert_asset(id="plc-1", ip="10.0.0.1", name="PLC Bombas")
        for ref in ("plc-1", "10.0.0.1", "plc bombas", "PLC-Bombas"):
            self.assertEqual(m.find_asset(ref), "plc-1")
        self.assertIsNone(m.find_asset("nada"))

    def test_upsert_flow_merges_evidence(self):
        m = Model()
        m.upsert_asset(id="a", ip="1.1.1.1")
        m.upsert_asset(id="b", ip="2.2.2.2")
        f1 = m.upsert_flow("a", "b", 502, protocol="modbus", declared=True, source="arq")
        f2 = m.upsert_flow("a", "b", 502, observed=True, answered=True, state_changing=2,
                           functions={"Write Single Register": 2}, source="cap")
        self.assertEqual(f1, f2)
        f = m.flows[f1]
        self.assertTrue(f["declared"] and f["observed"] and f["answered"])
        self.assertEqual(f["state_changing"], 2)
        self.assertEqual(f["functions"], {"Write Single Register": 2})
        self.assertEqual(f["sources"], ["arq", "cap"])

    def test_assign_zones_longest_prefix_wins_and_explicit_kept(self):
        m = Model()
        m.upsert_zone("ANCHA", cidrs=["10.0.0.0/16"])
        m.upsert_zone("ANGOSTA", cidrs=["10.0.1.0/24"])
        m.upsert_asset(id="a", ip="10.0.1.5")
        m.upsert_asset(id="b", ip="10.0.9.5")
        m.upsert_asset(id="c", ip="10.0.1.6", zone="ANCHA")
        m.upsert_asset(id="d", ip="192.168.0.1")
        self.assertEqual(m.assign_zones(), 2)
        self.assertEqual(m.assets["a"]["zone"], "ANGOSTA")
        self.assertEqual(m.assets["b"]["zone"], "ANCHA")
        self.assertEqual(m.assets["c"]["zone"], "ANCHA")
        self.assertNotIn("zone", m.assets["d"])

    def test_infer_levels_marks_inferred_zone_level(self):
        m = Model()
        m.upsert_zone("CTRL")
        m.upsert_asset(id="p", zone="CTRL", type="PLC")
        m.infer_levels()
        self.assertEqual(m.assets["p"]["level"], 1)
        self.assertEqual(m.zones["CTRL"]["purdue"], "Nivel 1")
        self.assertTrue(m.zones["CTRL"]["purdue_inferred"])

    def test_find_conduit_port_rules(self):
        m = Model()
        m.add_conduit("A", "B", 502, "modbus")
        m.add_conduit("A", "C", 0, "")
        self.assertIsNotNone(m.find_conduit("A", "B", 502))
        self.assertIsNone(m.find_conduit("A", "B", 102))
        self.assertIsNotNone(m.find_conduit("A", "B", 0))       # puerto desconocido
        self.assertIsNotNone(m.find_conduit("A", "C", 9999))    # conducto sin puerto
        self.assertIsNone(m.find_conduit("B", "A", 502))        # dirección importa

    def test_validate_reports_dangling_references(self):
        m = Model()
        m.upsert_zone("Z", cidrs=["no-es-cidr"])
        m.upsert_asset(id="a", zone="NOEXISTE")
        m.upsert_flow("a", "fantasma", 1)
        m.add_conduit("Z", "OTRA", 1)
        text = "\n".join(m.validate())
        for needle in ("zona inexistente: NOEXISTE", "activo inexistente: fantasma",
                       "zona inexistente: OTRA", "subred inválida"):
            self.assertIn(needle, text)

    def test_save_load_roundtrip_is_stable(self):
        m = Model()
        m.meta["name"] = "x"
        m.upsert_zone("Z", name="Zona", cidrs=["10.0.0.0/24"])
        m.upsert_asset(id="a", ip="10.0.0.2", zone="Z", name="Ä")
        m.upsert_asset(id="b", ip="10.0.0.10", zone="Z")
        m.upsert_flow("a", "b", 502, declared=True)
        p = self.path("m.json")
        m.save(p)
        with open(p, encoding="utf-8") as fh:
            first = fh.read()
        Model.load(p).save(p)
        with open(p, encoding="utf-8") as fh:
            self.assertEqual(first, fh.read())
        self.assertEqual(json.loads(first)["schema"], SCHEMA)
        # orden numérico por IP: .2 antes que .10
        self.assertEqual([a["id"] for a in json.loads(first)["assets"]], ["a", "b"])

    def test_bad_files_raise_modelerror(self):
        with self.assertRaises(ModelError):
            Model({"schema": "otra/9"})
        with self.assertRaises(ModelError):
            Model({"schema": SCHEMA, "zones": [{"sin_id": 1}]})
        p = self.write("roto.json", "{no es json")
        with self.assertRaises(ModelError):
            Model.load(p)
