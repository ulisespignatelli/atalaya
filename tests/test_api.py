import os
import tempfile
import unittest

try:
    from fastapi.testclient import TestClient
    HAVE_API = True
except (ImportError, RuntimeError):  # el extra [api] y httpx2 (solo para tests) son opcionales
    HAVE_API = False

from atalaya.model import Model


def _model():
    from atalaya.demo import build
    out = tempfile.mkdtemp()
    build(out, "es", log=lambda *_: None)
    return Model.load(os.path.join(out, "incident-model.json"))


@unittest.skipUnless(HAVE_API, "faltan fastapi o httpx2 (pip install 'atalaya[api]' httpx2)")
class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from atalaya.api import create_app
        cls.model = _model()
        cls.app = create_app(cls.model)
        cls.c = TestClient(cls.app, base_url="http://localhost")

    def test_health(self):
        r = self.c.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")

    def test_plant_y_resultados(self):
        plant = self.c.get("/api/plant").json()["plant"]
        self.assertEqual(len(plant["assets"]), len(self.model.assets))
        self.assertNotIn("process", plant)
        self.assertNotIn("detections", plant)
        res = self.c.get("/api/results").json()
        self.assertEqual(res["summary"]["assets"], len(self.model.assets))
        self.assertIn("isolation", res["engines"])
        self.assertEqual(res["engines"]["detection"]["extra"]["kind"], "detection")
        self.assertEqual(len(res["engines"]["detection"]["findings"]), 4)

    def test_cabeceras_de_seguridad(self):
        r = self.c.get("/api/health")
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])

    def test_solo_lectura(self):
        for method in ("post", "put", "delete", "patch"):
            r = getattr(self.c, method)("/api/plant")
            self.assertEqual(r.status_code, 405, method)

    def test_sin_documentacion_por_defecto(self):
        self.assertEqual(self.c.get("/docs").status_code, 404)
        self.assertEqual(self.c.get("/openapi.json").status_code, 404)

    def test_host_no_permitido(self):
        evil = TestClient(self.app, base_url="http://evil.example")
        self.assertEqual(evil.get("/api/health").status_code, 400)

    def test_cors(self):
        ok = self.c.get("/api/health", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(ok.headers.get("access-control-allow-origin"), "http://localhost:5173")
        self.assertNotIn("access-control-allow-credentials", ok.headers)
        bad = self.c.get("/api/health", headers={"Origin": "http://evil.example"})
        self.assertNotIn("access-control-allow-origin", bad.headers)

    def test_origenes_invalidos(self):
        from atalaya.api import create_app
        for bad in ("*", "http://*.x.com", "javascript:alert(1)", "http://a/b", ""):
            with self.assertRaises(RuntimeError):
                create_app(self.model, origins=[bad])
        create_app(self.model, origins=None)

    def test_runbook(self):
        r = self.c.get("/api/runbook", params={"zone": "DMZ"})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertIn("DMZ", body["label"])
        self.assertIn("#", body["markdown"])

    def test_runbook_errores(self):
        self.assertEqual(self.c.get("/api/runbook").status_code, 404)  # nada que aislar
        self.assertEqual(self.c.get("/api/runbook", params={"zone": "NOEXISTE"}).status_code, 404)
        self.assertEqual(self.c.get("/api/runbook", params={"zone": "x" * 500}).status_code, 422)
        self.assertEqual(self.c.get("/api/runbook", params={"zone": "a\x00b"}).status_code, 422)
        many = [("asset", f"a{i}") for i in range(60)]
        self.assertEqual(self.c.get("/api/runbook", params=many).status_code, 422)

    def test_errores_sin_fugas(self):
        r = self.c.get("/api/runbook", params={"zone": "../../etc/passwd"})
        self.assertEqual(r.status_code, 404)
        self.assertNotIn("passwd", r.text.replace("../../etc/passwd", ""))
        self.assertNotIn("Traceback", r.text)


if __name__ == "__main__":
    unittest.main()
