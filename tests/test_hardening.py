"""Entradas hostiles o corruptas: todo tiene que terminar en un error claro, nunca en un traceback."""
import copy
import json
import random
import unittest

from atalaya import demo, grid
from atalaya.cli import main
from atalaya.engines import run_engines
from atalaya.importers import import_architecture, import_functions, import_process
from atalaya.model import Model, ModelError
from atalaya.render import render_html

from helpers import TmpDirTest

JUNK = [None, 5, -1, 1e308, "x" * 600, [], {}, [1], {"a": 1}, True, "10.0.0.1", float("inf")]


def _swap(obj, rng):
    """Cambia valores por otros de distinto tipo."""
    if isinstance(obj, dict):
        out = {k: _swap(v, rng) for k, v in obj.items()}
        if out and rng.random() < 0.25:
            out[rng.choice(list(out))] = rng.choice(JUNK)
        return out
    if isinstance(obj, list):
        out = [_swap(v, rng) for v in obj]
        if out and rng.random() < 0.25:
            out[rng.randrange(len(out))] = rng.choice(JUNK)
        return out
    return obj


class LoaderTests(TmpDirTest):
    def test_deeply_nested_json_is_an_error_not_a_crash(self):
        path = self.write("deep.json", "[" * 100000 + "]" * 100000)
        with self.assertRaises(ModelError):
            Model.load(path)
        with self.assertRaises(ModelError):
            import_functions(path, Model())
        with self.assertRaises(ModelError):
            import_process(path, Model())
        self.assertEqual(main(["validate", "-m", path]), 2)

    def test_invalid_utf8_is_an_error(self):
        path = self.path("bin.json")
        with open(path, "wb") as f:
            f.write(b"\xff\xfe{\x00")
        with self.assertRaises(ModelError):
            Model.load(path)
        self.assertEqual(main(["validate", "-m", path]), 2)

    def test_model_shape_errors(self):
        base = {"schema": "atalaya.plant/1"}
        bad = [
            dict(base, assets=[{"id": "a", "sources": [["x"]]}]),
            dict(base, assets=[{"id": "a", "ip": 5}]),
            dict(base, assets=[{"id": ["a"]}]),
            dict(base, zones=[{"id": "z", "cidrs": "10.0.0.0/8"}]),
            dict(base, flows=[{"id": "f", "src": "a", "dst": "b", "port": float("inf")}]),
            dict(base, flows=[{"id": "f", "src": "a", "dst": "b", "functions": {"x": 1}, "sources": 3}]),
            dict(base, conduits=[{"id": "c", "from": "a", "to": "b", "port": True}]),
            dict(base, meta=[]),
            dict(base, zones={"a": 1}),
            [1, 2],
        ]
        for data in bad:
            with self.subTest(data=str(data)[:60]), self.assertRaises(ModelError):
                Model(data)

    def test_port_range(self):
        m = Model()
        for bad in (70000, -1, float("inf"), float("nan"), "abc", True):
            with self.subTest(port=bad), self.assertRaises(ModelError):
                m.add_conduit("A", "B", port=bad)
        self.assertEqual(m.add_conduit("A", "B", port="502"), "C1")

    def test_architecture_with_wrong_types_is_a_model_error(self):
        arch = copy.deepcopy(demo.ARCHITECTURE)
        arch["zones"][0]["purdue"] = True
        arch["assets"][0]["ip"] = {"x": 1}
        with self.assertRaises((ModelError, KeyError)):
            import_architecture(self.write("a.json", json.dumps(arch)), Model())


class ProcessHardeningTests(unittest.TestCase):
    ASSETS = {"plc-1"}

    def test_hostile_process_never_raises(self):
        grid_spec = copy.deepcopy(demo.PROCESS["grid"])
        cases = [
            {"grid": grid_spec, "bindings": [{"asset": {"x": 1}, "trips": ["line:L1"]}]},
            {"grid": grid_spec, "bindings": [{"asset": "plc-1", "trips": [{"a": 1}, ["b"], None]}]},
            {"grid": grid_spec, "bindings": [{"asset": "plc-1", "trips": "line:L1"}]},
            {"grid": grid_spec, "bindings": "no"},
            {"grid": grid_spec, "bindings": [5]},
            {"grid": grid_spec, "entries": [{"a": 1}]},
            {"grid": grid_spec, "entries": 7},
            {"grid": grid_spec, "limits": [1]},
            {"grid": grid_spec, "limits": {"vm_min": float("nan")}},
            {"grid": grid_spec, "assumptions": "x"},
            {"grid": grid_spec, "assumptions": {"max_hops": 10 ** 9}},
            {"grid": grid_spec, "assumptions": {"max_hops": True}},
            {"grid": grid_spec, "assumptions": {"same_zone": "si"}},
            {"grid": {"builtin": ["cigre_mv"]}},
            {"grid": {"builtin": {"x": 1}}},
            {"grid": 5}, {"kind": ["power"], "grid": grid_spec}, {"grid": dict(grid_spec, buses={"a": 1})},
            {"grid": dict(grid_spec, buses=[{"id": ["B"], "vn_kv": 1}])},
            {"grid": dict(grid_spec, lines=[{"id": {"a": 1}, "from": ["MT"], "to": {"x": 1}}])},
            {"grid": dict(grid_spec, loads="nada")},
            {"grid": dict(grid_spec, schema={"x": 1})},
        ]
        for proc in cases:
            with self.subTest(proc=str(proc)[:80]):
                self.assertTrue(grid.check_process(proc, self.ASSETS))

    @unittest.skipUnless(grid.available(), "pandapower no está instalado")
    def test_non_finite_and_non_positive_numbers_are_rejected(self):
        for field, value in (("length_km", 0), ("length_km", float("inf")), ("max_i_ka", -1),
                             ("x_ohm_per_km", float("nan")), ("r_ohm_per_km", "1"), ("length_km", True)):
            spec = copy.deepcopy(demo.PROCESS["grid"])
            spec["lines"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(grid.ProcessError):
                grid.build_grid(spec)
        spec = copy.deepcopy(demo.PROCESS["grid"])
        spec["trafos"][0]["sn_mva"] = 0
        with self.assertRaises(grid.ProcessError):
            grid.build_grid(spec)

    def test_size_limits(self):
        spec = copy.deepcopy(demo.PROCESS["grid"])
        spec["loads"] = [{"id": f"l{i}", "bus": "MT", "p_mw": 1} for i in range(grid.MAX_ELEMENTS + 1)]
        self.assertTrue(any("demasiados" in p for p in grid.check_spec(spec)))


class RandomizedTests(TmpDirTest):
    """Una tanda corta y determinista de entradas corrompidas. La tanda larga está en el CI de seguridad."""

    def test_mutated_models_fail_cleanly(self):
        rng = random.Random(1234)
        d = self.path("d")
        demo.build(d, log=lambda *_: None)
        with open(f"{d}/incident-model.json", encoding="utf-8") as f:
            good = json.load(f)
        for _ in range(120):
            data = _swap(good, rng)
            try:
                m = Model(data)
                m.validate()
                render_html(m, run_engines(m))
            except ModelError:
                pass


if __name__ == "__main__":
    unittest.main()
