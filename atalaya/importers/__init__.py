"""Importadores: cada uno lee una fuente de evidencia y llena el modelo de planta.

Todos tienen la forma `importar(ruta, modelo) -> list[str]` y devuelven avisos.
"""
from .architecture import import_architecture
from .capture import import_capture
from .csvfiles import import_assets_csv, import_rules_csv
from .otscope_json import import_otscope_json
from .functions import import_functions
from .process import import_process

__all__ = ["import_architecture", "import_capture", "import_assets_csv",
           "import_rules_csv", "import_otscope_json", "import_process", "import_functions"]
