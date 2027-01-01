"""Lectura de series de tiempo (CSV) para la detección por proceso.

Un CSV es una entrada no confiable: se limita el tamaño del archivo, la cantidad de filas, de
columnas y de celdas totales; las celdas que no son números finitos quedan como "sin dato" y nunca
rompen la lectura. Solo se guardan las columnas que se piden, para no gastar memoria de más.
"""
import csv
import datetime
import math
import os
import re
from array import array

from ..model import ModelError

MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_ROWS = 2_000_000
MAX_COLS = 500
MAX_CELLS = 40_000_000
MAX_CELL_CHARS = 64
MAX_NAME = 64
NAN = float("nan")


class SeriesError(ModelError):
    pass


class Series:
    def __init__(self, name, times, data, labels):
        self.name = name
        self.times = times          # array('d') de segundos (o índice * paso)
        self.data = data            # {columna: array('d')}, nan = sin dato
        self.labels = labels        # array('b') o None
        self.rows = len(times)


def _clean(name):
    return re.sub(r"[\x00-\x1f\x7f]", "", name).strip()[:MAX_NAME]


def _number(cell):
    if len(cell) > MAX_CELL_CHARS:
        return NAN
    try:
        v = float(cell)
    except ValueError:
        return NAN
    return v if math.isfinite(v) else NAN


def _parse_time(cell, fmt):
    cell = cell.strip()
    if len(cell) > MAX_CELL_CHARS or not cell:
        raise ValueError
    if fmt:
        dt = datetime.datetime.strptime(cell, fmt)
    else:
        try:
            v = float(cell)
        except ValueError:
            v = None
        if v is not None:
            if not math.isfinite(v):
                raise ValueError
            return v
        dt = datetime.datetime.fromisoformat(cell.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.timestamp()


def header_of(path):
    """Nombres de columna de un CSV (para validar invariantes antes de leer todo)."""
    try:
        with open(path, encoding="utf-8-sig", newline="") as f:
            row = next(csv.reader(f), None)
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise SeriesError(f"no se pudo leer {os.path.basename(str(path))}: {exc}") from exc
    if not row:
        raise SeriesError(f"{os.path.basename(str(path))} está vacío")
    return [_clean(c) for c in row[:MAX_COLS + 1]]


def load_series(path, columns=None, time_col=None, time_format=None, step=1.0, label_col=None):
    """Lee `path`. `columns` limita qué columnas guardar (None = todas)."""
    base = os.path.basename(str(path))
    if not isinstance(step, (int, float)) or isinstance(step, bool) or not (0 < step <= 86400):
        raise SeriesError("el paso de tiempo tiene que estar entre 0 y 86400 segundos")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise SeriesError(f"no se pudo abrir {base}: {exc.strerror or exc}") from exc
    if size > MAX_FILE_BYTES:
        raise SeriesError(f"{base} es demasiado grande (máximo {MAX_FILE_BYTES // 2**20} MB)")
    try:
        f = open(path, encoding="utf-8-sig", newline="")
    except OSError as exc:
        raise SeriesError(f"no se pudo abrir {base}: {exc.strerror or exc}") from exc
    with f:
        reader = csv.reader(f)
        try:
            raw = next(reader, None)
            if not raw:
                raise SeriesError(f"{base} está vacío")
            if len(raw) > MAX_COLS:
                raise SeriesError(f"{base} tiene más de {MAX_COLS} columnas")
            names = [_clean(c) for c in raw]
            if len(set(names)) != len(names) or "" in names:
                raise SeriesError(f"{base}: hay columnas repetidas o sin nombre")
            idx = {n: i for i, n in enumerate(names)}
            if time_col is not None and time_col not in idx:
                raise SeriesError(f"{base}: no existe la columna de tiempo '{time_col[:40]}'")
            if label_col is not None and label_col not in idx:
                raise SeriesError(f"{base}: no existe la columna de etiqueta '{label_col[:40]}'")
            want = [n for n in names if n not in (time_col, label_col)] if columns is None else list(dict.fromkeys(columns))
            for n in want:
                if n not in idx:
                    raise SeriesError(f"{base}: falta la columna '{n[:40]}'")
            max_rows = max(1, min(MAX_ROWS, MAX_CELLS // max(1, len(want))))
            times, labels = array("d"), (array("b") if label_col else None)
            data = {n: array("d") for n in want}
            cols = [(n, idx[n]) for n in want]
            t_i, l_i = (idx[time_col] if time_col else None), (idx[label_col] if label_col else None)
            prev = -math.inf
            for n_row, row in enumerate(reader):
                if n_row >= max_rows:
                    raise SeriesError(f"{base} supera el tope de {max_rows} filas para estas columnas")
                if not row:
                    continue
                if t_i is None:
                    ts = len(times) * float(step)
                else:
                    try:
                        ts = _parse_time(row[t_i], time_format)
                    except (ValueError, IndexError, OverflowError, OSError):
                        raise SeriesError(f"{base}, fila {n_row + 2}: tiempo ilegible") from None
                if ts < prev:
                    raise SeriesError(f"{base}, fila {n_row + 2}: el tiempo no es creciente")
                prev = ts
                times.append(ts)
                n = len(row)
                for name, i in cols:
                    data[name].append(_number(row[i]) if i < n else NAN)
                if labels is not None:
                    v = _number(row[l_i]) if l_i < n else NAN
                    labels.append(1 if (v == v and v != 0) else 0)
        except csv.Error as exc:
            raise SeriesError(f"{base}: CSV mal formado ({exc})") from exc
        except UnicodeDecodeError:
            raise SeriesError(f"{base} no es un texto UTF-8 válido") from None
        except MemoryError:
            raise SeriesError(f"{base}: no hay memoria suficiente para leerlo") from None
    if len(times) < 2:
        raise SeriesError(f"{base}: hacen falta al menos 2 filas con datos")
    return Series(base, times, data, labels)
