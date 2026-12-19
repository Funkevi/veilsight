"""Read Zeek logs (TSV or JSON lines, plain or gzipped) into pandas DataFrames.

Only metadata is read. Nothing here needs, or could use, decrypted payloads.
"""
from __future__ import annotations

import gzip
import io
import json
from pathlib import Path

import numpy as np
import pandas as pd

RENAME = {
    "id.orig_h": "src",
    "id.orig_p": "sport",
    "id.resp_h": "dst",
    "id.resp_p": "dport",
}

NUMERIC = {
    "conn": ["ts", "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
             "orig_ip_bytes", "resp_ip_bytes", "missed_bytes", "sport", "dport"],
    "ssl": ["ts", "sport", "dport"],
    "dns": ["ts", "sport", "dport", "qtype", "rcode"],
}

# Columns each log must have after loading; missing ones are created empty so
# feature code never has to special-case a sensor that logs less.
REQUIRED = {
    "conn": ["ts", "uid", "src", "sport", "dst", "dport", "proto", "service", "duration",
             "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "conn_state",
             "spl", "spt"],
    "ssl": ["ts", "uid", "src", "dst", "dport", "version", "server_name", "established",
            "ja4", "ja4s", "validation_status", "next_protocol"],
    "dns": ["ts", "uid", "src", "dst", "query", "qtype_name", "rcode_name", "answers"],
}


def _open(path: Path):
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def _read_tsv(fh, first_line: str) -> pd.DataFrame:
    sep, fields, unset, empty = "\t", None, "-", "(empty)"
    set_sep = ","
    rows: list[list[str]] = []
    line = first_line
    while line:
        line = line.rstrip("\n")
        if line.startswith("#"):
            key, _, rest = line[1:].partition(sep if not line.startswith("#separator") else " ")
            if key == "separator":
                sep = rest.encode().decode("unicode_escape")
            elif key == "set_separator":
                set_sep = rest
            elif key == "fields":
                fields = rest.split(sep)
            elif key == "unset_field":
                unset = rest
            elif key == "empty_field":
                empty = rest
        elif line and fields:
            rows.append(line.split(sep))
        line = fh.readline()
    if fields is None:
        return pd.DataFrame()
    df = pd.DataFrame(rows, columns=fields)
    df = df.replace({unset: np.nan, empty: ""})
    # vector/set fields (e.g. spl, answers) arrive comma separated in TSV
    for col in ("spl", "spt", "answers", "TTLs"):
        if col in df:
            df[col] = df[col].map(lambda v: v.split(set_sep) if isinstance(v, str) and v else [])
    return df


def _read_json(fh, first_line: str) -> pd.DataFrame:
    records = []
    line = first_line
    while line:
        line = line.strip()
        if line:
            records.append(json.loads(line))
        line = fh.readline()
    return pd.DataFrame.from_records(records)


def read_log(path: str | Path, kind: str | None = None) -> pd.DataFrame:
    """Load one Zeek log. ``kind`` is conn, ssl or dns; inferred from the file name if omitted."""
    path = Path(path)
    kind = kind or path.name.split(".")[0]
    with _open(path) as fh:
        first = fh.readline()
        while first and not first.strip():
            first = fh.readline()
        df = _read_json(fh, first) if first.lstrip().startswith("{") else _read_tsv(fh, first)
    return normalise(df, kind)


def normalise(df: pd.DataFrame, kind: str) -> pd.DataFrame:
    df = df.rename(columns=RENAME).copy()
    for col in REQUIRED.get(kind, []):
        if col not in df:
            df[col] = np.nan
    for col in NUMERIC.get(kind, []):
        if col in df:
            df[col] = pd.to_numeric(df[col], errors="coerce")
    if "ts" in df:
        ts = df["ts"]
        if not pd.api.types.is_numeric_dtype(ts):  # ISO8601 JSON timestamps
            df["ts"] = pd.to_datetime(ts, utc=True).astype("int64") / 1e9
    for col in ("spl", "spt"):
        if col in df:
            df[col] = df[col].map(_as_int_list)
    if kind == "ssl" and "established" in df:
        df["established"] = df["established"].map(lambda v: str(v).lower() in ("t", "true", "1"))
    return df.sort_values("ts").reset_index(drop=True) if "ts" in df and len(df) else df


def _as_int_list(v) -> list[int]:
    if isinstance(v, (list, tuple, np.ndarray)):
        return [int(float(x)) for x in v if str(x) not in ("", "-")]
    if isinstance(v, str) and v:
        return [int(float(x)) for x in v.split(",") if x not in ("", "-")]
    return []


def load_dir(directory: str | Path) -> dict[str, pd.DataFrame]:
    """Load conn, ssl and dns logs from a Zeek log directory (rotated files are concatenated)."""
    directory = Path(directory)
    out: dict[str, pd.DataFrame] = {}
    for kind in ("conn", "ssl", "dns"):
        files = sorted(p for p in directory.glob(f"{kind}*.log*") if p.is_file())
        frames = [read_log(p, kind) for p in files]
        frames = [f for f in frames if len(f)]
        out[kind] = (pd.concat(frames, ignore_index=True).sort_values("ts").reset_index(drop=True)
                     if frames else normalise(pd.DataFrame(), kind))
    return out
