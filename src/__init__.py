"""
==============================================================================
Module Name:   __init__.py
Description:   Source module __init__.py.
Author:        Mai Tan Duc <ducmai.network@gmail.com>
Created:       2026-10-10
Version:       1.0.0
License:       MIT
==============================================================================
Usage:         python3 __init__.py [options]
Notes:         Requires Python 3.8+
==============================================================================
"""

from __future__ import annotations

import ipaddress
import os
import tempfile
from pathlib import Path
from typing import Any

__version__ = "1.0.0"


def parse_bool(value: Any, default: bool = False) -> bool:
    """Parse booleans from YAML values or string flags."""
    if value is None:
        return default
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("true", "1", "yes", "on"):
            return True
        if norm in ("false", "0", "no", "off", ""):
            return False
        return default
    return bool(value)


#: Transit-network nodes are keyed by the DR's interface address. A router-ID can
#: legitimately equal that same address (RID = highest interface IP when no
#: loopback exists), so networks get a prefix to keep the two ID spaces apart.
#: No colon is used on purpose: Graphviz would read it as a port separator.
NETWORK_ID_PREFIX = "net-"


class TrackerError(Exception):
    """Base class for expected, user-reportable failures in any pipeline stage."""


def network_node_id(address: str) -> str:
    """Return the graph node ID for a transit network whose DR interface is ``address``."""
    return f"{NETWORK_ID_PREFIX}{address}"


def node_sort_key(node_id: str) -> tuple:
    """Sort key giving a stable, human-friendly order: routers first, then networks,
    each in numeric IP order (non-IP IDs fall back to string order)."""
    text = str(node_id)
    kind = 0
    if text.startswith(NETWORK_ID_PREFIX):
        kind, text = 1, text[len(NETWORK_ID_PREFIX) :]
    try:
        return (kind, 0, int(ipaddress.ip_address(text)), "")
    except ValueError:
        return (kind, 1, 0, text)


def atomic_write_text(
    path: str | os.PathLike,
    text: str,
    encoding: str = "utf-8",
    *,
    mode: int | None = None,
) -> Path:
    """Write ``text`` to ``path`` so a reader never sees a half-written file.

    The text goes to a unique temporary file in the same directory first and is then
    moved over ``path`` with ``os.replace`` (atomic on the same filesystem). The parent
    directory is created if needed; a failed write leaves no temp file behind.

    Raises:
        OSError: If the file cannot be written or moved.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding=encoding,
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(text)
            handle.flush()
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise
    return path
