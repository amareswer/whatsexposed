"""TOML parsing without a dependency.

Python 3.11+ uses the standard library `tomllib`. Older Pythons use a vendored, unmodified copy of `tomli` (the project
`tomllib` was taken from; MIT licence, see `_vendor/`), so both paths implement the same TOML 1.0 parser rather than a
hand-written one. Malformed input raises TomlError.
"""

from __future__ import annotations

from typing import Any, Dict

try:  # pragma: no cover - which branch runs depends on the Python version
    import tomllib as _tomllib  # type: ignore[import-not-found]
except ImportError:  # Python < 3.11
    from ._vendor import tomli as _tomllib  # type: ignore[no-redef]


class TomlError(ValueError):
    pass


def loads(text: str) -> Dict[str, Any]:
    try:
        return _tomllib.loads(text)
    except (_tomllib.TOMLDecodeError, RecursionError, ValueError) as exc:
        raise TomlError(str(exc))


def loads_vendored(text: str) -> Dict[str, Any]:
    """The vendored parser regardless of Python version (used by tests to compare it with tomllib)."""
    from ._vendor import tomli
    try:
        return tomli.loads(text)
    except (tomli.TOMLDecodeError, RecursionError, ValueError) as exc:
        raise TomlError(str(exc))
