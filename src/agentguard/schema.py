"""JSON-schema style tool argument checks."""

from __future__ import annotations

from typing import Any

_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "array": (list,),
    "object": (dict,),
}


def schema_problem(tool: dict[str, Any], args: dict[str, Any]) -> str | None:
    """Return the first argument-schema violation, or None."""
    params = tool.get("parameters") or {}
    properties = params.get("properties") or {}
    for name in params.get("required") or []:
        if name not in args:
            return f"missing_argument:{name}"
    for name, value in args.items():
        if name not in properties:
            return f"unexpected_argument:{name}"
        allowed = _TYPES.get(str(properties[name].get("type")))
        if allowed and (not isinstance(value, allowed) or (isinstance(value, bool) and bool not in allowed)):
            return f"wrong_type:{name}"
    return None
