"""JSON Schema subset validation for tool arguments."""

from __future__ import annotations

from typing import Any, Literal

SchemaMode = Literal["subset", "strict"]

_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "array": (list,),
    "object": (dict,),
}

_ANNOTATIONS = {"title", "description"}


def schema_definition_problems(schema: dict[str, Any], *, mode: SchemaMode) -> str | None:
    """Reject shapes the single-level object validator cannot enforce."""
    if mode != "strict":
        return None
    for key in schema:
        if key not in {"type", "properties", "required"} | _ANNOTATIONS:
            return f"unsupported_constraint:{key}"
    if schema.get("type", "object") != "object":
        return "unsupported_constraint:type"
    required = schema.get("required", [])
    if not isinstance(required, list) or not all(isinstance(key, str) for key in required):
        return "unsupported_constraint:required"
    properties = schema.get("properties", {})
    if not isinstance(properties, dict):
        return "unsupported_constraint:properties"
    for name, definition in properties.items():
        if not isinstance(definition, dict):
            return f"{name}.unsupported_constraint:property_schema"
        for key in definition:
            if key != "type" and key not in _ANNOTATIONS:
                return f"{name}.unsupported_constraint:{key}"
        if "type" in definition:
            kind = definition["type"]
            if not isinstance(kind, str) or kind not in _TYPES:
                return f"{name}.unsupported_constraint:type"
    return None


def schema_problem(
    tool: dict[str, Any],
    args: dict[str, Any],
    *,
    mode: SchemaMode = "subset",
) -> str | None:
    params = tool.get("parameters") or {}
    if mode == "strict":
        unsupported = schema_definition_problems(params, mode=mode)
        if unsupported:
            return unsupported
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


def validate_with_jsonschema(tool: dict[str, Any], args: dict[str, Any]) -> str | None:
    """Optional standards-compliant validation when `jsonschema` is installed."""
    try:
        import jsonschema
    except ImportError as error:
        raise RuntimeError("install agentguard[jsonschema] for standards-compliant validation") from error
    try:
        jsonschema.validate(instance=args, schema=tool.get("parameters") or {})
    except jsonschema.ValidationError as error:
        path = "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in error.absolute_schema_path)
        return f"jsonschema:validation_failed#/{path}"
    return None
