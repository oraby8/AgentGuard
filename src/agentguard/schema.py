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

_UNSUPPORTED_SCHEMA_KEYS = frozenset(
    {
        "additionalProperties",
        "allOf",
        "anyOf",
        "const",
        "contains",
        "default",
        "definitions",
        "$defs",
        "dependencies",
        "dependentRequired",
        "dependentSchemas",
        "enum",
        "exclusiveMaximum",
        "exclusiveMinimum",
        "format",
        "if",
        "maxItems",
        "maxLength",
        "maxProperties",
        "maximum",
        "minItems",
        "minLength",
        "minProperties",
        "minimum",
        "multipleOf",
        "not",
        "oneOf",
        "pattern",
        "patternProperties",
        "propertyNames",
        "then",
        "uniqueItems",
    }
)


def schema_definition_problems(schema: dict[str, Any], *, mode: SchemaMode) -> str | None:
    """Return first unsupported construct in strict mode."""
    if mode != "strict":
        return None
    for key in schema:
        if key in _UNSUPPORTED_SCHEMA_KEYS:
            return f"unsupported_constraint:{key}"
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            if isinstance(sub, dict):
                problem = schema_definition_problems(sub, mode=mode)
                if problem:
                    return f"{name}.{problem}"
    items = schema.get("items")
    if isinstance(items, dict):
        problem = schema_definition_problems(items, mode=mode)
        if problem:
            return f"items.{problem}"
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
        return f"jsonschema:{error.message}"
    return None
