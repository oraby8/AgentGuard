# JSON Schema support

AgentGuard validates tool arguments against each tool’s `parameters` object.

## Engines

| `GuardSettings.schema_engine` | Behavior |
|-------------------------------|----------|
| `subset` (default) | Built-in validator, zero dependencies |
| `jsonschema` | Optional `jsonschema` package (`pip install agentguard[jsonschema]`) |

## Subset mode (`schema_mode=subset`)

Supported per property:

- `type`: `string`, `integer`, `number`, `boolean`, `array`, `object`
- `required` array on the root parameter object
- `properties` map (one level of typing; nested objects are typed as `object` only)

Violations return `schema:missing_argument:*`, `schema:unexpected_argument:*`, or `schema:wrong_type:*`.

## Strict mode (`schema_mode=strict`)

Before argument checking, the parameter schema is scanned for unsupported keywords (for example `enum`, `pattern`, `format`, `minimum`, `maxLength`, compositors). The first hit returns `schema:unsupported_constraint:<key>`.

Use strict mode when you want unsupported constraints rejected instead of silently ignored.

## Standards-compliant validation

Set `schema_engine="jsonschema"` and `schema_mode="strict"`, then install the extra. Validation errors surface as `schema:jsonschema:<message>`.

## Example

```python
from agentguard import GuardSettings, AgentGuard

settings = GuardSettings(schema_mode="strict", schema_engine="subset")
```