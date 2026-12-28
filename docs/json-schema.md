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

Strict mode accepts root object schemas with `properties` and `required`, and checks one supported type per property. Root and property schemas may include `title` and `description`. Other constraints, including references and array item schemas, produce an unsupported-constraint reason.

Use strict mode when you want unsupported constraints rejected instead of silently ignored.

## Standards-compliant validation

Set `schema_engine="jsonschema"` and `schema_mode="strict"`, then install the extra. Validation errors surface as `schema:jsonschema:validation_failed#/<schema-path>`.

## Example

```python
from agentguard import GuardSettings, AgentGuard

settings = GuardSettings(schema_mode="strict", schema_engine="subset")
```