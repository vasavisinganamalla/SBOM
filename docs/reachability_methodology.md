# Static reachability

Given `--source` or a local repository scan, Sentinel can record package imports and direct calls to explicitly curated affected symbols. These observations support `potentially_reachable`. Findings with insufficient evidence retain `unknown`.

Add `advisory_symbols` to the package record in the health JSON. Use published advisory IDs or aliases as keys. Python uses dotted names such as `example.parsers.parse`. JavaScript uses the literal module specifier followed by a hash and an export name, such as `@scope/example#parse`. Use `#default` for a default export.

```json
{
  "pkg:pypi/example@1.0": {
    "python_import_name": "example",
    "advisory_symbols": {
      "EXAMPLE-ADVISORY": ["example.parsers.parse"]
    }
  }
}
```

Supply curated mappings only when you have verified the package and affected symbols against the publisher's evidence. Each call site records the relative file, line, and symbol. A call site is static evidence. Runtime execution depends on whether the application loads that module and reaches the call.

The scope covers standalone module-level calls through direct Python imports and JavaScript ES module imports. Nested calls, computed properties, dynamic bindings, call graphs across files, and CommonJS symbol resolution remain outside the current scope. For dashboard scans, set `SENTINEL_SOURCE_MAP` on the worker to a JSON file mapping API project IDs to local absolute directories, and configure `SENTINEL_HEALTH` with the same curated mappings. The worker reads only paths supplied by the local operator. CLI reports also include the source evidence.
