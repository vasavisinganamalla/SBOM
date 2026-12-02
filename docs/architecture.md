# System architecture

```mermaid
flowchart TD
    A[SBOM upload or local Syft scan] --> B[CycloneDX and SPDX ingestion]
    B --> C[Offline OSV, KEV and EPSS matching]
    B --> D[Dependency paths and optional Python or JavaScript imports]
    B --> E[Optional curated package health snapshot]
    C --> F[Finding evidence and feature assembly]
    D --> F
    E --> F
    F --> G[CVSS, weighted baseline or maintenance rank sum]
    F --> H[XGBoost and TreeSHAP]
    G --> I[Investigation queue]
    H --> I
    I --> J[FastAPI and SQLite]
    J --> K[React dashboard, JSON export and human review]
```

Source records retain snapshot file timestamps and publisher details where provided. The weighted baseline currently uses CVSS, EPSS, KEV, and dependency depth. Its current weights total up to 70 points when all signals are available. KEV-listed findings are always placed first and flagged for immediate investigation. The maintenance rank sum is an engineering comparison method. Python import evidence can support potential reachability when a curated package mapping is supplied. A dependency path alone leaves reachability unknown.

The database keeps completed reports and indexed finding records, with review history stored separately. Scans are synchronous. The React dashboard uses the REST API through Vite's same-origin proxy and supports JSON and CSV report downloads. CLI analysis uses the same pipeline as the API and writes JSON to standard output.

## Future engineering

- **Security data.** Index local snapshots for fast lookup, record checksums and publisher freshness, and add NVD CVSS enrichment with source precedence and conflict tracking. Add ecosystem-specific version matching and report unsupported ranges explicitly.
- **Package health.** Local Git snapshots record an immutable revision, observation time, contributor count, and commit activity. Extend coverage with cached GitHub, registry, and OpenSSF data. Document and reproduce the paper's exact method before claiming equivalence.
- **Reachability.** Extend Python and JavaScript package import evidence with affected-symbol matching and bounded call graphs. Preserve scope and uncertainty with every result.
- **Operations.** Move long scans to a durable job queue with retries and progress, add schema migrations, strengthen upload and local-process limits, and add browser workflow tests. Add authentication before supporting shared deployments.
- **Research.** Collect independent human reviews across projects and dates. Record reviewer agreement and compare the trained model with the baselines on held-out projects. Publish model artifacts and results only after validation.
- **Reporting.** Add VEX exports with explicit provenance and reviewed status. Keep a history of ranking policies and source snapshots for reproducibility.
