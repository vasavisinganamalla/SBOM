# System architecture

```mermaid
flowchart TD
    A[Project upload, SBOM, or local Syft scan] --> B[CycloneDX and SPDX ingestion]
    B --> C[Offline OSV, NVD, KEV and EPSS evidence]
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
    A --> L[Optional Syft and Trivy comparison]
    E2[Independent lockfile evidence] --> L
```

Source records retain snapshot file timestamps and publisher details where provided. The weighted baseline has a 100-point maximum and stores its policy version on each scan. KEV-listed findings are always placed first and flagged for immediate investigation. The maintenance rank sum is an engineering comparison method. See the [scoring methodology](scoring_methodology.md) for weights and missing-data handling.

The SQLite database keeps completed reports and review history. The dashboard queues scans and polls their status through the REST API. A separate worker renews its 15-minute claim while analysis is running. An expired claim can be retried up to three total attempts, and only the current worker can save its report. The direct REST scan endpoint and CLI also support synchronous analysis.

The Overview coverage status measures which inventory entries have resolved versions and a local OSV snapshot. It also accounts for files that could not be parsed. An advisory benchmark tests listed affected and fixed releases against downloaded data. Dependency inventory comparison and ranking quality are evaluated separately from advisory detection.

## Future engineering

- **Security data.** The optional NVD index fills missing OSV CVSS values. The optional OSV index selects matching archive entries and records their snapshot checksum. Missing or stale indexes fall back to reading the ZIP. Expand ecosystem matching and coverage reports for unsupported version ranges.
- **Package health.** Local Git snapshots retain revision and history signals. Explicit public lookups snapshot registry releases, GitHub archival status, and OpenSSF Scorecard for later offline use. Bulk collection, freshness policies, and reproduction of the paper's exact ranking method remain future work.
- **Reachability.** Python and JavaScript source analysis can include direct call sites for curated affected symbols. Interprocedural call graphs and runtime verification remain future work. See [static reachability](reachability_methodology.md).
- **Operations.** The API allows a 101 MiB multipart request on the project upload route for ZIPs up to 100 MiB. Other write requests use a 21 MiB request limit, and individual SBOMs have a 20 MiB limit. Browser tests cover the main local workflow. Authentication and access controls remain necessary for shared deployments.
- **Research.** Collect independent human reviews across projects and dates. Record reviewer agreement and compare the trained model with the baselines on held-out projects. Publish model artifacts and results only after validation.
- **Reporting.** HTML exports include evidence sources and the latest review priority. OpenVEX exports preserve uncertainty as `under_investigation`. Add a separate applicability review before exporting stronger VEX claims, and keep a history of ranking policies and source snapshots.
