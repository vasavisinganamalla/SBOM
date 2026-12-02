# Feature engineering

The CLI and REST API use the same normalization logic in `src/sbom_sentinel/features`. Schema version 2 is recorded on new scans and exports. It adds health risk, remediation difficulty, and two missing-value indicators. Existing scans keep their saved values. Model inference accepts the original feature set and both versioned schemas.

| Group | Inputs |
| --- | --- |
| Security | CVSS score, attack vector and complexity, EPSS and percentile, KEV membership, evidence confidence when supplied, and known fixed-version availability |
| Dependency | Shortest depth, direct dependency flag, and count of shortest paths from the nearest declared application roots |
| Package health and remediation | Contributors, commit and release activity, archived status, lines of code, code per contributor, Scorecard score, health risk, and curated remediation difficulty |
| Reachability | Four status indicator columns and confidence when supplied |

`null` represents absent or invalid observations. Zero and false remain observed values. Each numeric or Boolean source field has a corresponding `_missing` indicator. Historical rows lacking reachability status retain null indicator columns. Current scans encode `unknown` as an explicit reachability status. Package import evidence supports potential reachability with the source file and line. Affected-symbol verification requires additional evidence.

Path counts include equally short paths and exclude cyclic detours. Counts above the maximum safe JavaScript integer are capped and flagged. Features keep their published scales, including CVSS from 0 to 10 and EPSS from 0 to 1. Code per contributor requires a positive contributor count and an observed line count.

`extract-features` writes one JSONL row per finding, including scan and package identity. Research labels come from independent human review. The training command requires reviewed rows with a priority label.
