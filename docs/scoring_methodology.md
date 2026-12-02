# Weighted baseline ranking

The baseline is a 100-point investigation policy. Each new baseline report records ranking version `0.2.0` and the contribution of each signal. Missing inputs contribute zero points and remain unknown in feature exports.

| Evidence | Maximum | Contribution |
| --- | ---: | --- |
| CVSS base severity | 25 | 2.5 times the base score |
| EPSS | 20 | 20 times the estimated probability |
| CISA KEV | 20 | Full points when listed |
| Reachability | 20 | 20 for verified evidence, 10 for potential, and zero for other states |
| Dependency exposure | 5 | Five divided by known dependency depth, with the divisor capped below at one |
| Package health risk | 5 | Five times the observed risk, on a 0–1 scale |
| Remediation difficulty | 5 | Five times the difficulty recorded by the operator, on a 0–1 scale |

The health JSON can specify `package_health_risk` and `remediation_difficulty`. When no health risk is supplied, the policy takes the largest available signal from archived status, inverse OpenSSF Scorecard score, and commit inactivity capped at one year. Remediation difficulty remains unknown until supplied.

Findings with 70 or more points are urgent. KEV membership always triggers immediate review and takes precedence over the numeric order. These weights are engineering defaults for triage. EPSS remains the estimate of exploitation probability.
