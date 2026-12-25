# Changelog

## [0.5.0]

- feat: `actionlint` reads the security checks of actionlint: script injection, hardcoded credentials and unsafe commands in GitHub Actions workflows.
- feat: `eslint` reads the results of ESLint's security rules and plugins, from the formats `json` and `json-with-metadata`.

## [0.4.0]

- feat: `trivyoperator` reads the reports Trivy Operator keeps in a cluster: vulnerabilities, exposed secrets, and the checks of configuration, RBAC and infrastructure.
- feat: `policyreport` reads `PolicyReport` (wgpolicyk8s.io, reports.x-k8s.io) and `Report` (openreports.io), as Kyverno, Falco and Kubewarden write them.

## [0.3.0]

- feat: `sonarqube` reads the security issues and hotspots of SonarQube Server and SonarQube Cloud, from the pages of their Web API.

## [0.2.1]

- fix(chart): remove `openvex` from report parsers (`ClusterParser`). OpenVEX triage reader is now shipped in `rampart-sbom-parsers` (`ClusterSBOMParser/sbom-openvex`) alongside CycloneDX embedded `extractVEX`.

## [0.2.0]

- feat: dynamic scanner evidence extraction. All 13 WASM and 4 Lua security parsers unmarshal scanner-specific payloads into `domain.RawFinding.Attributes` and `RawPayload` without hardcoding, supporting dynamic inspection, smart data-type formatting, and interactive raw JSON viewing in the Rampart UI.

## [0.1.0]

First release. The default report parsers of Rampart as one chart: 13 WASM parsers (checkov, dependencycheck, gitlab, gitleaks, grype, kubebench, openvex, prowler, sarif, semgrep, snyk, trivy, trufflehog) and 4 Lua parsers (bandit, genericjson, nuclei, zap), each a `ClusterParser`. They were part of Rampart's own chart; their detection is the scored `detect` that Rampart tests, and the module of each is `ghcr.io/rampart-aspm/parsers/<name>:v1`.
