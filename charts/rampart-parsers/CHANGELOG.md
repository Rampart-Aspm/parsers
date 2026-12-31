# Changelog

## [0.6.0]

**Findings of Bandit, Nuclei, ZAP and Generic JSON are new after this version.** Their scripts lost the file or the address of each finding, so the same rule in ten files was one finding. The next report of each opens one for each place, and closes the old ones. A decision on an old one, such as an accepted risk, does not pass over to them.

- fix: `bandit`, `genericjson`, `nuclei` and `zap` give the place of a finding. They are WASM modules now, and no longer Lua scripts, so their images must be mounted as those of the others.
- fix: `zap` reads the alert number as ZAP writes it (`pluginid`), tells the kinds of an alert apart by `alertRef`, and undoes the escapes in addresses and texts.
- fix: `nuclei` tells apart what one template found with different matchers, reads the list of `-json-export`, and leaves out what did not match.
- feat: `prowler` reads `json-ocsf`, the format of Prowler 4 and later. Such a report gave no finding and no error before.
- fix: a report of `prowler` that is cut short is an error. It passed for a clean one, which closed what was open.
- fix: `checkov` and `snyk` end at a report that is cut short. They ran for ever.
- fix: `snyk` refuses the answer of a test that failed (`"ok": false`). It passed for a clean one.
- fix: `dependencycheck` and `sarif` refuse a report that lacks its end.
- feat: the version of the tool, also when it stands after the results or when nothing was found: Grype, Trivy, Checkov, Dependency-Check, Prowler, ZAP, Generic JSON, and `semanticVersion` in SARIF.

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
