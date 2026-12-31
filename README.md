# Rampart Finding & Security Scanners Parsers

This repository contains the official security report parsers for the **Rampart ASPM** platform. Parsers translate scanner-specific outputs (SAST, DAST, Secrets, Container Scanning, IaC, Compliance) into canonical, deduplicated `RawFinding` events streamed over standard output.

---

## Architecture

Rampart uses out-of-process, sandboxed parsing engines decoupled from the core host:

1. **WebAssembly (WASM / WASI):**
   - High-throughput parsers written in Go and compiled targeting `GOOS=wasip1 GOARCH=wasm`.
   - Executed inside Rampart using the memory-safe [Wazero](https://wazero.io/) WebAssembly runtime without cgo.
   - Zero network egress capabilities and strictly bounded memory limits.
   - Packaged and distributed as minimal scratch OCI artifacts on GitHub Packages (`ghcr.io/rampart-aspm/parsers/<name>`).

2. **Streaming JSONL Protocol with Dynamic Evidence:**
   - Parsers stream newline-delimited JSON (`domain.RawFinding`) to `stdout`:
     ```json
     {
       "rule_id": "generic-api-key",
       "title": "API Key Detected",
       "severity": "high",
       "category": "secret",
       "attributes": {
         "commit": "4f918e38a2b5c719e8a931405b63201460e1d892",
         "author": "Security Team",
         "email": "sec@acme.example",
         "entropy": 4.821
       },
       "raw_payload": "..."
     }
     ```
   - **Zero-Hardcoding Guarantee**: Every scanner unmarshals its native JSON record directly into `attributes` and `raw_payload`. The host ingestion engine stores them in `occurrence.normalized` and `occurrence.raw`, and the Rampart UI dynamically detects data types (safe links, mailto, monospace commit SHAs with quick copy, markdown guides, and badges) without hardcoded schemas.
   - Errors, diagnostics, and recovery hints are logged to `stderr`.
   - Two kinds of line are not findings. A parser writes them only when the server asks for them through its environment:
     - `{"__record_error": {"where": "...", "message": "..."}}` with `RAMPART_RECORD_ERRORS=1`: a record that could not be read;
     - `{"__scanner": "semgrep", "version": "1.45.0"}` with `RAMPART_SCANNERS=1`: the family of a tool whose results were read to the end, also when there are none, and its version when the report says it. `__scanner` comes first. Without the line, a clean report of a tool whose family is not the parser's name closes nothing. Do not write it for a tool that says its scan failed.
   - **A report that is cut short is an error.** Taken for a whole one, it would close every finding that it no longer names. The test `TestAReportThatIsCutShortFails` cuts each report in `testdata/`, so a new parser is held to it as soon as it has one.

> [!NOTE]
> **SBOM Architecture Separation**: Software Bill of Materials formats (CycloneDX, SPDX) follow a dedicated inventory ingestion pipeline (`ClusterSBOMParser`) rather than finding occurrence parsers. SBOMs construct component dependency trees and package inventories, which Rampart continuously correlates against threat intelligence advisories (NVD, OSV, KEV).

---

## Parsers Directory

### Modules (`wasm/`)

| Parser | Category | Target Format / Tool | Description |
|---|---|---|---|
| `actionlint` | `sast`/`secret` | actionlint JSON (`-format '{{json .}}'`) | Script injection, hardcoded credentials and unsafe commands in GitHub Actions workflows; see [Linters](#linters) |
| `bandit` | `sast` | Bandit JSON | Security linter for Python |
| `checkov` | `iac` | Checkov JSON (`results.failed_checks`) | Terraform, CloudFormation, Kubernetes, and Dockerfile misconfigurations |
| `dependencycheck` | `sca` | OWASP Dependency-Check JSON | Vulnerabilities in project dependencies |
| `eslint` | `sast`/`secret` | ESLint `json` and `json-with-metadata` | Results of security rules and plugins; see [Linters](#linters) |
| `genericjson` | any | Rampart Generic v1, and the generic format of DefectDojo | The format for tools of your own |
| `gitlab` | `sast`/`secret`/`sca` | GitLab Security Reports v15+ | Multi-discipline GitLab CI security scans |
| `gitleaks` | `secret` | Gitleaks JSON v8+ | Leaked credentials and API tokens (hashed, secrets never stored) |
| `grype` | `sca`/`container` | Anchore Grype JSON | Vulnerability scanner for container images and filesystems |
| `kubebench` | `compliance` | CIS Kubernetes Benchmark JSON | Node and cluster CIS benchmark compliance controls |
| `nuclei` | `dast` | Nuclei JSON lines (`-jsonl`) and list (`-json-export`) | Vulnerability scanner with templates. A rule is `template:matcher`, as Nuclei prints it |
| `policyreport` | `compliance` | `PolicyReport` (wgpolicyk8s.io, reports.x-k8s.io), `Report` (openreports.io) | Results of Kyverno, Falco, Kubewarden and other engines; see [Reports of a cluster](#reports-of-a-cluster) |
| `prowler` | `cspm` | Prowler `json-ocsf` (4 and later) and `json` (3) | Checks of a cloud or a Kubernetes cluster that failed. What is on the mute list is left out |
| `sarif` | `sast`/`iac` | OASIS SARIF v2.1.0 | Industry standard SARIF logs (Semgrep, Trivy, CodeQL, ESLint) |
| `semgrep` | `sast` | Semgrep JSON v1.x+ | Static analysis findings with line-range code snippets |
| `snyk` | `sca` | Snyk JSON v1.x+ | Open-source dependency vulnerabilities and remediation advice |
| `sonarqube` | `sast`/`secret`/`iac` | SonarQube Server and Cloud, `api/issues/search` and `api/hotspots/search` | Security issues and hotspots; see [SonarQube](#sonarqube) |
| `trivy` | `sca`/`secret` | Aqua Security Trivy JSON schema v2 | Comprehensive vulnerability, secret, and license scan |
| `trivyoperator` | `sca`/`secret`/`iac`/`compliance` | Trivy Operator resources (aquasecurity.github.io) | Vulnerabilities, exposed secrets and checks of what runs in a cluster; see [Reports of a cluster](#reports-of-a-cluster) |
| `trufflehog` | `secret` | Trufflehog v3 JSONL | High-entropy secrets and verified credential detection |
| `zap` | `dast` | ZAP report "Traditional JSON" | One finding for each address in which an alert was raised |

### The version of a tool

Rampart shows which version of a tool made a report. It is known only where the tool writes it:

| Written | Tools |
|---|---|
| yes | SARIF (`version`, or `semanticVersion`), Semgrep, GitLab, Grype, Trivy since 0.69, Checkov, Dependency-Check, Prowler since 4 (`json-ocsf`), Trivy Operator, ZAP, Generic JSON |
| no | actionlint, Bandit, ESLint, Gitleaks, kube-bench (it writes the version of the benchmark), Nuclei, policy reports, Snyk, SonarQube, TruffleHog |

### Reports of a cluster

`trivyoperator` and `policyreport` read Kubernetes objects: one object, or a list of them as `kubectl get ... -o json` writes it.

- A finding is about the workload. A report names the ReplicaSet or the Pod, whose name changes with every deploy, so the annotation `rampart.aspm.dev/subject` on the object is used in its place when it is there. Rampart's collector writes it. Without it, a new version of a workload gives new findings.
- Of a policy report, `fail`, `warn` and `error` are findings. `error` says that the policy could not be evaluated, so what it found before is not taken as fixed. The engine is `source`, and without it the label `policy.kubernetes.io/engine`.
- Of Trivy Operator, `SbomReport` and `ClusterComplianceReport` are not read: the first is an SBOM, the second repeats results of the other reports.

---

## Linters

`actionlint` and `eslint` read only what is about security. Style, types and bugs stay in the pipeline, where they stop the build.

```bash
actionlint -format '{{json .}}' > actionlint.json || true
npx eslint . -f json-with-metadata -o eslint.json || true
```

Both tools end with an error code when they find something, hence `|| true`. An empty file is refused, so a run that crashed is not taken for a clean one.

**actionlint.** Three checks are read:

| Rule | What it is | Severity | CWE |
|---|---|---|---|
| `expression/untrusted-input` | An input that anybody can write (`github.event.issue.title`, `github.head_ref`, …) used directly in a script | high | 94 |
| `credentials` | A registry password written in the workflow | high | 798 |
| `deprecated-commands/set-env`, `deprecated-commands/add-path` | The commands GitHub turned off for [GHSA-mfwh-5m23-j46w](https://github.com/advisories/GHSA-mfwh-5m23-j46w) | low | 77 |

**ESLint.** The rules are listed in [wasm/eslint/rules.go](wasm/eslint/rules.go):

- every rule of `eslint-plugin-security`, `no-unsanitized`, `no-secrets`, `@microsoft/sdl`, `security-node` and `xss`;
- the rules of `sonarjs` that SonarSource classifies as vulnerabilities;
- `no-eval`, `no-implied-eval`, `no-new-func`, `no-script-url`;
- the rules of the React, Vue, Svelte, Solid and `regexp` plugins about raw HTML, `javascript:` URLs, `target="_blank"`, `iframe` sandboxes and slow regular expressions.

A plugin is recognised by the name it has in the ESLint configuration, so keep its usual one. ESLint without any of these rules gives no findings here. For another rule, write SARIF: the `sarif` parser reads every result.

- The severity is the level in your configuration: `error` is high, `warn` is medium. A secret is always high.
- Prefer `json-with-metadata`. ESLint writes absolute paths, and that format also says the working directory, so the path in the repository is known everywhere. With `json` it is known only on the runners that GitHub hosts.
- What a comment turns off (`eslint-disable`) is not read.

**Both.** A file that could not be parsed was not checked. It is reported as an error of the run, and the run closes nothing. The value of a secret is hashed by the server and not stored. The findings of these parsers are not those of the same tool in SARIF, so use one format for a repository.

---

## SonarQube

SonarQube has no report file, so CI downloads the answer of its Web API and uploads it. Put every page in one file, one after the other:

```bash
: > sonarqube.json
for only in impactSoftwareQualities=SECURITY types=VULNERABILITY; do
  for page in $(seq 1 20); do
    curl -sSf -H "Authorization: Bearer $SONAR_TOKEN" -o page.json \
      "$SONAR_URL/api/issues/search?components=$PROJECT&resolved=false&$only&additionalFields=rules&ps=500&p=$page" || exit 1
    cat page.json >> sonarqube.json
    [ "$(jq '.paging.pageIndex * .paging.pageSize >= .paging.total' page.json)" = true ] && break
  done
done
```

- On SonarQube Cloud the parameter is `componentKeys` in place of `components`.
- The two searches are the two ways SonarQube marks security: by impact, and by type. They overlap, and an issue that both find is one finding. A server before 10.2 has no impacts: leave the first search out.
- Keep the searches narrow. SonarQube gives at most 10,000 results for one search, and SonarQube Cloud also says that the total is 10,000 when it is more. A file that reaches the limit ends the run with an error, and no finding is closed. The same happens when a page is missing.
- Security hotspots are another call, `api/hotspots/search?project=$PROJECT&status=TO_REVIEW&ps=500` (`projectKey` on SonarQube Cloud). Its pages can go in the same file or in their own. SonarQube Cloud now gives former hotspots as issues, with the tag `former-hotspot`, so the call may be empty there.
- Bugs and code smells are not read. Neither is what someone accepted, marked as a false positive or reviewed in SonarQube.
- The severity is that of the impact on security, or that of the type when no impact is on security. A hotspot is one step under its probability, because it is code to review and not yet a vulnerability.
- SonarQube does not send CWE numbers in these answers, so the findings have none.

---

## Building & Compiling WASM Modules

### Prerequisites
- Go 1.23+ with `wasip1` support

### Compile a WASM Parser
```bash
cd wasm/trivy
GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -o parser.wasm main.go
```

### Run Tests
Every parser includes equivalence unit tests using test payloads under `testdata/`:
```bash
# Run all tests
go test ./...

# Test a specific WASM parser
go test -v ./wasm/trivy/...
```

---

## Kubernetes `ClusterParser` Manifest Example

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterParser
metadata:
  name: trivy
spec:
  category: sca
  runtime: wasm
  description: "Trivy JSON schema 2: package vulnerabilities, secrets, misconfigurations"
  detect:
    filenames:
      - "*trivy*.json"
    probes:
      - jsonHasKeys:
          - SchemaVersion
          - Results
  source:
    oci: ghcr.io/rampart-aspm/parsers/trivy:latest
  limits:
    maxMemoryMB: 256
    timeoutSeconds: 60
```

---

## License

Apache-2.0. Copyright (c) 2026 Rampart-Aspm.
