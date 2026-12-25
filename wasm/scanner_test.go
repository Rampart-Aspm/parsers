// Package wasm_test runs the parsers as the server does: a report on stdin, lines on stdout.
package wasm_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func build(t *testing.T, name string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), name)
	if out, err := exec.Command("go", "build", "-o", bin, "./"+name).CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", name, err, out)
	}
	return bin
}

// run gives the tools the parser named, the number of findings, and whether it failed.
func run(t *testing.T, bin, report string, env ...string) (scanners []string, findings int, failed bool) {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Stdin = strings.NewReader(report)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	for _, line := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var v struct {
			Scanner string `json:"__scanner"`
			Title   string `json:"title"`
		}
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		if v.Scanner != "" {
			scanners = append(scanners, v.Scanner)
		} else {
			findings++
		}
	}
	return scanners, findings, err != nil
}

func sarifRun(tool, rest string) string {
	return `{"tool":{"driver":{"name":"` + tool + `","rules":[]}}` + rest + `}`
}

func sarif(runs ...string) string {
	return `{"version":"2.1.0","runs":[` + strings.Join(runs, ",") + `]}`
}

const result = `{"ruleId":"r","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":1}}}]}`

// A report without findings says whose findings are gone. A report that does not say that a tool looked names nobody:
// the server would close what the tool still finds.
func TestAReportNamesItsScanner(t *testing.T) {
	cases := []struct {
		parser, name, report string
		want                 []string
		findings             int
		failed               bool
	}{
		{"sarif", "no results", sarif(sarifRun("Semgrep", `,"results":[]`)), []string{"semgrep"}, 0, false},
		{"sarif", "a result", sarif(sarifRun("Semgrep", `,"results":[`+result+`]`)), []string{"semgrep"}, 1, false},
		{"sarif", "a tool that is not known", sarif(sarifRun("Acme Lint", `,"results":[]`)), []string{"sarif:acme lint"}, 0, false},
		{"sarif", "two tools, one clean", sarif(sarifRun("CodeQL", `,"results":[]`), sarifRun("Trivy", `,"results":[`+result+`]`)), []string{"codeql", "trivy"}, 1, false},
		{"sarif", "no results array", sarif(sarifRun("Semgrep", "")), nil, 0, false},
		{"sarif", "no tool name", sarif(sarifRun("", `,"results":[]`)), nil, 0, false},
		{"sarif", "no runs", sarif(), nil, 0, false},
		{"sarif", "the scan failed", sarif(sarifRun("Semgrep", `,"results":[],"invocations":[{"executionSuccessful":false}]`)), nil, 0, false},
		{"sarif", "the scan failed, said first", sarif(sarifRun("Semgrep", `,"invocations":[{"executionSuccessful":true},{"executionSuccessful":false}],"results":[]`)), nil, 0, false},
		{"sarif", "the scan succeeded", sarif(sarifRun("Semgrep", `,"invocations":[{"executionSuccessful":true}],"results":[]`)), []string{"semgrep"}, 0, false},
		{"sarif", "cut short", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep"}},"results":[`, nil, 0, true},

		{"dependencycheck", "no dependency", `{"reportSchema":"1.1","dependencies":[]}`, []string{"dependency-check"}, 0, false},
		{"dependencycheck", "a clean dependency", `{"dependencies":[{"fileName":"a.jar"}]}`, []string{"dependency-check"}, 0, false},
		{"dependencycheck", "no dependencies key", `{"reportSchema":"1.1"}`, nil, 0, false},

		{"kubebench", "all pass", `{"Controls":[{"id":"1","tests":[{"results":[{"test_number":"1.1","status":"PASS"}]}]}]}`, []string{"kube-bench"}, 0, false},
		{"kubebench", "a list of controls", `[{"id":"1","tests":[]}]`, []string{"kube-bench"}, 0, false},
		{"kubebench", "a failure", `{"Controls":[{"id":"1","tests":[{"results":[{"test_number":"1.1","test_desc":"d","status":"FAIL"}]}]}]}`, []string{"kube-bench"}, 1, false},
		{"kubebench", "no controls", `{"Totals":{}}`, nil, 0, false},
		{"kubebench", "cut short", `{"Controls":[{"id":"1","tests":[]}`, nil, 0, true},

		{"gitlab", "sast", `{"version":"15.0.0","scan":{"type":"sast","status":"success"},"vulnerabilities":[]}`, []string{"gitlab-sast"}, 0, false},
		{"gitlab", "secrets, the scan after", `{"vulnerabilities":[],"scan":{"type":"secret_detection"}}`, []string{"gitlab-secret-detection"}, 0, false},
		{"gitlab", "the scan failed", `{"scan":{"type":"sast","status":"failure"},"vulnerabilities":[]}`, nil, 0, false},
		{"gitlab", "no type", `{"scan":{"status":"success"},"vulnerabilities":[]}`, nil, 0, false},
		{"gitlab", "no vulnerabilities key", `{"scan":{"type":"sast"}}`, nil, 0, false},

		{"sonarqube", "no issue", `{"paging":{"pageIndex":1,"pageSize":500,"total":0},"issues":[]}`, []string{"sonarqube"}, 0, false},
		{"sonarqube", "no hotspot", `{"paging":{"pageIndex":1,"pageSize":500,"total":0},"hotspots":[]}`, []string{"sonarqube-hotspots"}, 0, false},
		{"sonarqube", "both", `{"paging":{"total":0},"issues":[]}{"paging":{"total":0},"hotspots":[]}`, []string{"sonarqube", "sonarqube-hotspots"}, 0, false},
		{"sonarqube", "a page is missing", `{"paging":{"pageIndex":1,"pageSize":1,"total":2},"issues":[{"key":"a"}]}`, nil, 0, true},
		{"sonarqube", "an error answer", `{"errors":[{"msg":"Insufficient privileges"}]}`, nil, 0, true},
		{"trivyoperator", "a clean report", `{"kind":"VulnerabilityReport","metadata":{"name":"r"},"report":{"vulnerabilities":[]}}`, []string{"trivy"}, 0, false},
		{"trivyoperator", "an empty list", `{"kind":"List","items":[]}`, nil, 0, false},
		{"trivyoperator", "cut short", `{"kind":"List","items":[`, nil, 0, true},
		{"policyreport", "all pass", `{"kind":"PolicyReport","results":[{"source":"kyverno","policy":"p","result":"pass"}]}`, []string{"kyverno"}, 0, false},
		{"policyreport", "nobody is named", `{"kind":"PolicyReport","results":[]}`, nil, 0, false},

		{"actionlint", "clean", "[]\n", []string{"actionlint"}, 0, false},
		{"actionlint", "only other errors", `[{"message":"m","filepath":"a.yml","line":1,"kind":"glob"}]`, []string{"actionlint"}, 0, false},
		{"actionlint", "a file that was not checked", `[{"message":"could not parse as YAML: x","filepath":"a.yml","line":1,"kind":"syntax-check"}]`, nil, 0, true},
		{"actionlint", "empty", "", nil, 0, true},
		{"eslint", "clean", `[{"filePath":"/a.js","messages":[]}]`, []string{"eslint"}, 0, false},
		{"eslint", "no file", `[]`, nil, 0, true},
		{"eslint", "a file that was not checked", `[{"filePath":"/a.js","messages":[{"ruleId":null,"fatal":true,"severity":2,"message":"m","line":1}]}]`, nil, 0, true},

		{"sonarqube", "cut short", `{"paging":{"total":0},"issues":[`, nil, 0, true},
	}
	bins := map[string]string{}
	for _, c := range cases {
		if bins[c.parser] == "" {
			bins[c.parser] = build(t, c.parser)
		}
		t.Run(c.parser+"/"+c.name, func(t *testing.T) {
			scanners, findings, failed := run(t, bins[c.parser], c.report, "RAMPART_SCANNERS=1")
			if strings.Join(scanners, "|") != strings.Join(c.want, "|") || findings != c.findings || failed != c.failed {
				t.Errorf("scanners %q, %d findings, failed %v; want %q, %d, %v", scanners, findings, failed, c.want, c.findings, c.failed)
			}
			// A server that does not ask is not told: it would read the line as a finding.
			if scanners, findings, _ := run(t, bins[c.parser], c.report, "RAMPART_SCANNERS="); len(scanners) != 0 || findings != c.findings {
				t.Errorf("not asked: scanners %q, %d findings", scanners, findings)
			}
		})
	}
}

// The name is the family the findings carry: with another, the server would close nothing.
func TestTheNameIsTheFamilyOfTheFindings(t *testing.T) {
	for _, parser := range []string{"sarif", "dependencycheck", "kubebench", "gitlab", "sonarqube", "trivyoperator"} {
		bin := build(t, parser)
		reports, err := filepath.Glob(filepath.Join(parser, "testdata", "*"))
		if err != nil || len(reports) == 0 {
			t.Fatalf("%s has no reports: %v", parser, err)
		}
		for _, path := range reports {
			report, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin)
			cmd.Stdin, cmd.Env = bytes.NewReader(report), append(os.Environ(), "RAMPART_SCANNERS=1")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			named, carried := map[string]bool{}, map[string]bool{}
			for _, line := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
				var v struct {
					Scanner string `json:"__scanner"`
					Family  string `json:"scanner_family"`
				}
				if err := json.Unmarshal(line, &v); err != nil {
					t.Fatal(err)
				}
				if v.Scanner != "" {
					named[v.Scanner] = true
				} else {
					carried[v.Family] = true
				}
			}
			for f := range carried {
				if !named[f] {
					t.Errorf("%s: findings carry %q, the report named %v", path, f, named)
				}
			}
			if len(carried) == 0 {
				t.Errorf("%s has no finding to compare with", path)
			}
		}
	}
}
