// Package wasm_test runs the parsers as the server does: a report on stdin, lines on stdout.
package wasm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var bins sync.Map // of name to func() (string, error)

// build makes a parser once for all tests.
func build(t *testing.T, name string) string {
	t.Helper()
	once, _ := bins.LoadOrStore(name, sync.OnceValues(func() (string, error) {
		bin := filepath.Join(binDir, name)
		out, err := exec.Command("go", "build", "-o", bin, "./"+name).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("building %s: %w\n%s", name, err, out)
		}
		return bin, err
	}))
	bin, err := once.(func() (string, error))()
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

var binDir string

func TestMain(m *testing.M) {
	var err error
	if binDir, err = os.MkdirTemp("", "parsers"); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(binDir)
	os.Exit(code)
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

		{"sarif", "cut between two runs", `{"version":"2.1.0","runs":[` + sarifRun("Semgrep", `,"results":[]`), nil, 0, true},
		{"sarif", "something after the runs", `{"runs":[` + sarifRun("Semgrep", `,"results":[]`) + `],"properties":{"runs":[1]}}`, []string{"semgrep"}, 0, false},
		{"sarif", "the word runs before the runs", `{"properties":{"runs":[1],"a":"runs"},"runs":[` + sarifRun("Semgrep", `,"results":[]`) + `]}`, []string{"semgrep"}, 0, false},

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

		{"grype", "no match", `{"matches":[],"descriptor":{"name":"grype","version":"0.80.0"}}`, []string{"grype"}, 0, false},
		{"grype", "another document", `{"bomFormat":"CycloneDX"}`, nil, 0, false},
		{"trivy", "no result", `{"SchemaVersion":2,"Trivy":{"Version":"0.70.0"},"ArtifactName":"a"}`, []string{"trivy"}, 0, false},
		{"trivy", "another document", `{"bomFormat":"CycloneDX"}`, nil, 0, false},
		{"semgrep", "no result", `{"version":"1.45.0","results":[],"errors":[]}`, []string{"semgrep"}, 0, false},
		{"semgrep", "no results key", `{"version":"1.45.0"}`, nil, 0, false},
		{"checkov", "no failed check", `{"check_type":"terraform","results":{"failed_checks":[]},"summary":{"checkov_version":"3.2.0"}}`, []string{"checkov"}, 0, false},
		{"checkov", "nothing to look at", `{"passed":0,"failed":0,"checkov_version":"3.2.0"}`, []string{"checkov"}, 0, false},
		{"checkov", "two frameworks", `[{"results":{"failed_checks":[{"check_id":"A"}]}},{"results":{"passed_checks":[{}],"failed_checks":[{"check_id":"B"}]}}]`, []string{"checkov"}, 2, false},
		{"checkov", "another document", `{"bomFormat":"CycloneDX"}`, nil, 0, true},
		{"checkov", "empty", " ", nil, 0, true},
		{"checkov", "two reports in one file", `{"results":{"failed_checks":[]}}{"results":{"failed_checks":[]}}`, nil, 0, true},
		{"snyk", "no vulnerability", `{"ok":true,"vulnerabilities":[]}`, []string{"snyk"}, 0, false},
		{"snyk", "two projects", `[{"vulnerabilities":[{"id":"a"}]},{"vulnerabilities":[{"id":"b"}]}]`, []string{"snyk"}, 2, false},
		{"snyk", "the test failed", `{"ok":false,"error":"Could not detect supported target files"}`, nil, 0, true},
		{"snyk", "the test of the second project failed", `[{"vulnerabilities":[{"id":"a"}]},{"ok":false,"error":"x"}]`, nil, 0, true},
		{"prowler", "only a check that passed", `[{"CheckID":"c","Status":"PASS"}]`, []string{"prowler"}, 0, false},
		{"prowler", "lines", `{"CheckID":"c","Status":"FAIL"}` + "\n\n" + `{"CheckID":"d","Status":"FAIL"}` + "\n", []string{"prowler"}, 2, false},
		{"prowler", "a format that is not read", `[{"GeneratorId":"prowler-c","Compliance":{"Status":"FAILED"}}]`, nil, 0, true},
		{"prowler", "empty", "\n", nil, 0, true},

		{"bandit", "nothing found", `{"errors":[],"metrics":{},"results":[]}`, []string{"bandit"}, 0, false},
		{"bandit", "no results", `{"errors":[]}`, nil, 0, true},
		{"nuclei", "nothing found", "", []string{"nuclei"}, 0, false},
		{"zap", "no alert", `{"@version":"2.17.0","site":[{"@name":"a","alerts":[]}]}`, []string{"zap"}, 0, false},
		{"zap", "another report", `{"a":1}`, nil, 0, true},
		{"genericjson", "nothing found", `{"tool":"Acme Audit","version":"2","findings":[]}`, []string{"generic:acme-audit"}, 0, false},
		{"genericjson", "no findings key", `{"tool":"Acme Audit"}`, nil, 0, true},

		{"sonarqube", "cut short", `{"paging":{"total":0},"issues":[`, nil, 0, true},
	}
	for _, c := range cases {
		bin := build(t, c.parser)
		t.Run(c.parser+"/"+c.name, func(t *testing.T) {
			scanners, findings, failed := run(t, bin, c.report, "RAMPART_SCANNERS=1")
			if strings.Join(scanners, "|") != strings.Join(c.want, "|") || findings != c.findings || failed != c.failed {
				t.Errorf("scanners %q, %d findings, failed %v; want %q, %d, %v", scanners, findings, failed, c.want, c.findings, c.failed)
			}
			// A server that does not ask is not told: it would read the line as a finding.
			if scanners, findings, _ := run(t, bin, c.report, "RAMPART_SCANNERS="); len(scanners) != 0 || findings != c.findings {
				t.Errorf("not asked: scanners %q, %d findings", scanners, findings)
			}
		})
	}
}

// The name is the family the findings carry: with another, the server would close nothing.
func TestTheNameIsTheFamilyOfTheFindings(t *testing.T) {
	for _, parser := range []string{"sarif", "dependencycheck", "kubebench", "gitlab", "sonarqube", "trivyoperator", "grype", "trivy", "semgrep", "checkov", "snyk", "prowler", "bandit", "nuclei", "zap", "genericjson"} {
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

// The version stands in another place in each format, often after the results, so it is in the line that names the tool.
func TestAReportGivesTheVersionOfItsTool(t *testing.T) {
	object := func(version string) string {
		return `{"kind":"VulnerabilityReport","metadata":{"name":"r"},"report":{"scanner":{"name":"Trivy","version":"` + version + `"},"vulnerabilities":[]}}`
	}
	cases := []struct{ parser, name, report, want string }{
		{"sarif", "version", sarif(`{"tool":{"driver":{"name":"Trivy","version":"0.76.2","semanticVersion":"9.9.9"}},"results":[]}`), "0.76.2"},
		{"sarif", "only the semantic version", sarif(`{"tool":{"driver":{"name":"CodeQL","semanticVersion":"2.19.0"}},"results":[]}`), "2.19.0"},
		{"sarif", "the tool after the results", sarif(`{"results":[],"tool":{"driver":{"name":"Trivy","version":"0.76.2"}}}`), "0.76.2"},
		{"sarif", "none", sarif(sarifRun("Semgrep", `,"results":[]`)), ""},
		{"grype", "after the matches", `{"matches":[],"descriptor":{"name":"grype","version":"0.80.0"}}`, "0.80.0"},
		{"trivy", "since 0.69", `{"SchemaVersion":2,"Trivy":{"Version":"0.70.0"},"Results":[]}`, "0.70.0"},
		{"trivy", "before", `{"SchemaVersion":2,"Results":[]}`, ""},
		{"semgrep", "before the results", `{"version":"1.45.0","results":[]}`, "1.45.0"},
		{"gitlab", "after the vulnerabilities", `{"vulnerabilities":[],"scan":{"type":"sast","scanner":{"id":"semgrep","version":"1.100.0"}}}`, "1.100.0"},
		{"checkov", "in the summary", `{"results":{"failed_checks":[]},"summary":{"checkov_version":"3.2.0"}}`, "3.2.0"},
		{"checkov", "the summary alone", `{"failed":0,"checkov_version":"3.2.0"}`, "3.2.0"},
		{"dependencycheck", "of the engine", `{"scanInfo":{"engineVersion":"12.1.0"},"dependencies":[]}`, "12.1.0"},
		{"prowler", "of the product, not of the schema", `[{"metadata":{"event_code":"c","version":"1.4.0","product":{"name":"Prowler","version":"5.4.0"}},"status_code":"PASS"}]`, "5.4.0"},
		{"prowler", "Prowler 3 does not say", `[{"CheckID":"c","Status":"PASS"}]`, ""},
		{"trivyoperator", "one", object("0.77.0"), "0.77.0"},
		{"trivyoperator", "the same twice", `{"kind":"List","items":[` + object("0.77.0") + "," + object("0.77.0") + `]}`, "0.77.0"},
		{"trivyoperator", "two versions", `{"kind":"List","items":[` + object("0.76.0") + "," + object("0.77.0") + `]}`, ""},
		{"zap", "of the program", `{"@version":"2.17.0","site":[]}`, "2.17.0"},
		{"genericjson", "of the tool", `{"tool":"a","version":"2","findings":[]}`, "2"},
		{"kubebench", "that of the benchmark is another", `{"Controls":[{"id":"1","version":"cis-1.9","tests":[]}]}`, ""},
	}
	for _, c := range cases {
		bin := build(t, c.parser)
		t.Run(c.parser+"/"+c.name, func(t *testing.T) {
			cmd := exec.Command(bin)
			cmd.Stdin, cmd.Env = strings.NewReader(c.report), append(os.Environ(), "RAMPART_SCANNERS=1")
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			line := string(bytes.TrimSpace(out))
			var v struct {
				Version string `json:"version"`
			}
			// The server knows the line by how it starts.
			if !strings.HasPrefix(line, `{"__scanner":"`) || json.Unmarshal([]byte(line), &v) != nil || v.Version != c.want {
				t.Errorf("got %s, want the version %q", line, c.want)
			}
			if c.want == "" && strings.Contains(line, "version") {
				t.Errorf("a version that is not known is written: %s", line)
			}
		})
	}
}

// A report that is cut short, taken for a whole one, would close every finding that it no longer names. A parser must also end: Checkov's and
// Snyk's once told the same error for ever.
func TestAReportThatIsCutShortFails(t *testing.T) {
	reports, err := filepath.Glob("*/testdata/*")
	if err != nil || len(reports) < 30 {
		t.Fatalf("%d reports: %v", len(reports), err)
	}
	for _, path := range reports {
		parser, _, _ := strings.Cut(path, string(filepath.Separator))
		bin := build(t, parser)
		whole, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		whole = bytes.TrimSpace(whole)
		for _, percent := range []int{30, 60, 90, 100} {
			part := whole[:len(whole)*percent/100]
			if percent == 100 {
				part = whole[:len(whole)-1]
			}
			ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			cmd := exec.CommandContext(ctx, bin)
			cmd.Stdin, cmd.Env = bytes.NewReader(part), append(os.Environ(), "RAMPART_SCANNERS=1", "RAMPART_RECORD_ERRORS=1")
			out, err := cmd.Output()
			if ctx.Err() != nil {
				t.Errorf("%s at %d %%: the parser does not end", path, percent)
			} else if err == nil {
				t.Errorf("%s at %d %%: it is taken for a whole report", path, percent)
			}
			if bytes.Contains(out, []byte(`"__scanner"`)) {
				t.Errorf("%s at %d %%: it names a tool", path, percent)
			}
			stop()
		}
	}
}
