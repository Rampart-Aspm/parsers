package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/runtime/wasm"
)

type outcome struct {
	findings []domain.RawFinding
	errors   []domain.RecordError
	named    []string
	err      error
}

func parse(report string) outcome {
	var o outcome
	pc := domain.ParseContext{
		RecordError: func(re domain.RecordError) { o.errors = append(o.errors, re) },
		Scanner:     func(f, _ string) { o.named = append(o.named, f) },
	}
	for f, err := range NewParser().Parse(context.Background(), strings.NewReader(report), pc) {
		if err != nil {
			o.err = err
			break
		}
		o.findings = append(o.findings, f)
	}
	return o
}

func file(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The report is what actionlint 1.7.12 writes for a workflow with each kind of error in it.
func TestOnlySecurityIsRead(t *testing.T) {
	o := parse(file(t, "array.json"))
	if o.err != nil || len(o.errors) != 0 || !reflect.DeepEqual(o.named, []string{"actionlint"}) {
		t.Fatalf("err %v, record errors %v, named %v", o.err, o.errors, o.named)
	}
	type row struct {
		rule, title string
		line        int
		category    domain.FindingCategory
		severity    domain.Severity
		cwe         int
	}
	var got []row
	for _, f := range o.findings {
		if f.Location.Code.FilePath != ".github/workflows/bad.yml" {
			t.Errorf("path %q", f.Location.Code.FilePath)
		}
		got = append(got, row{f.RuleID, f.Title, f.Location.Code.StartLine, f.Category, f.Severity, f.CWEs[0]})
	}
	want := []row{ // not set-output, the old checkout or the property that does not exist
		{"credentials", `"password" section in "container" section should be specified via secrets`, 12, domain.CategorySecret, domain.SeverityHigh, 798},
		{"expression/untrusted-input", `"github.event.issue.title" is potentially untrusted`, 14, domain.CategorySAST, domain.SeverityHigh, 94},
		{"deprecated-commands/set-env", `workflow command "set-env" was deprecated`, 15, domain.CategorySAST, domain.SeverityLow, 77},
		{"expression/untrusted-input", `"github.event.pull_request.head.ref" is potentially untrusted`, 20, domain.CategorySAST, domain.SeverityHigh, 94},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	f := o.findings[1]
	if c := f.Location.Code; c.StartColumn != 24 || c.EndColumn != 47 || c.Snippet != `      - run: echo "${{ github.event.issue.title }}"` || len(f.RawPayload) == 0 || f.Attributes["kind"] != "expression" {
		t.Errorf("%+v %+v", f, f.Location.Code)
	}
}

func TestOneObjectPerLineIsTheSame(t *testing.T) {
	a, l := parse(file(t, "array.json")), parse(file(t, "lines.jsonl"))
	if l.err != nil || len(l.findings) != 4 || len(a.findings) != 4 || !reflect.DeepEqual(l.named, a.named) {
		t.Fatalf("lines: err %v, %d findings, named %v", l.err, len(l.findings), l.named)
	}
	for i := range a.findings {
		if a.findings[i].Title != l.findings[i].Title || !reflect.DeepEqual(a.findings[i].Location, l.findings[i].Location) {
			t.Errorf("%d: %+v and %+v", i, a.findings[i], l.findings[i])
		}
	}
}

// The password is where the server hashes it, and nowhere else.
func TestThePasswordIsNotKept(t *testing.T) {
	const password = "not-a-real-pass"
	f := parse(file(t, "array.json")).findings[0]
	if f.SecretValue != password {
		t.Fatalf("secret value %q", f.SecretValue)
	}
	f.SecretValue = ""
	if b, _ := json.Marshal(f); strings.Contains(string(b), password) {
		t.Errorf("the finding still has it: %s", b)
	}
	for snippet, want := range map[string]string{`password: "a b"`: "a b", `password: 'x1y2'`: "x1y2", "": ""} {
		if got := marked(snippet, 11, len(snippet)); got != want {
			t.Errorf("%q: %q, want %q", snippet, got, want)
		}
	}
	for _, c := range [][2]int{{0, 3}, {4, 3}, {1, 99}} {
		if got := marked("password: x", c[0], c[1]); got != "" {
			t.Errorf("%v: %q", c, got)
		}
	}
}

// actionlint says the first input of a line only. When that one is fixed it says the next, which is another finding.
func TestTwoInputsInOneLine(t *testing.T) {
	report := file(t, "two-in-a-line.json")
	o := parse(report)
	if o.err != nil || len(o.findings) != 3 {
		t.Fatalf("err %v, %d findings", o.err, len(o.findings))
	}
	next := parse(strings.Replace(report, `"message":"\"github.event.issue.title\"`, `"message":"\"github.event.issue.body\"`, 1))
	a, b := o.findings[0], next.findings[0]
	if a.Title == b.Title || a.Location.Code.Snippet != b.Location.Code.Snippet || a.Location.Code.SnippetHash == b.Location.Code.SnippetHash {
		t.Errorf("%q %q have the hashes %s %s", a.Title, b.Title, a.Location.Code.SnippetHash, b.Location.Code.SnippetHash)
	}
	if f := o.findings[1]; f.RuleID != "expression/untrusted-input" || !strings.HasPrefix(f.Title, "object filter extracts potentially untrusted properties") {
		t.Errorf("%s %q", f.RuleID, f.Title)
	}
	if f := o.findings[2]; f.RuleID != "deprecated-commands/add-path" {
		t.Errorf("%s", f.RuleID)
	}
}

// A finding stays the same when lines above it are added.
func TestTheHashDoesNotDependOnTheLine(t *testing.T) {
	report := file(t, "array.json")
	moved := strings.ReplaceAll(report, `"line":14`, `"line":40`)
	a, b := parse(report).findings[1].Location.Code, parse(moved).findings[1].Location.Code
	if b.StartLine != 40 || a.SnippetHash == "" || a.SnippetHash != b.SnippetHash {
		t.Errorf("%+v and %+v", a, b)
	}
}

// A file that was not checked must not look clean: the server would close what it had.
func TestAFileThatWasNotChecked(t *testing.T) {
	broken := `{"message":"could not parse as YAML: did not find expected node content","filepath":".github/workflows/broken.yml","line":2,"column":0,"kind":"syntax-check","snippet":"  a: {","end_column":0}`
	partial := `{"message":"unexpected key \"foo\" for \"workflow\" section","filepath":"b.yml","line":3,"column":1,"kind":"syntax-check"}`
	o := parse("[" + broken + "," + partial + "]")
	if o.err != nil || len(o.named) != 0 || len(o.errors) != 1 || o.errors[0].Where != ".github/workflows/broken.yml" {
		t.Errorf("err %v, record errors %v, named %v", o.err, o.errors, o.named)
	}
	// A key that actionlint does not know stops no check.
	if o := parse("[" + partial + "]"); o.err != nil || len(o.errors) != 0 || len(o.named) != 1 {
		t.Errorf("%+v", o)
	}
	// A server that takes no record errors gets a failure.
	var err error
	for _, e := range NewParser().Parse(context.Background(), strings.NewReader("["+broken+"]"), domain.ParseContext{}) {
		err = e
	}
	if err == nil {
		t.Error("no error without a receiver")
	}
}

func TestReports(t *testing.T) {
	good := `{"message":"\"github.head_ref\" is potentially untrusted. avoid","filepath":"a.yml","line":1,"kind":"expression"}`
	for name, c := range map[string]struct {
		report                   string
		findings, errors, scopes int
		says                     string
	}{
		"clean":                  {"[]\n", 0, 0, 1, ""},
		"white space first":      {"\n  [" + good + "]", 1, 0, 1, ""},
		"no snippet":             {"[" + good + "]", 1, 0, 1, ""},
		"empty":                  {"", 0, 0, 0, "empty"},
		"the text output":        {"a.yml:1:1: oops [expression]", 0, 0, 0, "not JSON"},
		"cut short":              {"[" + good + ",", 1, 0, 0, "EOF"},
		"a bad record":           {`[{"line":"x"},` + good + "]", 1, 1, 0, ""},
		"something else in JSON": {`[{"name":"x"}]`, 0, 1, 0, ""},
	} {
		o := parse(c.report)
		if len(o.findings) != c.findings || len(o.errors) != c.errors || len(o.named) != c.scopes || (o.err == nil) != (c.says == "") || (o.err != nil && !strings.Contains(o.err.Error(), c.says)) {
			t.Errorf("%s: %d findings, record errors %v, named %v, err %v", name, len(o.findings), o.errors, o.named, o.err)
		}
	}
}

func TestTheReaderCanStop(t *testing.T) {
	for range NewParser().Parse(context.Background(), strings.NewReader(file(t, "array.json")), domain.ParseContext{Scanner: func(string, string) { t.Error("named after a stop") }}) {
		break
	}
}

// The module gives what the code gives. (Rampart tests that the manifest recognises the files.)
func TestTheModule(t *testing.T) {
	module := filepath.Join(t.TempDir(), "parser.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", module, ".")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	code, err := os.ReadFile(module)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile("parser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := wasm.NewWasmParserFromSpec("actionlint", manifest, code)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"array.json", "lines.jsonl"} {
		var got outcome
		report := file(t, name)
		for f, err := range p.Parse(context.Background(), strings.NewReader(report), domain.ParseContext{}) {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got.findings = append(got.findings, f)
		}
		a, _ := json.Marshal(got.findings)
		b, _ := json.Marshal(parse(report).findings)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: the module differs from the code:\n%s\n%s", name, a, b)
		}
	}
}
