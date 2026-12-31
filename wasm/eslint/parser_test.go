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

// one is a report of one file with one message of these fields, whose source is two lines.
func one(path, fields string) string {
	return `[{"filePath":"` + path + `","messages":[{` + fields + `}],"errorCount":1,"source":"const a = 1;\nel.innerHTML = a;\n"}]`
}

// The report is what ESLint 10 writes with eslint-plugin-security, no-unsanitized and no-secrets, for a file with a problem of
// each kind, a clean one, one that does not parse and one with a problem that a comment turns off.
func TestOnlySecurityRulesAreRead(t *testing.T) {
	o := parse(file(t, "json-with-metadata.json"))
	if o.err != nil {
		t.Fatal(o.err)
	}
	type row struct {
		rule, path string
		line, cwe  int
		category   domain.FindingCategory
		severity   domain.Severity
		word       string
	}
	var got []row
	for _, f := range o.findings {
		got = append(got, row{f.RuleID, f.Location.Code.FilePath, f.Location.Code.StartLine, f.CWEs[0], f.Category, f.Severity, f.ToolSeverity})
	}
	sast, high, medium := domain.CategorySAST, domain.SeverityHigh, domain.SeverityMedium
	want := []row{ // not no-unused-vars, and not the no-eval of suppressed.js
		{"security/detect-eval-with-expression", "src/bad.js", 4, 95, sast, medium, "warning"},
		{"no-eval", "src/bad.js", 4, 95, sast, high, "error"},
		{"no-new-func", "src/bad.js", 6, 95, sast, high, "error"},
		{"security/detect-child-process", "src/bad.js", 7, 78, sast, medium, "warning"},
		{"security/detect-non-literal-fs-filename", "src/bad.js", 8, 22, sast, medium, "warning"},
		{"no-unsanitized/property", "src/bad.js", 9, 79, sast, high, "error"},
		{"security/detect-unsafe-regex", "src/bad.js", 11, 1333, sast, medium, "warning"},
		{"security/detect-non-literal-regexp", "src/bad.js", 11, 1333, sast, medium, "warning"},
		{"no-secrets/no-secrets", "src/bad.js", 12, 798, domain.CategorySecret, high, "error"},
		{"security/detect-eval-with-expression", "src/suppressed.js", 2, 95, sast, medium, "warning"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	f := o.findings[1]
	if c := f.Location.Code; f.RuleName != "Disallow the use of `eval()`" || !strings.Contains(f.RuleDescription, "https://eslint.org/docs/latest/rules/no-eval") ||
		c.Snippet != "  eval(input);" || c.StartColumn != 3 || c.EndColumn != 7 || f.Title != "`eval` can be harmful." || len(f.RawPayload) == 0 || f.Attributes["messageId"] != "unexpected" {
		t.Errorf("%+v %+v", f, f.Location.Code)
	}
	// broken.js was not checked, so nobody is told that ESLint is all here: the server then closes nothing.
	if len(o.errors) != 1 || o.errors[0].Where != "src/broken.js" || strings.Contains(o.errors[0].Message, "token") || len(o.named) != 0 {
		t.Errorf("record errors %v, named %v", o.errors, o.named)
	}
}

func TestPlainJSONHasTheSameFindings(t *testing.T) {
	a, b := parse(file(t, "json.json")), parse(file(t, "json-with-metadata.json"))
	if a.err != nil || len(a.findings) != len(b.findings) || len(a.errors) != 1 {
		t.Fatalf("err %v, %d findings, want %d", a.err, len(a.findings), len(b.findings))
	}
	for i := range a.findings {
		x, y := a.findings[i], b.findings[i]
		if x.RuleID != y.RuleID || x.Location.Code.SnippetHash != y.Location.Code.SnippetHash || x.Location.Code.FilePath != "/srv/ci/shop/"+y.Location.Code.FilePath {
			t.Errorf("%d: %+v and %+v", i, x.Location.Code, y.Location.Code)
		}
	}
}

func TestPaths(t *testing.T) {
	for _, c := range [][3]string{
		{"/home/runner/work/shop/shop/src/a.js", "", "src/a.js"},
		{"/home/runner/work/shop/shop/web/src/a.js", "/home/runner/work/shop/shop/web", "web/src/a.js"}, // of the repository, not of the folder
		{`D:\a\shop\shop\src\a.js`, `D:\a\shop\shop`, "src/a.js"},
		{"/__w/shop/shop/a.js", "", "a.js"},
		{"/home/runner/work/shop/other/a.js", "", "/home/runner/work/shop/other/a.js"},
		{"/builds/team/shop/src/a.js", "/builds/team/shop", "src/a.js"},
		{"/builds/team/shop/src/a.js", "/builds/team/shop/", "src/a.js"},
		{"/builds/team/shop-2/a.js", "/builds/team/shop", "/builds/team/shop-2/a.js"},
		{`C:\code\shop\a.js`, `C:\code\shop`, "a.js"},
		{"src/a.js", "", "src/a.js"},
	} {
		if got := relative(c[0], c[1]); got != c[2] {
			t.Errorf("%s in %s: %s, want %s", c[0], c[1], got, c[2])
		}
	}
}

func TestASecretIsNotKept(t *testing.T) {
	const secret = "ZWVTjPQSdhwRgl204Hc51YCsritMIzn8B=/p9UyeX7xu6KkAGqfm3FJ+oObLDNEva"
	var found bool
	for _, f := range parse(file(t, "json.json")).findings {
		if f.Category == domain.CategorySecret {
			found = true
			if f.SecretValue != secret || !strings.HasPrefix(f.Title, "Found a string with entropy") {
				t.Errorf("value %q, title %q", f.SecretValue, f.Title)
			}
			f.SecretValue = ""
		}
		if b, _ := json.Marshal(f); strings.Contains(string(b), secret) {
			t.Errorf("%s still has it: %s", f.RuleID, b)
		}
	}
	if !found {
		t.Error("no secret")
	}
	// A message of another form may hold the secret in another place, so it is not kept either.
	f := parse(one("/a.js", `"ruleId":"no-secrets/no-secrets","severity":2,"message":"leaked hunter2hunter2","line":2`)).findings[0]
	if b, _ := json.Marshal(f); strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "innerHTML") || f.Location.Code.SnippetHash == "" {
		t.Errorf("%s", b)
	}
	// Sonar's message does not have the value, and the source does.
	f = parse(one("/a.js", `"ruleId":"sonarjs/no-hardcoded-passwords","severity":1,"message":"Review this potentially hard-coded password.","line":2`)).findings[0]
	if f.Category != domain.CategorySecret || f.Severity != domain.SeverityHigh || f.Location.Code.Snippet != "" || f.Location.Code.SnippetHash == "" || f.Title != "Review this potentially hard-coded password." {
		t.Errorf("%+v %+v", f, f.Location.Code)
	}
}

func TestRules(t *testing.T) {
	for rule, want := range map[string]bool{
		"no-eval": true, "security/detect-object-injection": true, "@microsoft/sdl/no-cookies": true, "sonarjs/sql-queries": true, "vue/no-v-html": true,
		"": false, "no-unused-vars": false, "semi": false, "sonarjs/cognitive-complexity": false, "react/no-unescaped-entities": false, "securityish/x": false,
	} {
		if _, got := security(rule); got != want {
			t.Errorf("%q: %v", rule, got)
		}
	}
}

func TestReports(t *testing.T) {
	clean := `{"filePath":"/a.js","messages":[]}`
	bad := `"ruleId":"no-eval","severity":2,"message":"m","line":2`
	for name, c := range map[string]struct {
		report                   string
		findings, errors, scopes int
		says                     string
	}{
		"clean":                        {"[" + clean + "]", 0, 0, 1, ""},
		"an end beyond the source":     {one("/a.js", `"ruleId":"no-eval","severity":2,"message":"m","line":2,"endLine":9`), 1, 0, 1, ""},
		"clean, with metadata":         {`{"results":[` + clean + `],"metadata":{"cwd":"/","rulesMeta":{}}}`, 0, 0, 1, ""},
		"metadata first":               {`{"metadata":{"cwd":"/x"},"results":[{"filePath":"/x/a.js","messages":[{` + bad + `}]}]}`, 1, 0, 1, ""},
		"a finding":                    {one("/a.js", bad), 1, 0, 1, ""},
		"only style":                   {one("/a.js", `"ruleId":"semi","severity":2,"message":"m","line":1`), 0, 0, 1, ""},
		"an ignored file":              {one("/a.js", `"ruleId":null,"severity":1,"message":"File ignored because of a matching ignore pattern."`), 0, 0, 1, ""},
		"no file":                      {"[]", 0, 0, 0, "no file"},
		"no file, with metadata":       {`{"results":[],"metadata":{}}`, 0, 0, 0, "no file"},
		"no results":                   {`{"metadata":{}}`, 0, 0, 0, "no results"},
		"empty":                        {" \n", 0, 0, 0, "empty"},
		"the text output":              {"/a.js\n  1:1 error", 0, 0, 0, "not JSON"},
		"cut short":                    {"[" + clean + ",", 0, 0, 0, "EOF"},
		"cut short, with metadata":     {`{"results":[` + clean, 0, 0, 0, "EOF"},
		"a message of another shape":   {`[{"filePath":"/a.js","messages":[{"ruleId":7},{` + bad + `}]}]`, 1, 1, 0, ""},
		"a file of another shape":      {`[{"filePath":7},` + clean + `]`, 0, 1, 0, ""},
		"something else in JSON":       {`[{"name":"x"},` + clean + `]`, 0, 1, 0, ""},
		"no source, and a line beyond": {`[{"filePath":"/a.js","messages":[{` + bad + `}]},{"filePath":"/b.js","source":"x","messages":[{` + bad + `}]}]`, 2, 0, 1, ""},
	} {
		o := parse(c.report)
		if len(o.findings) != c.findings || len(o.errors) != c.errors || len(o.named) != c.scopes || (o.err == nil) != (c.says == "") || (o.err != nil && !strings.Contains(o.err.Error(), c.says)) {
			t.Errorf("%s: %d findings, record errors %v, named %v, err %v", name, len(o.findings), o.errors, o.named, o.err)
		}
	}
}

func TestSnippet(t *testing.T) {
	// After --fix the lines are those of the output.
	fixed := strings.Replace(one("/a.js", `"ruleId":"no-eval","severity":2,"message":"m","line":2`), `"source"`, `"output"`, 1)
	if c := parse(fixed).findings[0].Location.Code; c.Snippet != "el.innerHTML = a;" || c.EndLine != 2 {
		t.Errorf("%+v", c)
	}
	long := strings.Repeat("é", maxSnippet+5)
	c := parse(`[{"filePath":"/a.js","source":"` + long + `","messages":[{"ruleId":"no-eval","severity":2,"message":"m","line":1}]}]`).findings[0].Location.Code
	if n := len([]rune(c.Snippet)); n != maxSnippet {
		t.Errorf("snippet of %d characters", n)
	}
}

func TestAServerWithoutRecordErrorsGetsAFailure(t *testing.T) {
	var err error
	for _, e := range NewParser().Parse(context.Background(), strings.NewReader(file(t, "json.json")), domain.ParseContext{}) {
		err = e
	}
	if err == nil {
		t.Error("no error")
	}
}

func TestTheReaderCanStop(t *testing.T) {
	for _, name := range []string{"json.json", "json-with-metadata.json"} {
		for range NewParser().Parse(context.Background(), strings.NewReader(file(t, name)), domain.ParseContext{Scanner: func(string, string) { t.Error("named after a stop") }}) {
			break
		}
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
	p, err := wasm.NewWasmParserFromSpec("eslint", manifest, code)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"json.json", "json-with-metadata.json"} {
		var got outcome
		// The runner of this repository takes no record errors, so the file that does not parse is left out.
		report := strings.ReplaceAll(file(t, name), `"fatal": true`, `"fatal": false`)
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
