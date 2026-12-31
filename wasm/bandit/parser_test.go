package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/normalize"
)

func parse(t *testing.T, report string) (found []domain.RawFinding, bad []domain.RecordError, err error) {
	t.Helper()
	pc := domain.ParseContext{RecordError: func(re domain.RecordError) { bad = append(bad, re) }}
	for f, e := range NewParser().Parse(context.Background(), strings.NewReader(report), pc) {
		if e != nil {
			return found, bad, e
		}
		found = append(found, f)
	}
	return found, bad, nil
}

func TestAReport(t *testing.T) {
	raw, err := os.ReadFile("testdata/bandit.json")
	if err != nil {
		t.Fatal(err)
	}
	found, bad, err := parse(t, string(raw))
	if err != nil || len(bad) != 0 || len(found) != 1 {
		t.Fatalf("%v %v %v", found, bad, err)
	}
	f := found[0]
	if f.RuleID != "B307" || f.RuleName != "blacklist" || f.Severity != domain.SeverityHigh || len(f.CWEs) != 1 || f.CWEs[0] != 95 || !strings.Contains(f.Description, "More info: https://bandit") {
		t.Errorf("%+v", f)
	}
	c := f.Location.Code
	if c == nil || c.FilePath != "app/vuln.py" || c.StartLine != 13 || c.EndLine != 13 || c.Snippet != "def exec_code(user_input):\n    eval(user_input)" {
		t.Errorf("%+v", c)
	}
	if f.Attributes["issue_confidence"] != "HIGH" {
		t.Errorf("attributes %v", f.Attributes)
	}
	if NewParser().Detect(raw, "x.json", "") < 90 {
		t.Error("the report is not known")
	}
}

func finding(file, line, code string) string {
	return `{"test_id":"B307","issue_text":"t","issue_severity":"LOW","filename":"` + file + `","line_number":` + line + `,"code":"` + code + `"}`
}

// The same code some lines further down is the same finding. The same rule in another file, or on other code, is another one.
func TestWhatTellsFindingsApart(t *testing.T) {
	found, _, err := parse(t, `{"results":[`+strings.Join([]string{
		finding("a.py", "3", `2 x\n3 eval(a)\n`), finding("a.py", "33", `32 x\n33 eval(a)\n`), finding("b.py", "3", `2 x\n3 eval(a)\n`), finding("a.py", "9", `8 x\n9 eval(b)\n`), finding("a.py", "9", ``),
	}, ",")+`]}`)
	if err != nil || len(found) != 5 {
		t.Fatalf("%v %v", found, err)
	}
	key := func(f domain.RawFinding) string {
		return f.RuleID + f.Location.Code.FilePath + f.Location.Code.SnippetHash
	}
	if key(found[0]) != key(found[1]) || key(found[0]) == key(found[2]) || key(found[0]) == key(found[3]) {
		t.Error("a finding is not known again, or taken for another")
	}
	if found[4].Location.Code.SnippetHash != "" || found[0].Location.Code.SnippetHash != normalize.ComputeSnippetHash("x\neval(a)") {
		t.Error("the hash is not the one of the code")
	}
}

func TestARecordThatCannotBeRead(t *testing.T) {
	found, bad, err := parse(t, `{"results":[{"line_number":"x"},{"filename":"a"},`+finding("a", "1", "")+`]}`)
	if err != nil || len(found) != 1 || len(bad) != 2 || bad[0].Where != "results 1" {
		t.Errorf("%d findings, %v, %v", len(found), bad, err)
	}
}
