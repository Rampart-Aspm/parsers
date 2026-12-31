package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

// issue is a page with one issue of these fields.
func issue(fields string) string {
	return `{"paging":{"pageIndex":1,"pageSize":500,"total":1},"issues":[{"key":"k","rule":"java:S1","component":"p:a.java","project":"p","line":1,"message":"m",` + fields + `}]}`
}

func hotspot(fields string) string {
	return `{"paging":{"pageIndex":1,"pageSize":500,"total":1},"hotspots":[{"key":"k","ruleKey":"java:S1","component":"p:a.java","project":"p","line":1,"message":"m",` + fields + `}]}`
}

func TestIssues_TwoPagesOneAfterTheOther(t *testing.T) {
	o := parse(file(t, "issues-two-pages.json"))
	if o.err != nil || len(o.errors) != 0 || !reflect.DeepEqual(o.named, []string{"sonarqube"}) {
		t.Fatalf("err %v, record errors %v, named %v", o.err, o.errors, o.named)
	}
	type row struct {
		rule, path string
		line       int
		category   domain.FindingCategory
		severity   domain.Severity
		word       string
	}
	var got []row
	for _, f := range o.findings {
		got = append(got, row{f.RuleID, f.Location.Code.FilePath, f.Location.Code.StartLine, f.Category, f.Severity, f.ToolSeverity})
	}
	want := []row{ // not the unused method, which is no security issue, and not the accepted one
		{"java:S3649", "src/main/java/acme/OrderDao.java", 42, domain.CategorySAST, domain.SeverityCritical, "BLOCKER"},
		{"java:S5443", "src/main/java/acme/Export.java", 17, domain.CategorySAST, domain.SeverityHigh, "HIGH"},
		{"secrets:S6290", "config/dev.properties", 3, domain.CategorySecret, domain.SeverityCritical, "BLOCKER"},
		{"docker:S6471", "Dockerfile", 1, domain.CategoryIaC, domain.SeverityMedium, "MEDIUM"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	f := o.findings[0]
	if f.RuleName != "Database queries should not be vulnerable to injection attacks" || f.ToolRecordID != "AX1" || f.Location.Code.SnippetHash != "0a1b" ||
		f.Location.Code.StartColumn != 9 || f.Location.Code.EndColumn != 41 || f.Attributes["effort"] != "30min" || len(f.RawPayload) == 0 {
		t.Errorf("finding: %+v %+v", f, f.Location.Code)
	}
}

func TestAnArrayOfPagesIsTheSame(t *testing.T) {
	pages := file(t, "issues-two-pages.json")
	array := "\n [" + strings.Replace(pages, "\n}\n{", "\n},\n{", 1) + "]"
	a, b := parse(pages), parse(array)
	if b.err != nil || !reflect.DeepEqual(a, b) {
		t.Errorf("array: err %v, %d findings; want %d", b.err, len(b.findings), len(a.findings))
	}
}

func TestHotspots(t *testing.T) {
	o := parse(file(t, "hotspots.json"))
	if o.err != nil || len(o.findings) != 2 || !reflect.DeepEqual(o.named, []string{"sonarqube-hotspots"}) {
		t.Fatalf("%+v", o)
	}
	for i, want := range []domain.Severity{domain.SeverityMedium, domain.SeverityInfo} { // one step under HIGH and LOW
		if f := o.findings[i]; f.Severity != want || f.ScannerFamily != "sonarqube-hotspots" {
			t.Errorf("%d: %s %s, want %s", i, f.ScannerFamily, f.Severity, want)
		}
	}
}

// A page that is missing looks like findings that were fixed: the server must not be told that the tool is all here.
func TestAMissingPageIsReported(t *testing.T) {
	pages := file(t, "issues-two-pages.json")
	first, second, _ := strings.Cut(pages, "\n}\n{")
	first, second = first+"\n}", "{"+second
	hotspots := file(t, "hotspots.json")
	for name, c := range map[string]struct {
		report string
		named  []string
		says   string
	}{
		"only the first":            {first, nil, "3 of 6"},
		"only the second":           {second, nil, "3 of 6"},
		"with complete hotspots":    {first + hotspots, []string{"sonarqube-hotspots"}, "3 of 6"},
		"one search of two":         {pages + first, nil, "3 of 6"},
		"no total":                  {`{"issues":[]}`, nil, "how many"},
		"more than SonarQube gives": {`{"paging":{"pageIndex":1,"total":10001},"issues":[]}`, nil, "10000"},
		"a page twice, one missing": {numbered(1, 3, 0, 1) + numbered(2, 3, 1), nil, "2 of 3"},
	} {
		o := parse(c.report)
		if o.err != nil || len(o.errors) != 1 || !strings.Contains(o.errors[0].Message, c.says) || !reflect.DeepEqual(o.named, c.named) {
			t.Errorf("%s: err %v, record errors %v, named %v", name, o.err, o.errors, o.named)
		}
		// A server that takes no record errors gets a failure, and not half a report.
		var err error
		for _, e := range NewParser().Parse(context.Background(), strings.NewReader(c.report), domain.ParseContext{}) {
			err = e
		}
		if err == nil {
			t.Errorf("%s: no error without a receiver", name)
		}
	}
	if o := parse(pages + hotspots); len(o.errors) != 0 || len(o.named) != 2 {
		t.Errorf("two complete searches: %v, named %v", o.errors, o.named)
	}
}

// numbered is a page of vulnerabilities with these numbers as keys.
func numbered(index, total int, numbers ...int) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"paging":{"pageIndex":%d,"pageSize":500,"total":%d},"issues":[`, index, total)
	for i, n := range numbers {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"key":"n%d","rule":"java:S1","component":"p:a.java","project":"p","line":%d,"message":"m","type":"VULNERABILITY","severity":"MAJOR"}`, n, n+1)
	}
	return b.String() + "]}"
}

// SonarQube Cloud says 10000 when a project has 21000 issues, and gives 10000. That is not everything: the rest must not be
// taken for fixed.
func TestTheLimitOfASearchIsNotTheEnd(t *testing.T) {
	pages := func(total int) string {
		var b strings.Builder
		for from := 0; from < total; from += 500 {
			var numbers []int
			for n := from; n < min(from+500, total); n++ {
				numbers = append(numbers, n)
			}
			b.WriteString(numbered(from/500+1, total, numbers...))
		}
		return b.String()
	}
	o := parse(pages(10000))
	if o.err != nil || len(o.findings) != 10000 || len(o.named) != 0 || len(o.errors) != 1 || !strings.Contains(o.errors[0].Message, "impactSoftwareQualities=SECURITY") {
		t.Errorf("10000: err %v, %d findings, record errors %v, named %v", o.err, len(o.findings), o.errors, o.named)
	}
	o = parse(pages(9999))
	if o.err != nil || len(o.findings) != 9999 || len(o.named) != 1 || len(o.errors) != 0 {
		t.Errorf("9999: err %v, %d findings, record errors %v, named %v", o.err, len(o.findings), o.errors, o.named)
	}
}

// The two searches for security overlap: one by the impact, one by the type.
func TestAnIssueOfTwoSearchesIsOneFinding(t *testing.T) {
	o := parse(numbered(1, 3, 0, 1, 2) + numbered(1, 2, 2, 3))
	var keys []string
	for _, f := range o.findings {
		keys = append(keys, f.ToolRecordID)
	}
	if o.err != nil || !reflect.DeepEqual(keys, []string{"n0", "n1", "n2", "n3"}) || len(o.errors) != 0 || !reflect.DeepEqual(o.named, []string{"sonarqube"}) {
		t.Errorf("keys %v, record errors %v, named %v, err %v", keys, o.errors, o.named, o.err)
	}
	// Issues without a key cannot be told apart, so each one stays.
	bare := strings.ReplaceAll(strings.ReplaceAll(numbered(1, 2, 0, 1), `"key":"n0",`, ""), `"key":"n1",`, "")
	if o := parse(bare); len(o.findings) != 2 || len(o.errors) != 0 {
		t.Errorf("without keys: %d findings, record errors %v", len(o.findings), o.errors)
	}
	// The same key in issues and in hotspots is two things.
	if o := parse(issue(`"type":"VULNERABILITY","severity":"MAJOR"`) + hotspot(`"status":"TO_REVIEW","vulnerabilityProbability":"HIGH"`)); len(o.findings) != 2 || len(o.named) != 2 {
		t.Errorf("an issue and a hotspot: %+v", o)
	}
}

func TestCategoryOfARule(t *testing.T) {
	for rule, want := range map[string]domain.FindingCategory{
		"java:S1": domain.CategorySAST, "pythonsecurity:S1": domain.CategorySAST, "githubactions:S1": domain.CategorySAST, "S1": domain.CategorySAST,
		"secrets:S1": domain.CategorySecret, "docker:S1": domain.CategoryIaC, "dockercompose:S1": domain.CategoryIaC, "terraform:S1": domain.CategoryIaC,
	} {
		if got := category(rule); got != want {
			t.Errorf("%s: %s, want %s", rule, got, want)
		}
	}
}

func TestSeverityOfAnIssue(t *testing.T) {
	impact := func(s string) string { return `"impacts":[{"softwareQuality":"SECURITY","severity":"` + s + `"}]` }
	for fields, want := range map[string]domain.Severity{
		impact("BLOCKER"): domain.SeverityCritical, impact("HIGH"): domain.SeverityHigh, impact("MEDIUM"): domain.SeverityMedium,
		impact("LOW"): domain.SeverityLow, impact("INFO"): domain.SeverityInfo, impact("NEW"): domain.SeverityMedium,
		// The impact on security counts, not that of another quality nor the old word.
		`"severity":"INFO","type":"BUG","impacts":[{"softwareQuality":"RELIABILITY","severity":"LOW"},{"softwareQuality":"SECURITY","severity":"HIGH"}]`: domain.SeverityHigh,
		// A vulnerability whose impacts are on other qualities.
		`"type":"VULNERABILITY","severity":"MINOR","impacts":[{"softwareQuality":"RELIABILITY","severity":"HIGH"}]`: domain.SeverityLow,
		// A server without impacts.
		`"type":"VULNERABILITY","severity":"BLOCKER"`: domain.SeverityCritical, `"type":"VULNERABILITY","severity":"CRITICAL"`: domain.SeverityHigh,
		`"type":"VULNERABILITY","severity":"MAJOR"`: domain.SeverityMedium, `"type":"VULNERABILITY","severity":"MINOR"`: domain.SeverityLow,
		`"type":"VULNERABILITY","severity":"INFO"`: domain.SeverityInfo,
	} {
		o := parse(issue(fields))
		if o.err != nil || len(o.findings) != 1 || o.findings[0].Severity != want {
			t.Errorf("%s: %+v, want %s", fields, o, want)
		}
	}
}

func TestWhatIsNotAFinding(t *testing.T) {
	const security = `,"type":"VULNERABILITY","severity":"MAJOR"`
	for name, report := range map[string]string{
		"a bug":                   issue(`"type":"BUG","severity":"BLOCKER"`),
		"a code smell":            issue(`"impacts":[{"softwareQuality":"MAINTAINABILITY","severity":"HIGH"}]`),
		"a false positive":        issue(`"issueStatus":"FALSE_POSITIVE"` + security),
		"accepted":                issue(`"issueStatus":"ACCEPTED"` + security),
		"fixed":                   issue(`"issueStatus":"FIXED"` + security),
		"resolved, an old server": issue(`"status":"RESOLVED","resolution":"WONTFIX"` + security),
		"closed, an old server":   issue(`"status":"CLOSED"` + security),
		"a reviewed hotspot":      hotspot(`"status":"REVIEWED","vulnerabilityProbability":"HIGH"`),
	} {
		o := parse(report)
		if o.err != nil || len(o.findings) != 0 || len(o.named) != 1 || len(o.errors) != 0 {
			t.Errorf("%s: %+v", name, o)
		}
	}
	for name, fields := range map[string]string{"open": `"issueStatus":"OPEN"`, "confirmed": `"issueStatus":"CONFIRMED"`, "reopened, an old server": `"status":"REOPENED"`} {
		if o := parse(issue(fields + security)); len(o.findings) != 1 {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

func TestWhereAFindingIs(t *testing.T) {
	const security = `"type":"VULNERABILITY","severity":"MAJOR"`
	path := func(report string) string {
		o := parse(report)
		if len(o.findings) != 1 {
			t.Fatalf("%+v", o)
		}
		return o.findings[0].Location.Code.FilePath
	}
	if got := path(issue(security)); got != "a.java" {
		t.Errorf("without components: %q", got)
	}
	listed := strings.TrimSuffix(issue(security), "}") + `,"components":[{"key":"p:a.java","path":"module/src/a.java"}]}`
	if got := path(listed); got != "module/src/a.java" {
		t.Errorf("the page's path counts: %q", got)
	}
	if got := path(strings.Replace(issue(security), `"component":"p:a.java"`, `"component":"p"`, 1)); got != "" {
		t.Errorf("an issue of the project has no file: %q", got)
	}
}

func TestWhatCannotBeRead(t *testing.T) {
	for name, c := range map[string]struct{ report, says string }{
		"empty":              {"", "empty"},
		"spaces":             {" \n\t", "empty"},
		"a web page":         {"<html>login</html>", "invalid character"},
		"an error answer":    {`{"errors":[{"msg":"Insufficient privileges"}]}`, "Insufficient privileges"},
		"another API":        {`{"projects":[]}`, "neither issues nor hotspots"},
		"cut short":          {file(t, "hotspots.json")[:600], "EOF"},
		"the second is html": {`{"paging":{"total":0},"issues":[]}<html>`, "invalid character"},
	} {
		o := parse(c.report)
		if o.err == nil || !strings.Contains(o.err.Error(), c.says) || len(o.named) != 0 {
			t.Errorf("%s: err %v, named %v", name, o.err, o.named)
		}
	}
	// One bad record does not stop the others.
	o := parse(`{"paging":{"total":2},"issues":[{"key":5},{"key":"k","rule":"java:S1","type":"VULNERABILITY","component":"p:a","project":"p"}]}`)
	if o.err != nil || len(o.findings) != 1 || len(o.errors) != 1 || o.errors[0].Where != "issues 1" {
		t.Errorf("%+v", o)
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
	p, err := wasm.NewWasmParserFromSpec("sonarqube", manifest, code)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"issues-two-pages.json", "hotspots.json"} {
		report := file(t, name)
		var got []domain.RawFinding
		for f, err := range p.Parse(context.Background(), bytes.NewReader([]byte(report)), domain.ParseContext{}) {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got = append(got, f)
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(parse(report).findings)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: the module differs from the code:\n%s\n%s", name, a, b)
		}
	}
}
