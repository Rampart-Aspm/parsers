package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
)

func parse(t *testing.T, report string) (found []domain.RawFinding, bad []domain.RecordError, version string, err error) {
	t.Helper()
	pc := domain.ParseContext{RecordError: func(re domain.RecordError) { bad = append(bad, re) }, Scanner: func(_, v string) { version = v }}
	for f, e := range NewParser().Parse(context.Background(), strings.NewReader(report), pc) {
		if e != nil {
			return found, bad, version, e
		}
		found = append(found, f)
	}
	return found, bad, version, nil
}

func TestAReport(t *testing.T) {
	raw, err := os.ReadFile("testdata/zap.json")
	if err != nil {
		t.Fatal(err)
	}
	found, bad, version, err := parse(t, string(raw))
	if err != nil || len(bad) != 0 || len(found) != 1 || version != "2.14.0" {
		t.Fatalf("%v %v %v %q", found, bad, err, version)
	}
	f := found[0]
	if f.RuleID != "40012" || f.Severity != domain.SeverityHigh || f.ScannerVersion != "2.14.0" || len(f.CWEs) != 1 || f.CWEs[0] != 79 || !strings.HasSuffix(f.Description, "Evidence: <script>alert(1)</script>") {
		t.Errorf("%+v", f)
	}
	if w := *f.Location.Web; w != (domain.WebLocation{NormalizedURL: "https://test.example.com/search", Method: "GET", Parameter: "q"}) {
		t.Errorf("%+v", w)
	}
}

// As the template of ZAP writes it: small letters in pluginid, texts escaped for a page, and the kinds of one alert told apart by alertRef.
const written = `{"@programName":"ZAP","@version":"2.17.0","site":[{"@name":"https://a.example","alerts":[
 {"pluginid":"10038","alertRef":"10038-1","alert":"CSP &amp; more","riskcode":"2","confidence":"3","riskdesc":"Medium (High)","desc":"<p>First.</p><p>Second &lt;b&gt;.</p>","solution":"<p>Set it.</p>","cweid":"693",
  "instances":[{"uri":"https://a.example/s?a=1&amp;b=2","method":"GET","param":"","evidence":""},{"uri":"https://a.example/t","method":"POST","param":"q","evidence":"e"}]},
 {"pluginid":"10038","alertRef":"10038-2","alert":"CSP","riskcode":"0","desc":"","cweid":"-1","instances":[]},
 {"alert":"nameless"},
 {"pluginid":"3","riskcode":"1","instances":[]}]}]}`

func TestWhatZAPWrites(t *testing.T) {
	found, bad, _, err := parse(t, written)
	if err != nil || len(found) != 4 || len(bad) != 1 || bad[0].Where != "alert 3 of https://a.example" {
		t.Fatalf("%d findings, %v, %v", len(found), bad, err)
	}
	f := found[0]
	if f.RuleID != "10038-1" || f.Title != "CSP & more" || f.Description != "First.\n\nSecond <b>.\n\nSolution: Set it." || f.Location.Web.NormalizedURL != "https://a.example/s?a=1&b=2" {
		t.Errorf("%+v %+v", f, f.Location.Web)
	}
	if strings.Contains(string(f.RawPayload), "a.example/t") || !strings.Contains(string(found[1].RawPayload), "a.example/t") || f.Attributes["instances"] != nil {
		t.Errorf("a finding holds the places of others: %s", f.RawPayload)
	}
	if g := found[2]; g.RuleID != "10038-2" || g.Severity != domain.SeverityInfo || g.Location.Web.NormalizedURL != "https://a.example" || len(g.CWEs) != 0 {
		t.Errorf("%+v", g)
	}
	if found[3].Title != "ZAP alert 3" {
		t.Errorf("%+v", found[3])
	}
	if s := NewParser().Detect([]byte(written), "x.json", ""); s < 90 {
		t.Errorf("the report is not known: %d", s)
	}
	n := 0
	for range NewParser().Parse(context.Background(), strings.NewReader(written), domain.ParseContext{RecordError: func(domain.RecordError) {}, Scanner: func(string, string) { t.Error("a report that was not read to its end names a tool") }}) {
		if n++; n == 2 {
			break
		}
	}
}
