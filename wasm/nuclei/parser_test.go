package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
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

const missing = `{"template-id":"http-missing-security-headers","matcher-name":"x-frame-options","matcher-status":true,"info":{"name":"Missing headers","severity":"info","description":"d","remediation":"add it",` +
	`"classification":{"cve-id":["cve-2021-1"],"cwe-id":["cwe-693"],"cvss-metrics":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}},"host":"example.com","matched-at":"https://example.com/a","response":"HTTP/1.1 200 body","template-encoded":"aWQ=","request":"GET /a"}`

func TestARecord(t *testing.T) {
	found, bad, err := parse(t, missing)
	if err != nil || len(bad) != 0 || len(found) != 1 {
		t.Fatalf("%v %v %v", found, bad, err)
	}
	f := found[0]
	if f.RuleID != "http-missing-security-headers:x-frame-options" || f.RuleName != "Missing headers" || f.Title != "Missing headers: x-frame-options" || f.Severity != domain.SeverityInfo ||
		f.Description != "d\n\nRemediation: add it" || len(f.CWEs) != 1 || f.CWEs[0] != 693 || len(f.VulnIDs) != 1 || f.VulnIDs[0] != "CVE-2021-1" || f.CVSSVector == "" {
		t.Errorf("%+v", f)
	}
	if w := f.Location.Web; w == nil || w.NormalizedURL != "https://example.com/a" {
		t.Errorf("%+v", w)
	}
	if strings.Contains(string(f.RawPayload), "HTTP/1.1") || strings.Contains(string(f.RawPayload), "template-encoded") || f.Attributes["response"] != nil || f.Attributes["request"] != "GET /a" {
		t.Errorf("the record holds what it should not: %s", f.RawPayload)
	}
}

func TestReports(t *testing.T) {
	other := strings.ReplaceAll(missing, "x-frame-options", "referrer-policy")
	for name, c := range map[string]struct {
		report     string
		found, bad int
	}{
		"lines":                        {missing + "\n" + other + "\n", 2, 0},
		"a list":                       {"[" + missing + "," + other + "]", 2, 0},
		"nothing found":                {"", 0, 0},
		"a list of nothing":            {"[]", 0, 0},
		"what did not match":           {strings.Replace(missing, `"matcher-status":true`, `"matcher-status":false`, 1), 0, 0},
		"no address but the host":      {`{"template-id":"a","host":"h"}`, 1, 0},
		"a record of something else":   {`{"a":1}` + "\n" + missing, 1, 1},
		"a record with another shape":  {`{"template-id":7}` + "\n" + missing, 1, 1},
		"a record of an older version": {`{"template-id":"a","info":{"severity":"low"},"matched-at":"h"}`, 1, 0},
	} {
		found, bad, err := parse(t, c.report)
		if err != nil || len(found) != c.found || len(bad) != c.bad {
			t.Errorf("%s: %d findings, %v, %v", name, len(found), bad, err)
		}
		for i, f := range found {
			if f.Title == "" || f.Location.Web.NormalizedURL == "" || i > 0 && f.RuleID == found[0].RuleID {
				t.Errorf("%s: %+v", name, f)
			}
		}
	}
	raw, err := os.ReadFile("testdata/nuclei.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if found, _, err := parse(t, string(raw)); err != nil || len(found) != 1 || found[0].Location.Web.NormalizedURL != "https://vpn.example.com" {
		t.Errorf("%+v %v", found, err)
	}
}
