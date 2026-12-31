package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
)

func read(t testing.TB, report string) (out []domain.RawFinding, scanners string, bad []domain.RecordError, failed error) {
	t.Helper()
	var named []string
	pc := domain.ParseContext{
		RecordError: func(e domain.RecordError) { bad = append(bad, e) },
		Scanner:     func(f, _ string) { named = append(named, f) },
	}
	for f, err := range NewParser().Parse(context.Background(), strings.NewReader(report), pc) {
		if err != nil {
			return out, strings.Join(named, " "), bad, err
		}
		out = append(out, f)
	}
	return out, strings.Join(named, " "), bad, nil
}

// The samples of the policy working group.
func TestTheSamples(t *testing.T) {
	want := map[string]struct {
		findings int
		scanner  string
	}{
		"sample-cis-k8s": {3, "kube-bench-adapter"}, "sample-co": {2, "openshift-compliance-operator"}, "sample-falco-policy": {2, "falco-agent"},
		"sample-rhacm-policy": {1, "rhacm-configuration-policy"}, "sample-v1beta2-kyverno": {0, "kyverno"},
	}
	files, _ := filepath.Glob("testdata/*.json")
	if len(files) != len(want) {
		t.Errorf("%d samples", len(files))
	}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		w := want[strings.TrimSuffix(filepath.Base(path), ".json")]
		got, scanners, bad, err := read(t, string(b))
		if err != nil || len(bad) != 0 || len(got) != w.findings || scanners != w.scanner {
			t.Errorf("%s: %d findings, %q, %v, %v", path, len(got), scanners, bad, err)
		}
		for _, f := range got {
			if f.ScannerFamily != w.scanner || f.Category != domain.CategoryCompliance || f.RuleID == "" || f.Title == "" || f.Severity == "" || len(f.RawPayload) == 0 {
				t.Errorf("%s: %+v", path, f)
			}
		}
	}
}

func kyverno(results string) string {
	return `{"apiVersion":"wgpolicyk8s.io/v1alpha2","kind":"PolicyReport","metadata":{"name":"r","namespace":"shop","annotations":{"rampart.aspm.dev/subject":"prod/shop/Deployment/web"},
		"ownerReferences":[{"kind":"ReplicaSet","name":"web-6d4"}]},"scope":{"kind":"ReplicaSet","namespace":"shop","name":"web-6d4"},"results":[` + results + `]}`
}

func TestResults(t *testing.T) {
	got, scanners, _, err := read(t, kyverno(`
		{"source":"kyverno","policy":"p","rule":"a","result":"fail","severity":"high","message":"m"},
		{"source":"kyverno","policy":"p","rule":"b","result":"fail"},
		{"source":"kyverno","policy":"p","rule":"c","result":"warn"},
		{"source":"kyverno","policy":"p","rule":"d","result":"error","message":"no answer"},
		{"source":"kyverno","policy":"p","rule":"e","result":"pass"},
		{"source":"kyverno","policy":"p","rule":"f","result":"skip"},
		{"source":"Other Engine","policy":"q","rule":"q","result":"pass"},
		{"policy":"unsaid","result":"fail"}`))
	if err != nil || len(got) != 5 {
		t.Fatalf("%d findings, %v", len(got), err)
	}
	if scanners != "kyverno other engine policy-report" {
		t.Errorf("%q", scanners) // also the engine whose results all pass: what it found before is gone
	}
	for i, want := range []struct {
		rule, title string
		severity    domain.Severity
		family      string
	}{
		{"p/a", "p: a", domain.SeverityHigh, "kyverno"}, {"p/b", "p: b", domain.SeverityMedium, "kyverno"}, {"p/c", "p: c", domain.SeverityLow, "kyverno"},
		{"p/d", "p: d", domain.SeverityLow, "kyverno"}, {"unsaid", "unsaid", domain.SeverityMedium, "policy-report"},
	} {
		f := got[i]
		if f.RuleID != want.rule || f.Title != want.title || f.Severity != want.severity || f.ScannerFamily != want.family || f.Location.Resource.Key != "prod/shop/Deployment/web" {
			t.Errorf("%d: %+v %+v", i, f, f.Location.Resource)
		}
	}
	if d := got[3].Description; !strings.Contains(d, "could not be evaluated") || !strings.Contains(d, "no answer") {
		t.Errorf("%q", d)
	}
}

// What a result lists is what it is about. The report's own subject keeps the name that a new version does not change.
func TestSubjects(t *testing.T) {
	got, _, _, _ := read(t, kyverno(`{"policy":"p","result":"fail","resources":[{"kind":"ReplicaSet","namespace":"shop","name":"web-6d4"},{"kind":"Pod","namespace":"shop","name":"x"},{"kind":"Pod","namespace":"shop","name":"x"},{"kind":"Node","name":"n"}]}`))
	var at []string
	for _, f := range got {
		at = append(at, f.Location.Resource.Key)
	}
	if want := "prod/shop/Deployment/web shop/Pod/x Node/n"; strings.Join(at, " ") != want {
		t.Errorf("%v", at)
	}
	got, _, _, _ = read(t, `{"kind":"ClusterReport","metadata":{"name":"r"},"source":"s","results":[{"policy":"p","result":"fail"}]}`)
	if len(got) != 1 || got[0].Location.Resource != nil {
		t.Errorf("%+v", got)
	}
}

func TestRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		in       string
		findings int
		bad      int
		scanners string
		fails    bool
	}{
		"no results":                              {`{"kind":"PolicyReport","metadata":{"name":"r"},"source":"kyverno"}`, 0, 0, "kyverno", false},
		"no results, no source":                   {`{"kind":"PolicyReport","metadata":{"name":"r"}}`, 0, 0, "", false},
		"a result without policy, and a good one": {kyverno(`{"source":"kyverno","result":"fail"},{"source":"kyverno","policy":"p","result":"fail"}`), 1, 1, "", false},
		"a result of another shape":               {kyverno(`{"source":"kyverno","policy":["p"]}`), 0, 1, "", false},
		"another kind":                            {`{"kind":"Policy","metadata":{"name":"r"}}`, 0, 1, "", false},
		"an empty list":                           {`{"kind":"List","items":[]}`, 0, 0, "", false},
		"cut short":                               {`{"kind":"List","items":[`, 0, 0, "", true},
	} {
		got, scanners, bad, err := read(t, c.in)
		if len(got) != c.findings || len(bad) != c.bad || scanners != c.scanners || (err != nil) != c.fails {
			t.Errorf("%s: %d findings, %q, %v, %v", name, len(got), scanners, bad, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(kyverno(`{"source":"kyverno","policy":"p","rule":"a","result":"fail","severity":"high","resources":[{"kind":"Pod","name":"x"}]}`))
	f.Fuzz(func(t *testing.T, in string) {
		got, _, _, _ := read(t, in)
		for _, x := range got {
			if x.RuleID == "" || x.Title == "" || x.ScannerFamily == "" {
				t.Errorf("%+v", x)
			}
		}
	})
}
