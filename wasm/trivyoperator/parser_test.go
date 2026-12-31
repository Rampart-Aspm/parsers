package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
)

// read gives the findings of a report, the scanners it names, the records it could not read, and why it failed.
func read(t testing.TB, report string) (out []domain.RawFinding, scanners []string, bad []domain.RecordError, failed error) {
	t.Helper()
	pc := domain.ParseContext{
		RecordError: func(e domain.RecordError) { bad = append(bad, e) },
		Scanner:     func(f, _ string) { scanners = append(scanners, f) },
	}
	for f, err := range NewParser().Parse(context.Background(), strings.NewReader(report), pc) {
		if err != nil {
			return out, scanners, bad, err
		}
		out = append(out, f)
	}
	return out, scanners, bad, nil
}

func sample(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const meta = `"metadata":{"name":"r","namespace":"shop","annotations":{"rampart.aspm.dev/subject":"prod/shop/Deployment/web"},"labels":{"trivy-operator.container.name":"app","trivy-operator.resource.kind":"ReplicaSet","trivy-operator.resource.name":"web-6d4","trivy-operator.resource.namespace":"shop"}}`

func report(kind, body string) string {
	return `{"apiVersion":"aquasecurity.github.io/v1alpha1","kind":"` + kind + `",` + meta + `,"report":{` + body + `}}`
}

// The reports in the documentation of the operator.
func TestTheSamplesOfTheOperator(t *testing.T) {
	for name, want := range map[string]struct {
		findings int
		category domain.FindingCategory
		subject  string
	}{
		"vulnerability":   {2, domain.CategorySCA, "default/ReplicaSet/nginx-6d4cf56db6"},
		"exposedsecret":   {2, domain.CategorySecret, "default/ReplicaSet/app-67b77f5965"},
		"configaudit":     {2, domain.CategoryIaC, "default/ReplicaSet/nginx-6d4cf56db6/container/nginx"},
		"rbacassessment":  {1, domain.CategoryIaC, "default/Role/system:controller:token-cleaner"},
		"infraassessment": {-1, domain.CategoryCompliance, "kube-system/Pod/kube-apiserver-minikube"},
	} {
		got, scanners, bad, err := read(t, sample(t, name))
		if err != nil || len(bad) != 0 || fmt.Sprint(scanners) != "[trivy]" || len(got) == 0 || want.findings >= 0 && len(got) != want.findings {
			t.Errorf("%s: %d findings, %v, %v, %v", name, len(got), scanners, bad, err)
			continue
		}
		for _, f := range got {
			if f.Category != want.category || f.Location.Resource == nil || f.Location.Resource.Key != want.subject || f.RuleID == "" || f.Title == "" || f.Severity == "" || f.ScannerFamily != "trivy" || len(f.RawPayload) == 0 || len(f.Attributes) == 0 {
				t.Errorf("%s: %+v at %+v", name, f, f.Location.Resource)
			}
		}
	}
}

func TestVulnerability(t *testing.T) {
	body := `"artifact":{"repository":"acme/web","tag":"1","digest":"sha256:aa"},"registry":{"server":"ghcr.io"},"os":{"family":"alpine"},"scanner":{"version":"0.77.0"},"vulnerabilities":[`
	got, _, bad, err := read(t, report("VulnerabilityReport", body+
		`{"vulnerabilityID":"CVE-1","resource":"openssl","installedVersion":"3.0","fixedVersion":"3.1","severity":"UNKNOWN","score":9.8,"class":"os-pkgs","target":"acme/web:1"},`+
		`{"vulnerabilityID":"CVE-2","resource":"org.a:b","installedVersion":"1","severity":"HIGH","title":"T","class":"lang-pkgs","packageType":"jar","packagePath":"/app/b.jar","cvss":{"nvd":{"V3Vector":"CVSS:3.1/x","V3Score":7.5},"other":{"V3Score":3}}},`+
		`{"vulnerabilityID":"CVE-3","resource":"left-pad","installedVersion":"1","severity":"LOW","class":"lang-pkgs","target":"app/package-lock.json","packagePURL":"pkg:npm/left-pad@1"},`+
		`{"vulnerabilityID":"","resource":"x"},{"vulnerabilityID":5}]`))
	if err != nil || len(got) != 3 || len(bad) != 2 {
		t.Fatalf("%d findings, %v, %v", len(got), bad, err)
	}
	for i, want := range []struct {
		severity     domain.Severity
		purl, at     string
		title, vetor string
	}{
		{domain.SeverityCritical, "pkg:apk/alpine/openssl@3.0", "app", "openssl: CVE-1", ""},
		{domain.SeverityHigh, "pkg:maven/org.a/b@1", "app/app/b.jar", "T", "CVSS:3.1/x"},
		{domain.SeverityLow, "pkg:npm/left-pad@1", "app/app/package-lock.json", "left-pad: CVE-3", ""},
	} {
		f := got[i]
		if f.Severity != want.severity || f.Location.Package.Purl != want.purl || f.Location.Package.ManifestPath != want.at || f.Title != want.title || f.CVSSVector != want.vetor {
			t.Errorf("%d: %+v %+v", i, f, f.Location.Package)
		}
		if f.Location.Image != "ghcr.io/acme/web@sha256:aa" || f.Location.Resource.Key != "prod/shop/Deployment/web" || f.ScannerVersion != "0.77.0" {
			t.Errorf("%d: %+v", i, f.Location)
		}
	}
	for _, b := range bad {
		if !strings.HasPrefix(b.Where, "VulnerabilityReport shop/r, record ") {
			t.Errorf("%+v", b)
		}
	}
}

// A check that failed for two containers is two findings when the report says which, and one with both messages when it does not. The
// name of the ReplicaSet is in the messages only.
func TestChecks(t *testing.T) {
	got, scanners, bad, err := read(t, report("ConfigAuditReport", `"checks":[
		{"checkID":"A","title":"a","severity":"HIGH","success":false,"messages":["Container 'x' of ReplicaSet 'web-6d4'"],"remediation":"do it"},
		{"checkID":"A","title":"a","severity":"HIGH","success":false,"messages":["Container 'y' of ReplicaSet 'web-6d4'"]},
		{"checkID":"B","severity":"LOW","success":false,"scope":{"type":"Container","value":"x"}},
		{"checkID":"B","severity":"LOW","success":false,"scope":{"type":"Container","value":"y"}},
		{"checkID":"C","severity":"LOW","success":true},{"severity":"LOW","success":false},{"checkID":"D","severity":"LOW"}]`))
	if err != nil || len(got) != 3 || len(bad) != 2 {
		t.Fatalf("%d findings, %v, %v", len(got), bad, err)
	}
	if len(scanners) != 0 {
		t.Errorf("records could not be read, and %v is named: what they found would be closed", scanners)
	}
	if d := got[0].Description; !strings.Contains(d, "'x'") || !strings.Contains(d, "'y'") || !strings.Contains(d, "do it") {
		t.Errorf("%q", d)
	}
	var at []string
	for _, f := range got {
		at = append(at, f.Location.Resource.Key)
		if strings.Contains(f.Location.Resource.Key+f.Title+f.RuleID, "web-6d4") {
			t.Errorf("the changing name tells findings apart: %+v", f)
		}
	}
	if want := "prod/shop/Deployment/web prod/shop/Deployment/web/container/x prod/shop/Deployment/web/container/y"; strings.Join(at, " ") != want {
		t.Errorf("%v", at)
	}
}

// A new version of a workload has a ReplicaSet of another name. With the subject of the collector its findings are the same ones.
func TestANewVersionIsTheSameWorkload(t *testing.T) {
	for _, kind := range []string{"VulnerabilityReport", "ExposedSecretReport", "ConfigAuditReport"} {
		one := report(kind, `"vulnerabilities":[{"vulnerabilityID":"CVE-1","resource":"a"}],"secrets":[{"ruleID":"k","target":"/f","match":"***"}],"checks":[{"checkID":"A","success":false}]`)
		a, _, _, _ := read(t, one)
		b, _, _, _ := read(t, strings.ReplaceAll(one, "web-6d4", "web-9f8"))
		if len(a) != 1 || len(b) != 1 {
			t.Fatalf("%s: %d %d", kind, len(a), len(b))
		}
		x, _ := json.Marshal(a[0].Location)
		y, _ := json.Marshal(b[0].Location)
		if string(x) != string(y) {
			t.Errorf("%s: %s and %s", kind, x, y)
		}
	}
}

func TestWhatIsNotAReport(t *testing.T) {
	for name, c := range map[string]struct {
		in            string
		bad, scanners int
		fails         bool
	}{
		"a clean report":            {report("VulnerabilityReport", `"vulnerabilities":[]`), 0, 1, false},
		"an empty list":             {`{"kind":"List","items":[]}`, 0, 0, false},
		"another kind":              {`{"kind":"Deployment","metadata":{"name":"x"}}`, 1, 0, false},
		"a kind of the same group":  {`{"kind":"SbomReport","metadata":{"name":"x"},"report":{}}`, 1, 0, false},
		"no report":                 {`{"kind":"VulnerabilityReport","metadata":{"name":"x"}}`, 1, 0, false},
		"one good, one of any kind": {`{"items":[` + report("VulnerabilityReport", `"vulnerabilities":[]`) + `,{"kind":"Pod"}]}`, 1, 0, false},
		"cut short":                 {`{"items":[` + report("VulnerabilityReport", `"vulnerabilities":[]`), 0, 0, true},
		"not JSON":                  {`kind: VulnerabilityReport`, 0, 0, true},
	} {
		got, scanners, bad, err := read(t, c.in)
		if len(got) != 0 || len(bad) != c.bad || len(scanners) != c.scanners || (err != nil) != c.fails {
			t.Errorf("%s: %d findings, %v, %v, %v", name, len(got), scanners, bad, err)
		}
	}
	// The kinds of the cluster are read as those of a namespace.
	if got, _, _, _ := read(t, report("ClusterConfigAuditReport", `"checks":[{"checkID":"A","success":false}]`)); len(got) != 1 {
		t.Errorf("%d findings", len(got))
	}
}

// The name of a resource that is too long for a label is in an annotation.
func TestALongName(t *testing.T) {
	long := strings.Repeat("n", 80)
	got, _, _, _ := read(t, `{"kind":"ConfigAuditReport","metadata":{"namespace":"shop","labels":{"trivy-operator.resource.kind":"Job","trivy-operator.resource.namespace":"shop"},"annotations":{"trivy-operator.resource.name":"`+long+`"}},"report":{"checks":[{"checkID":"A","success":false}]}}`)
	if len(got) != 1 || got[0].Location.Resource.Key != "shop/Job/"+long {
		t.Errorf("%+v", got)
	}
}

func FuzzParse(f *testing.F) {
	for _, n := range []string{"vulnerability", "exposedsecret", "configaudit"} {
		f.Add(sample(f, n))
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, _, _, _ := read(t, in)
		for _, x := range got {
			if x.RuleID == "" || x.Title == "" || !x.Category.IsValid() {
				t.Errorf("%+v", x)
			}
		}
	})
}
