package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
)

func parse(t *testing.T, report string) (found []domain.RawFinding, bad []domain.RecordError, version string, err error) {
	t.Helper()
	pc := domain.ParseContext{
		RecordError: func(re domain.RecordError) { bad = append(bad, re) },
		Scanner:     func(_, v string) { version = v },
	}
	for f, e := range NewParser().Parse(context.Background(), strings.NewReader(report), pc) {
		if e != nil {
			return found, bad, version, e
		}
		found = append(found, f)
	}
	return found, bad, version, nil
}

// The examples that Prowler publishes, one for each provider.
func TestTheExamplesOfProwler(t *testing.T) {
	for file, want := range map[string]int{"aws": 2, "azure": 5, "gcp": 2, "kubernetes": 5} {
		raw, err := os.ReadFile("testdata/" + file + ".ocsf.json")
		if err != nil {
			t.Fatal(err)
		}
		found, bad, version, err := parse(t, string(raw))
		if err != nil || len(bad) != 0 || len(found) != want || version == "" {
			t.Errorf("%s: %d findings, want %d; %v, %v, version %q", file, len(found), want, bad, err, version)
		}
		for _, f := range found {
			if f.RuleID == "" || f.Location.Resource.Key == "" || f.Location.Resource.Address == "" || f.Category != domain.CategoryCSPM || f.ScannerVersion != version || f.Severity == domain.SeverityUnknown {
				t.Errorf("%s: %+v", file, f)
			}
		}
		if NewParser().Detect(raw[:min(len(raw), 64<<10)], "report.json", "") < 90 {
			t.Errorf("%s is not known for a report of Prowler", file)
		}
	}
}

func ocsf(status, code, resource, rest string) string {
	return `{"metadata":{"event_code":"s3_public","product":{"name":"Prowler","version":"5.4.0"}},"severity":"High","status":"` + status + `","status_code":"` + code +
		`","status_detail":"the bucket is public","risk_details":"anybody reads it","finding_info":{"title":"Bucket is public","desc":"looks at the policy"},` +
		`"remediation":{"desc":"block it"},"resources":[` + resource + `]` + rest + `}`
}

func TestARecordOfTheNewFormat(t *testing.T) {
	const bucket = `{"uid":"arn:aws:s3:::data","name":"data","type":"AwsS3Bucket"}`
	found, bad, _, err := parse(t, "["+ocsf("New", "FAIL", bucket, "")+"]")
	if err != nil || len(bad) != 0 || len(found) != 1 {
		t.Fatalf("%v %v %v", found, bad, err)
	}
	f := found[0]
	if f.RuleID != "s3_public" || f.Title != "Bucket is public: data" || f.Severity != domain.SeverityHigh || f.ScannerFamily != "prowler" || f.ScannerVersion != "5.4.0" {
		t.Errorf("%+v", f)
	}
	if want := "looks at the policy\n\nthe bucket is public\n\nRisk: anybody reads it\n\nRemediation:\nblock it"; f.Description != want {
		t.Errorf("description %q", f.Description)
	}
	if r := *f.Location.Resource; r != (domain.ResourceLocation{Address: "data", Key: "arn:aws:s3:::data", Type: "AwsS3Bucket"}) {
		t.Errorf("resource %+v", r)
	}
	for name, rec := range map[string]string{
		"it passed": ocsf("New", "PASS", bucket, ""), "a person has to look": ocsf("New", "MANUAL", bucket, ""), "it is on the mute list": ocsf("Suppressed", "FAIL", bucket, ""),
	} {
		if found, bad, _, err := parse(t, "["+rec+"]"); len(found) != 0 || len(bad) != 0 || err != nil {
			t.Errorf("%s: %v %v %v", name, found, bad, err)
		}
	}
}

// Two resources with one key would be one finding, and a key that changes makes a new one with each scan.
func TestWhatTellsResourcesApart(t *testing.T) {
	key := func(resource, rest string) string {
		found, _, _, err := parse(t, ocsf("New", "FAIL", resource, rest))
		if err != nil || len(found) != 1 {
			t.Fatalf("%s: %v %v", resource, found, err)
		}
		return found[0].Location.Resource.Key
	}
	account := func(id string) string { return `,"cloud":{"account":{"uid":"` + id + `"}}` }
	for _, c := range []struct{ resource, rest, want string }{
		{`{"uid":"AppInsights","name":"AppInsights"}`, account("sub-1"), "sub-1/AppInsights"},
		{`{"uid":"/subscriptions/sub-1/x","name":"x"}`, account("sub-1"), "/subscriptions/sub-1/x"},
		{`{"uid":"6f1c-9a","name":"api","namespace":"shop"}`, "", "shop/api"},
		{`{"name":"only-a-name"}`, "", "only-a-name"},
		{"", account("123"), "123"},
	} {
		if got := key(c.resource, c.rest); got != c.want {
			t.Errorf("%s %s: key %q, want %q", c.resource, c.rest, got, c.want)
		}
	}
	// Prowler 3 outside AWS gives no ARN.
	found, _, _, err := parse(t, `[{"CheckID":"c","Status":"FAIL","ResourceId":"a"},{"CheckID":"c","Status":"FAIL","ResourceId":"b"},{"CheckID":"c","Status":"FAIL","ResourceArn":"arn:c"}]`)
	if err != nil || len(found) != 3 || found[0].Location.Resource.Key != "a" || found[1].Location.Resource.Key != "b" || found[2].Location.Resource.Address != "arn:c" {
		t.Errorf("%+v %v", found, err)
	}
}

func TestARecordThatCannotBeRead(t *testing.T) {
	good := `{"CheckID":"c","Status":"FAIL","ResourceId":"a"}`
	for name, report := range map[string]string{
		"in a list": `[{"CheckID":7},{"nothing":1},` + good + `]`, "in lines": `{"CheckID":7}` + "\n" + `{"nothing":1}` + "\n" + good,
	} {
		found, bad, _, err := parse(t, report)
		if err != nil || len(found) != 1 || len(bad) != 2 || bad[0].Where != "record 1" || bad[1].Where != "record 2" {
			t.Errorf("%s: %d findings, %v, %v", name, len(found), bad, err)
		}
		// Without anybody to tell, the report ends there.
		failed := false
		for _, err := range NewParser().Parse(context.Background(), strings.NewReader(report), domain.ParseContext{}) {
			failed = failed || err != nil
		}
		if !failed {
			t.Errorf("%s: the record is passed over in silence", name)
		}
	}
	if _, _, _, err := parse(t, good+"\n"+`{"CheckID":"d","Sta`); err == nil {
		t.Error("the last line is cut, and nobody is told")
	}
}

func TestTheReaderCanStop(t *testing.T) {
	recs := make([]string, 5)
	for i := range recs {
		recs[i] = `{"CheckID":"c","Status":"FAIL"}`
	}
	n := 0
	for range NewParser().Parse(context.Background(), strings.NewReader("["+strings.Join(recs, ",")+"]"), domain.ParseContext{Scanner: func(string, string) { t.Error("a report that was not read to its end names a tool") }}) {
		if n++; n == 2 {
			break
		}
	}
	if n != 2 || !json.Valid([]byte(recs[0])) {
		t.Errorf("%d", n)
	}
}
