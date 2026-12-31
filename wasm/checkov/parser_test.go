package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
)

func TestTheReportsAreRead(t *testing.T) {
	files, _ := filepath.Glob("testdata/*")
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for f, err := range NewParser().Parse(context.Background(), strings.NewReader(string(raw)), domain.ParseContext{}) {
			if err != nil || f.RuleID == "" || f.ScannerFamily != "checkov" {
				t.Fatalf("%s: %+v %v", path, f, err)
			}
			n++
		}
		if n == 0 {
			t.Errorf("%s: no finding", path)
		}
	}
	if len(files) == 0 {
		t.Error("there is no report")
	}
}

// A record that cannot be read is told, once, and the ones after it are read.
func TestARecordThatCannotBeRead(t *testing.T) {
	const report = `{"results":{"failed_checks":[{"check_id":7},{"check_id":"A","file_line_range":[1,2]}]}}`
	var bad []domain.RecordError
	n := 0
	for _, err := range NewParser().Parse(context.Background(), strings.NewReader(report), domain.ParseContext{RecordError: func(re domain.RecordError) { bad = append(bad, re) }}) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != 1 || len(bad) != 1 || bad[0].Where != "results.failed_checks 1" {
		t.Errorf("%d findings, %v", n, bad)
	}
	failed := false
	for _, err := range NewParser().Parse(context.Background(), strings.NewReader(report), domain.ParseContext{}) {
		failed = failed || err != nil
	}
	if !failed {
		t.Error("the record is passed over in silence")
	}
}
