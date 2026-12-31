// Package snyk parses Snyk CLI JSON reports (docs/16 D15, docs/21 §5.5).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"strconv"
	"strings"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// Parser reads Snyk JSON reports.
type Parser struct{}

// NewParser returns a Snyk parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "snyk-json" }

// Detect scores how likely head is a Snyk JSON report.
func (p *Parser) Detect(head []byte, filename string, contentType string) int {
	s := string(head)
	score := 0
	if strings.Contains(s, `"vulnerabilities"`) && strings.Contains(s, `"packageManager"`) {
		score += 45
	}
	if strings.Contains(s, `"SNYK-`) || strings.Contains(s, `"snyk"`) {
		score += 35
	}
	if strings.Contains(s, `"filtered"`) || strings.Contains(s, `"uniqueCount"`) {
		score += 15
	}
	if strings.Contains(strings.ToLower(filename), "snyk") {
		score += 15
	}
	if score > 100 {
		return 100
	}
	return score
}

type snykFinding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	PackageName string   `json:"packageName"`
	Version     string   `json:"version"`
	FixedIn     []string `json:"fixedIn"`
	CVSSv3      string   `json:"CVSSv3"`
	CVSSScore   float64  `json:"cvssScore"`
	Identifiers struct {
		CVE  []string `json:"CVE"`
		CWE  []string `json:"CWE"`
		GHSA []string `json:"GHSA"`
	} `json:"identifiers"`
	From []string `json:"from"`
}

var errStop = errors.New("stop")

// Parse streams findings from a Snyk JSON report: one project, or a list of them. Snyk does not write its version.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		err := parseutil.OneOrMany(r, pc, func(dec *json.Decoder) error { return walkProject(ctx, dec, pc, yield) })
		switch {
		case errors.Is(err, errStop):
		case err != nil:
			yield(domain.RawFinding{}, fmt.Errorf("snyk: %w", err))
		case pc.Scanner != nil:
			pc.Scanner("snyk", "")
		}
	}
}

func walkProject(ctx context.Context, dec *json.Decoder, pc domain.ParseContext, yield func(domain.RawFinding, error) bool) error {
	scanned := false
	err := parseutil.Object(dec, func(key string) error {
		if key != "vulnerabilities" {
			return parseutil.Skip(dec)
		}
		scanned = true
		return parseutil.ArrayWith(dec, pc, "vulnerabilities", func() error {
			var sf snykFinding
			if _, err := parseutil.Element(dec, &sf); err != nil {
				return err
			}
			if sf.ID == "" {
				return nil
			}
			raw, _ := json.Marshal(sf)
			if ctx.Err() != nil || !yield(toRawFinding(sf, raw), nil) {
				return errStop
			}
			return nil
		})
	})
	if err == nil && !scanned { // {"ok": false, "error": ...}: the test did not run, so what it found before is not gone
		return &domain.RecordError{Message: "it has no vulnerabilities key: Snyk writes this when the test of a project failed"}
	}
	return err
}

func toRawFinding(sf snykFinding, raw json.RawMessage) domain.RawFinding {
	sev := domain.ParseSeverity(sf.Severity)
	if sev == domain.SeverityUnknown || sev == "" {
		sev = domain.SeverityMedium
	}

	var vulnIDs []string
	vulnIDs = append(vulnIDs, sf.Identifiers.CVE...)
	vulnIDs = append(vulnIDs, sf.Identifiers.GHSA...)
	if len(vulnIDs) == 0 {
		vulnIDs = []string{sf.ID}
	}

	var cwes []int
	for _, c := range sf.Identifiers.CWE {
		clean := strings.TrimPrefix(strings.TrimSpace(strings.ToUpper(c)), "CWE-")
		if id, err := strconv.Atoi(clean); err == nil && id > 0 {
			cwes = append(cwes, id)
		}
	}

	fixedVer := ""
	if len(sf.FixedIn) > 0 {
		fixedVer = sf.FixedIn[0]
	}

	title := sf.Title
	if title == "" {
		title = fmt.Sprintf("%s in %s", sf.ID, sf.PackageName)
	}

	var attrs map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &attrs)
	}

	return domain.RawFinding{
		RuleID:        sf.ID,
		RuleName:      sf.Title,
		ScannerFamily: "snyk",
		Category:      domain.CategorySCA,
		ToolRecordID:  fmt.Sprintf("%s:%s@%s", sf.ID, sf.PackageName, sf.Version),
		ToolSeverity:  sf.Severity,
		Severity:      sev,
		Title:         title,
		Description:   sf.Description,
		Location: domain.Location{
			Package: &domain.PackageLocation{
				ComponentName:    sf.PackageName,
				InstalledVersion: sf.Version,
				FixedVersion:     fixedVer,
			},
		},
		CWEs:       cwes,
		VulnIDs:    vulnIDs,
		CVSSVector: sf.CVSSv3,
		Attributes: attrs,
		RawPayload: raw,
	}
}
