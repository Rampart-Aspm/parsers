// Package checkov parses Checkov IaC JSON reports (docs/16 D15, docs/21 §5.5).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// Parser reads Checkov JSON reports.
type Parser struct{}

// NewParser returns a Checkov parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "checkov-json" }

// Detect scores how likely head is a Checkov JSON report.
func (p *Parser) Detect(head []byte, filename string, contentType string) int {
	s := string(head)
	if strings.Contains(s, `"runs"`) { // a SARIF file (Checkov can write one) is the SARIF parser's
		return 0
	}
	score := 0
	if strings.Contains(s, `"check_type"`) || strings.Contains(s, `"results"`) {
		score += 35
	}
	if strings.Contains(s, `"failed_checks"`) || strings.Contains(s, `"passed_checks"`) {
		score += 45
	}
	if strings.Contains(s, `"check_id"`) && strings.Contains(s, `"check_name"`) {
		score += 15
	}
	if strings.Contains(strings.ToLower(filename), "checkov") {
		score += 10
	}
	if score > 100 {
		return 100
	}
	return score
}

type checkovFinding struct {
	CheckID     string `json:"check_id"`
	CheckName   string `json:"check_name"`
	CheckResult struct {
		Result string `json:"result"`
	} `json:"check_result"`
	FilePath      string `json:"file_path"`
	FileLineRange []int  `json:"file_line_range"`
	Resource      string `json:"resource"`
	Severity      string `json:"severity"`
	Description   string `json:"description"`
	Guideline     string `json:"guideline"`
	CheckClass    string `json:"check_class"`
}

var errStop = errors.New("stop")

// Parse streams failed checks from a Checkov JSON report: one object, or a list of them when Checkov looked at more than one framework.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		version := ""
		err := parseutil.OneOrMany(r, pc, func(dec *json.Decoder) error { return walkReport(ctx, dec, pc, &version, yield) })
		switch {
		case errors.Is(err, errStop):
		case err != nil:
			yield(domain.RawFinding{}, fmt.Errorf("checkov: %w", err))
		case pc.Scanner != nil:
			pc.Scanner("checkov", version)
		}
	}
}

func walkReport(ctx context.Context, dec *json.Decoder, pc domain.ParseContext, version *string, yield func(domain.RawFinding, error) bool) error {
	known := false
	err := parseutil.Object(dec, func(key string) error {
		switch key {
		case "results":
			return parseutil.Object(dec, func(key string) error {
				if key != "failed_checks" {
					return parseutil.Skip(dec)
				}
				known = true
				return parseutil.ArrayWith(dec, pc, "results.failed_checks", func() error {
					var cf checkovFinding
					if _, err := parseutil.Element(dec, &cf); err != nil {
						return err
					}
					if cf.CheckID == "" {
						return nil
					}
					if ctx.Err() != nil || !yield(toRawFinding(cf), nil) {
						return errStop
					}
					return nil
				})
			})
		case "summary":
			var sum struct {
				Version string `json:"checkov_version"`
			}
			err := dec.Decode(&sum)
			*version = sum.Version
			return err
		case "checkov_version": // without anything to look at, the summary is the whole report
			known = true
			return dec.Decode(version)
		}
		return parseutil.Skip(dec)
	})
	if err == nil && !known {
		return &domain.RecordError{Message: "it has no results of Checkov"}
	}
	return err
}

func toRawFinding(cf checkovFinding) domain.RawFinding {
	sev := domain.ParseSeverity(cf.Severity)
	if sev == domain.SeverityUnknown || sev == "" {
		sev = domain.SeverityMedium
	}

	startLine := 1
	endLine := 1
	if len(cf.FileLineRange) >= 1 {
		startLine = cf.FileLineRange[0]
	}
	if len(cf.FileLineRange) >= 2 {
		endLine = cf.FileLineRange[1]
	}

	desc := cf.Description
	if desc == "" {
		desc = cf.CheckName
	}
	if cf.Guideline != "" {
		desc += "\n\nGuideline: " + cf.Guideline
	}

	raw, _ := json.Marshal(cf)
	var attrs map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &attrs)
	}

	return domain.RawFinding{
		RuleID:        cf.CheckID,
		RuleName:      cf.CheckName,
		ScannerFamily: "checkov",
		Category:      domain.CategoryIaC,
		ToolRecordID:  fmt.Sprintf("%s:%s", cf.FilePath, cf.Resource),
		ToolSeverity:  cf.Severity,
		Severity:      sev,
		Title:         fmt.Sprintf("%s on %s", cf.CheckName, cf.Resource),
		Description:   desc,
		Location: domain.Location{
			Code: &domain.CodeLocation{
				FilePath:  cf.FilePath,
				StartLine: startLine,
				EndLine:   endLine,
			},
			Resource: &domain.ResourceLocation{
				Address: cf.Resource,
				Type:    cf.CheckClass,
			},
		},
		Attributes: attrs,
		RawPayload: raw,
	}
}
