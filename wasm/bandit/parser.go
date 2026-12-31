// Package bandit parses Bandit Python SAST JSON reports (docs/16 D15, docs/21 §5.5).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"regexp"
	"strings"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/normalize"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// Parser reads Bandit JSON reports.
type Parser struct{}

// NewParser returns a Bandit parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "bandit-json" }

// Detect scores how likely head is a Bandit JSON report.
func (p *Parser) Detect(head []byte, filename string, contentType string) int {
	s := string(head)
	score := 0
	if strings.Contains(s, `"results"`) && strings.Contains(s, `"metrics"`) {
		score += 40
	}
	if strings.Contains(s, `"test_id"`) && strings.Contains(s, `"test_name"`) {
		score += 40
	}
	if strings.Contains(s, `"issue_severity"`) && strings.Contains(s, `"issue_confidence"`) {
		score += 15
	}
	if strings.Contains(strings.ToLower(filename), "bandit") {
		score += 10
	}
	if score > 100 {
		return 100
	}
	return score
}

type banditFinding struct {
	TestID          string `json:"test_id"`
	TestName        string `json:"test_name"`
	IssueText       string `json:"issue_text"`
	IssueSeverity   string `json:"issue_severity"`
	IssueConfidence string `json:"issue_confidence"`
	IssueCWE        struct {
		ID  int    `json:"id"`
		URL string `json:"url"`
	} `json:"issue_cwe"`
	Filename   string `json:"filename"`
	LineNumber int    `json:"line_number"`
	LineRange  []int  `json:"line_range"`
	Code       string `json:"code"`
	MoreInfo   string `json:"more_info"`
}

var errStop = errors.New("stop")

const family = "bandit"

// Parse streams findings from a Bandit JSON report. Bandit does not write its version.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		scanned := false
		err := parseutil.OneOrMany(r, pc, func(dec *json.Decoder) error {
			return parseutil.Object(dec, func(key string) error {
				if key != "results" {
					return parseutil.Skip(dec)
				}
				scanned = true
				return parseutil.ArrayWith(dec, pc, "results", func() error {
					var bf banditFinding
					raw, err := parseutil.Element(dec, &bf)
					if err != nil {
						return err
					}
					if bf.TestID == "" {
						return &domain.RecordError{Message: "it has no test_id"}
					}
					if ctx.Err() != nil || !yield(toRawFinding(bf, raw), nil) {
						return errStop
					}
					return nil
				})
			})
		})
		if err == nil && !scanned {
			err = errors.New("it has no results of Bandit")
		}
		switch {
		case errors.Is(err, errStop):
		case err != nil:
			yield(domain.RawFinding{}, fmt.Errorf("bandit: %w", err))
		case pc.Scanner != nil:
			pc.Scanner(family, "")
		}
	}
}

// lineNumber is what Bandit writes before each line of the code it shows.
var lineNumber = regexp.MustCompile(`(?m)^[0-9]+[ \t]?`)

func toRawFinding(bf banditFinding, raw json.RawMessage) domain.RawFinding {
	sev := domain.ParseSeverity(bf.IssueSeverity)
	if sev == domain.SeverityUnknown || sev == "" {
		sev = domain.SeverityMedium
	}
	var cwes []int
	if bf.IssueCWE.ID > 0 {
		cwes = []int{bf.IssueCWE.ID}
	}
	desc := bf.IssueText
	if bf.MoreInfo != "" {
		desc += "\n\nMore info: " + bf.MoreInfo
	}
	// The snippet tells the finding apart from others in the file. With the numbers in it, a line added above would make it a new one.
	code := &domain.CodeLocation{FilePath: normalize.CleanPath(bf.Filename), StartLine: bf.LineNumber, Snippet: strings.TrimRight(lineNumber.ReplaceAllString(bf.Code, ""), "\n")}
	if n := len(bf.LineRange); n > 0 {
		code.EndLine = bf.LineRange[n-1]
	}
	if code.Snippet != "" {
		code.SnippetHash = normalize.ComputeSnippetHash(code.Snippet)
	}
	var attrs map[string]any
	_ = json.Unmarshal(raw, &attrs)
	return domain.RawFinding{
		RuleID: bf.TestID, RuleName: bf.TestName, ScannerFamily: family, ScannerName: family, Category: domain.CategorySAST,
		ToolRecordID: fmt.Sprintf("%s:%d:%s", bf.Filename, bf.LineNumber, bf.TestID), ToolSeverity: bf.IssueSeverity, Severity: sev,
		Title: normalize.NFC(bf.IssueText), Description: normalize.NFC(desc), Location: domain.Location{Code: code}, CWEs: cwes, Attributes: attrs, RawPayload: raw,
	}
}
