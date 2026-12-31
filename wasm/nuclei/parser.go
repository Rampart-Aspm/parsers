// Package nuclei parses ProjectDiscovery Nuclei JSONL reports (docs/16 D15, docs/21 §5.5).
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
	"github.com/rampart-aspm/parsers/pkg/normalize"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// Parser reads Nuclei JSONL reports.
type Parser struct{}

// NewParser returns a Nuclei parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "nuclei-jsonl" }

// Detect scores how likely head is a Nuclei JSON lines report.
func (p *Parser) Detect(head []byte, filename string, contentType string) int {
	s := string(head)
	score := 0
	if strings.Contains(s, `"template-id"`) || strings.Contains(s, `"template_id"`) {
		score += 45
	}
	if strings.Contains(s, `"matched-at"`) || strings.Contains(s, `"matched_at"`) {
		score += 35
	}
	if strings.Contains(s, `"extracted-results"`) || strings.Contains(s, `"curl-command"`) {
		score += 15
	}
	if strings.Contains(strings.ToLower(filename), "nuclei") {
		score += 15
	}
	if score > 100 {
		return 100
	}
	return score
}

type nucleiFinding struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Description    string `json:"description"`
		Remediation    string `json:"remediation"`
		Classification struct {
			CWEID       []string `json:"cwe-id"`
			CVEID       []string `json:"cve-id"`
			CVSSMetrics string   `json:"cvss-metrics"`
			CVSSScore   float64  `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
	MatcherName      string `json:"matcher-name"`
	MatcherStatus    *bool  `json:"matcher-status"`
	FuzzingMethod    string `json:"fuzzing_method"`
	FuzzingParameter string `json:"fuzzing_parameter"`
	Host             string `json:"host"`
	MatchedAt        string `json:"matched-at"`
}

var errStop = errors.New("stop")

const family = "nuclei"

// Parse streams the findings of a Nuclei report: one record in each line (-jsonl), or a list (-json-export). Nuclei writes only what it found, so
// an empty report is a clean one, and it does not write its version.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		err := parseutil.Records(r, pc, func(raw json.RawMessage) error {
			var nf nucleiFinding
			if err := parseutil.Shape(raw, &nf); err != nil {
				return err
			}
			if nf.TemplateID == "" {
				return &domain.RecordError{Message: "it has no template-id"}
			}
			if nf.MatcherStatus != nil && !*nf.MatcherStatus { // -matcher-status writes also what did not match
				return nil
			}
			if ctx.Err() != nil || !yield(toRawFinding(nf, raw), nil) {
				return errStop
			}
			return nil
		})
		switch {
		case errors.Is(err, errStop):
		case err != nil && !errors.Is(err, parseutil.ErrEmpty):
			yield(domain.RawFinding{}, fmt.Errorf("nuclei: %w", err))
		case pc.Scanner != nil:
			pc.Scanner(family, "")
		}
	}
}

func toRawFinding(nf nucleiFinding, raw json.RawMessage) domain.RawFinding {
	sev := domain.ParseSeverity(nf.Info.Severity)
	if sev == domain.SeverityUnknown || sev == "" {
		sev = domain.SeverityMedium
	}
	target := nf.MatchedAt
	if target == "" {
		target = nf.Host
	}
	// One template can look for many things at one address, such as each missing header. Nuclei names them template:matcher.
	rule, title := nf.TemplateID, nf.Info.Name
	if title == "" {
		title = rule
	}
	name := title
	if nf.MatcherName != "" {
		rule += ":" + nf.MatcherName
		title += ": " + nf.MatcherName
	}
	desc := nf.Info.Description
	if desc == "" {
		desc = title
	}
	if nf.Info.Remediation != "" {
		desc += "\n\nRemediation: " + nf.Info.Remediation
	}
	// The answer of the server and the template can be larger than all the rest, and the answer can hold what the server should have kept.
	var attrs map[string]any
	_ = json.Unmarshal(raw, &attrs)
	delete(attrs, "response")
	delete(attrs, "template-encoded")
	raw, _ = json.Marshal(attrs)
	class := nf.Info.Classification
	return domain.RawFinding{
		RuleID: rule, RuleName: name, ScannerFamily: family, ScannerName: family, Category: domain.CategoryDAST,
		ToolRecordID: rule + ":" + target, ToolSeverity: nf.Info.Severity, Severity: sev, Title: normalize.NFC(title), Description: normalize.NFC(desc),
		Location: domain.Location{Web: &domain.WebLocation{NormalizedURL: target, Method: nf.FuzzingMethod, Parameter: nf.FuzzingParameter}},
		CWEs:     parseutil.CWEs(class.CWEID...), VulnIDs: upper(class.CVEID), CVSSVector: class.CVSSMetrics, Attributes: attrs, RawPayload: raw,
	}
}

func upper(ids []string) []string {
	var out []string
	for _, id := range ids {
		if id = strings.ToUpper(strings.TrimSpace(id)); id != "" {
			out = append(out, id)
		}
	}
	return out
}
