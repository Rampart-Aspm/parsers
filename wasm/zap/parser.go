// Package zap parses OWASP ZAP JSON reports (docs/16 D15, docs/21 §5.5).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"iter"
	"maps"
	"strconv"
	"strings"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/normalize"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// Parser reads OWASP ZAP JSON reports.
type Parser struct{}

// NewParser returns a ZAP parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "owasp-zap-json" }

// Detect scores how likely head is a ZAP JSON report.
func (p *Parser) Detect(head []byte, filename string, contentType string) int {
	s := string(head)
	score := 0
	if strings.Contains(s, `"@programName"`) && strings.Contains(s, `"ZAP"`) {
		score += 50
	}
	if strings.Contains(s, `"site"`) && strings.Contains(s, `"alerts"`) {
		score += 35
	}
	if (strings.Contains(s, `"pluginid"`) || strings.Contains(s, `"pluginId"`)) && strings.Contains(s, `"riskcode"`) {
		score += 20
	}
	if strings.Contains(strings.ToLower(filename), "zap") {
		score += 15
	}
	if score > 100 {
		return 100
	}
	return score
}

type zapInstance struct {
	URI      string `json:"uri"`
	Method   string `json:"method"`
	Param    string `json:"param"`
	Attack   string `json:"attack"`
	Evidence string `json:"evidence"`
}

type zapAlert struct {
	PluginID  string            `json:"pluginid"`
	AlertRef  string            `json:"alertRef"` // tells the kinds of an alert apart, as 10038-1
	Alert     string            `json:"alert"`
	Name      string            `json:"name"`
	RiskCode  string            `json:"riskcode"`
	RiskDesc  string            `json:"riskdesc"`
	Desc      string            `json:"desc"`
	Solution  string            `json:"solution"`
	CWEID     string            `json:"cweid"`
	Instances []json.RawMessage `json:"instances"`
}

type zapSite struct {
	Name   string            `json:"@name"`
	Alerts []json.RawMessage `json:"alerts"`
}

var errStop = errors.New("stop")

const family = "zap"

// Parse streams findings from a ZAP JSON report ("Traditional JSON"): one for each place in which an alert was raised.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		version, scanned := "", false
		emit := func(rf domain.RawFinding) error {
			rf.ScannerVersion = version
			if ctx.Err() != nil || !yield(rf, nil) {
				return errStop
			}
			return nil
		}
		err := parseutil.OneOrMany(r, pc, func(dec *json.Decoder) error {
			return parseutil.Object(dec, func(key string) error {
				switch key {
				case "@version":
					return dec.Decode(&version)
				case "site":
					scanned = true
					return parseutil.ArrayWith(dec, pc, "site", func() error {
						var site zapSite
						if _, err := parseutil.Element(dec, &site); err != nil {
							return err
						}
						for n, raw := range site.Alerts {
							if err := give(raw, plain(site.Name), emit); err != nil {
								var re *domain.RecordError
								if errors.As(err, &re) && pc.RecordError != nil { // the other alerts of the site are read
									pc.RecordError(domain.RecordError{Where: fmt.Sprintf("alert %d of %s", n+1, site.Name), Message: re.Message})
									continue
								}
								return err
							}
						}
						return nil
					})
				}
				return parseutil.Skip(dec)
			})
		})
		if err == nil && !scanned {
			err = errors.New("it has no site: only the report \"Traditional JSON\" of ZAP is read")
		}
		switch {
		case errors.Is(err, errStop):
		case err != nil:
			yield(domain.RawFinding{}, fmt.Errorf("zap: %w", err))
		case pc.Scanner != nil:
			pc.Scanner(family, version)
		}
	}
}

var paragraph = strings.NewReplacer("</p><p>", "\n\n", "<p>", "", "</p>", "")

// plain undoes the escapes that ZAP writes for a page: without that an address with two parameters has &amp; in it.
func plain(s string) string {
	return normalize.NFC(strings.TrimSpace(html.UnescapeString(paragraph.Replace(s))))
}

func give(raw json.RawMessage, site string, emit func(domain.RawFinding) error) error {
	var alert zapAlert
	if err := parseutil.Shape(raw, &alert); err != nil {
		return err
	}
	rule := alert.AlertRef
	if rule == "" {
		rule = alert.PluginID
	}
	if rule == "" {
		return &domain.RecordError{Message: "it has no pluginid"}
	}
	title := plain(alert.Alert)
	if title == "" {
		title = plain(alert.Name)
	}
	if title == "" {
		title = "ZAP alert " + rule
	}
	var sev domain.Severity
	switch strings.TrimSpace(alert.RiskCode) {
	case "3":
		sev = domain.SeverityHigh
	case "2":
		sev = domain.SeverityMedium
	case "1":
		sev = domain.SeverityLow
	case "0":
		sev = domain.SeverityInfo
	default:
		sev = domain.SeverityMedium
	}
	desc := plain(alert.Desc)
	if s := plain(alert.Solution); s != "" {
		desc += "\n\nSolution: " + s
	}
	var cwes []int
	if cwe, err := strconv.Atoi(strings.TrimSpace(alert.CWEID)); err == nil && cwe > 0 {
		cwes = []int{cwe}
	}
	// The record of a finding is its alert with its own place, and not all the others: an alert can stand in thousands of them.
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	delete(fields, "instances")

	places := alert.Instances
	if len(places) == 0 {
		places = []json.RawMessage{json.RawMessage("{}")}
	}
	for _, place := range places {
		var inst zapInstance
		if err := parseutil.Shape(place, &inst); err != nil {
			return err
		}
		address := plain(inst.URI)
		if address == "" {
			address = site
		}
		about := desc
		if inst.Evidence != "" {
			about += "\n\nEvidence: " + plain(inst.Evidence)
		}
		attrs := maps.Clone(fields)
		var own map[string]any
		if _ = json.Unmarshal(place, &own); len(own) > 0 {
			attrs["instance"] = own
		}
		record, _ := json.Marshal(attrs)
		param := plain(inst.Param)
		if err := emit(domain.RawFinding{
			RuleID: rule, RuleName: title, ScannerFamily: family, ScannerName: "ZAP", Category: domain.CategoryDAST,
			ToolRecordID: rule + ":" + address + ":" + param, ToolSeverity: alert.RiskDesc, Severity: sev, Title: title, Description: about,
			Location: domain.Location{Web: &domain.WebLocation{NormalizedURL: address, Parameter: param, Method: inst.Method}},
			CWEs:     cwes, Attributes: attrs, RawPayload: record,
		}); err != nil {
			return err
		}
	}
	return nil
}
