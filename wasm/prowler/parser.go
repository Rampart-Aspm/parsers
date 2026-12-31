// Package prowler parses Prowler cloud security JSON reports (docs/16 D15, docs/21 §5.5).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"slices"
	"strings"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// Parser reads Prowler JSON / OCSF reports.
type Parser struct{}

// NewParser returns a Prowler parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "prowler-json" }

// Detect scores how likely head is a Prowler JSON report.
func (p *Parser) Detect(head []byte, filename string, contentType string) int {
	s := string(head)
	score := 0
	if strings.Contains(s, `"event_code"`) && strings.Contains(s, `"finding_info"`) && strings.Contains(s, `"Prowler"`) {
		score += 90
	}
	if strings.Contains(s, `"CheckID"`) || strings.Contains(s, `"check_id"`) {
		score += 40
	}
	if strings.Contains(s, `"ServiceName"`) || strings.Contains(s, `"service_name"`) {
		score += 30
	}
	if strings.Contains(s, `"ResourceId"`) || strings.Contains(s, `"resource_id"`) || strings.Contains(s, `"ResourceArn"`) {
		score += 20
	}
	if strings.Contains(strings.ToLower(filename), "prowler") {
		score += 15
	}
	if score > 100 {
		return 100
	}
	return score
}

type prowlerFinding struct {
	CheckID     string `json:"CheckID"`
	CheckTitle  string `json:"CheckTitle"`
	Status      string `json:"Status"` // PASS | FAIL | WARNING | INFO | MUTED
	Severity    string `json:"Severity"`
	ServiceName string `json:"ServiceName"`
	Region      string `json:"Region"`
	ResourceID  string `json:"ResourceId"`
	ResourceARN string `json:"ResourceArn"`
	Description string `json:"Description"`
	Risk        string `json:"Risk"`
	Remediation struct {
		Recommendation struct {
			Text string `json:"Text"`
			URL  string `json:"Url"`
		} `json:"Recommendation"`
		Code struct {
			CLI string `json:"CLI"`
		} `json:"Code"`
	} `json:"Remediation"`
}

// ocsfFinding is a record of Prowler 4 and later: a Detection Finding of the Open Cybersecurity Schema Framework.
type ocsfFinding struct {
	Metadata struct {
		EventCode string `json:"event_code"` // the check
		Product   struct {
			Version string `json:"version"`
		} `json:"product"`
	} `json:"metadata"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`      // New, or Suppressed for what is on the mute list
	StatusCode  string `json:"status_code"` // PASS | FAIL | MANUAL
	Detail      string `json:"status_detail"`
	Risk        string `json:"risk_details"`
	FindingInfo struct {
		Title string `json:"title"`
		Desc  string `json:"desc"`
	} `json:"finding_info"`
	Resources []struct {
		UID       string `json:"uid"`
		Name      string `json:"name"`
		Type      string `json:"type"`
		Namespace string `json:"namespace"`
	} `json:"resources"`
	Remediation struct {
		Desc string `json:"desc"`
	} `json:"remediation"`
	Cloud struct {
		Account struct {
			UID string `json:"uid"`
		} `json:"account"`
	} `json:"cloud"`
}

var errStop = errors.New("stop")

// record is one check of one resource, whatever the version of Prowler that wrote it.
type record struct {
	native  prowlerFinding
	ocsf    ocsfFinding
	skipped bool // it passed, a person has to look at it, or it is on the mute list
}

func read(raw json.RawMessage) (record, error) {
	var r record
	if err := parseutil.Shape(raw, &r.ocsf); err != nil {
		return r, err
	}
	if r.ocsf.Metadata.EventCode != "" {
		r.skipped = !strings.EqualFold(r.ocsf.StatusCode, "FAIL") || strings.EqualFold(r.ocsf.Status, "Suppressed")
		return r, nil
	}
	if err := parseutil.Shape(raw, &r.native); err != nil {
		return r, err
	}
	if r.native.CheckID == "" {
		return r, &domain.RecordError{Message: "it names no check: only Prowler's formats json-ocsf and json are read"}
	}
	switch strings.ToUpper(strings.TrimSpace(r.native.Status)) {
	case "FAIL", "WARNING", "WARN":
	default:
		r.skipped = true
	}
	return r, nil
}

// Parse streams the failed checks of a Prowler report: a list, or one record in each line.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		version := ""
		err := parseutil.Records(r, pc, func(raw json.RawMessage) error {
			rec, err := read(raw)
			if err != nil {
				return err
			}
			if v := rec.ocsf.Metadata.Product.Version; v != "" {
				version = v
			}
			if rec.skipped {
				return nil
			}
			rf := rec.finding(raw)
			if ctx.Err() != nil || !yield(rf, nil) {
				return errStop
			}
			return nil
		})
		switch {
		case errors.Is(err, errStop):
		case err != nil:
			yield(domain.RawFinding{}, fmt.Errorf("prowler: %w", err))
		case pc.Scanner != nil:
			pc.Scanner(family, version)
		}
	}
}

func (r record) finding(raw json.RawMessage) domain.RawFinding {
	if r.ocsf.Metadata.EventCode == "" {
		return nativeFinding(r.native, raw)
	}
	o := r.ocsf
	key, address, typ := "", "", ""
	if len(o.Resources) > 0 {
		res := o.Resources[0]
		key, address, typ = res.UID, res.Name, res.Type
		if res.Namespace != "" { // the uid of a Kubernetes object changes when it is made again
			key = res.Namespace + "/" + res.Name
		}
		if key == "" {
			key = res.Name
		}
		if address == "" {
			address = key
		}
	}
	// Names such as "AppInsights" are the same in every subscription.
	if acct := o.Cloud.Account.UID; acct != "" && !strings.Contains(key, acct) {
		key = strings.Trim(acct+"/"+key, "/")
		if address == "" {
			address = acct
		}
	}
	return finding(o.Metadata.EventCode, o.FindingInfo.Title, o.Severity, []string{o.FindingInfo.Desc, o.Detail}, o.Risk, o.Remediation.Desc,
		domain.ResourceLocation{Address: address, Key: key, Type: typ}, o.Metadata.Product.Version, raw)
}

func nativeFinding(pf prowlerFinding, raw json.RawMessage) domain.RawFinding {
	address, key := pf.ResourceID, pf.ResourceARN
	if address == "" {
		address = key
	}
	if key == "" { // Azure and Google Cloud have no ARN: without a key every resource of a check would be one finding
		key = address
	}
	return finding(pf.CheckID, pf.CheckTitle, pf.Severity, []string{pf.Description}, pf.Risk, pf.Remediation.Recommendation.Text,
		domain.ResourceLocation{Address: address, Key: key, Type: pf.ServiceName}, "", raw)
}

const family = "prowler"

func finding(check, title, severity string, about []string, risk, fix string, res domain.ResourceLocation, version string, raw json.RawMessage) domain.RawFinding {
	sev := domain.ParseSeverity(severity)
	if sev == domain.SeverityUnknown || sev == "" {
		sev = domain.SeverityMedium
	}
	if title == "" {
		title = check
	}
	var parts []string
	for _, s := range about {
		if s != "" && !slices.Contains(parts, s) {
			parts = append(parts, s)
		}
	}
	if risk != "" {
		parts = append(parts, "Risk: "+risk)
	}
	if fix != "" {
		parts = append(parts, "Remediation:\n"+fix)
	}
	var attrs map[string]any
	_ = json.Unmarshal(raw, &attrs)
	return domain.RawFinding{
		RuleID: check, RuleName: title, ScannerFamily: family, ScannerVersion: version, Category: domain.CategoryCSPM,
		ToolRecordID: check + ":" + res.Address, ToolSeverity: severity, Severity: sev,
		Title: title + ": " + res.Address, Description: strings.Join(parts, "\n\n"),
		Location: domain.Location{Resource: &res}, Attributes: attrs, RawPayload: raw,
	}
}
