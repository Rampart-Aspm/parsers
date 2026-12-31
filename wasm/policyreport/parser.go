// Package main parses policy reports kept in a cluster: PolicyReport and ClusterPolicyReport (wgpolicyk8s.io, reports.x-k8s.io), and Report and
// ClusterReport (openreports.io). Kyverno, Falco, Kubewarden and others write them.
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
	"github.com/rampart-aspm/parsers/pkg/kube"
	"github.com/rampart-aspm/parsers/pkg/normalize"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// labelEngine names the engine of a report that has no source (the samples of the policy working group).
const labelEngine = "policy.kubernetes.io/engine"

// unnamed is the family of results that do not say which engine wrote them.
const unnamed = "policy-report"

// Parser reads policy reports.
type Parser struct{}

// NewParser returns a policy report parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "policy-report" }

type object struct {
	kube.Meta
	Source  string            `json:"source"`
	Scope   *kube.Ref         `json:"scope"`
	Results []json.RawMessage `json:"results"`
}

type result struct {
	Source   string     `json:"source"`
	Policy   string     `json:"policy"`
	Rule     string     `json:"rule"`
	Category string     `json:"category"`
	Severity string     `json:"severity"`
	Result   string     `json:"result"`
	Message  string     `json:"message"`
	Subjects []kube.Ref `json:"resources"`
}

var errStop = errors.New("stop")

// Parse streams what the policies found in a report, or in a list of them.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		emit := func(rf domain.RawFinding) error {
			if ctx.Err() != nil || !yield(rf, nil) {
				return errStop
			}
			return nil
		}
		var engines []string
		seen, unreadable := map[string]bool{}, false
		name := func(f string) {
			if !seen[f] {
				seen[f] = true
				engines = append(engines, f)
			}
		}
		if told := pc.RecordError; told != nil {
			pc.RecordError = func(re domain.RecordError) { unreadable = true; told(re) }
		}
		whole, err := kube.Objects(r, pc, func(raw json.RawMessage) error { return walk(raw, pc, name, emit) })
		if errors.Is(err, errStop) {
			return
		}
		if err != nil {
			yield(domain.RawFinding{}, fmt.Errorf("policy-report: %w", err))
			return
		}
		if whole && !unreadable && pc.Scanner != nil { // a result that could not be read may be one that is still found
			for _, f := range engines {
				pc.Scanner(f, "")
			}
		}
	}
}

func familyOf(source string) string {
	if f := strings.ToLower(strings.TrimSpace(source)); f != "" {
		return normalize.NFC(f)
	}
	return unnamed
}

func walk(raw json.RawMessage, pc domain.ParseContext, name func(string), emit func(domain.RawFinding) error) error {
	var o object
	if err := kube.Read(raw, &o, "the object"); err != nil {
		return err
	}
	switch o.Kind {
	case "PolicyReport", "ClusterPolicyReport", "Report", "ClusterReport":
	default:
		return &domain.RecordError{Where: o.Where(), Message: fmt.Sprintf("a %q is not a report this parser reads", o.Kind)}
	}
	if o.Source == "" {
		o.Source = o.Metadata.Labels[labelEngine]
	}
	if o.Source != "" {
		name(familyOf(o.Source))
	}
	for i, rec := range o.Results {
		where := fmt.Sprintf("%s, result %d", o.Where(), i+1)
		var res result
		err := kube.Read(rec, &res, where)
		if err == nil && res.Policy == "" {
			err = &domain.RecordError{Where: where, Message: "it has no policy"}
		}
		var re *domain.RecordError
		if errors.As(err, &re) && pc.RecordError != nil {
			pc.RecordError(*re)
			continue
		}
		if err != nil {
			return err
		}
		if res.Source == "" {
			res.Source = o.Source
		}
		name(familyOf(res.Source)) // also when it passed: then what it found before is gone
		for _, rf := range findings(&o, res, rec) {
			if err := emit(rf); err != nil {
				return err
			}
		}
	}
	return nil
}

// findings gives one finding for each thing the result is about. A pass and a skip give none.
func findings(o *object, res result, raw json.RawMessage) []domain.RawFinding {
	severity := parseutil.Severity(res.Severity, 0)
	outcome := strings.ToLower(res.Result)
	fallback := domain.SeverityLow
	note := ""
	switch outcome {
	case "fail":
		fallback = domain.SeverityMedium
	case "warn":
	case "error": // nobody knows whether the resource is right; to say nothing would close what was found before
		note = "The policy could not be evaluated."
	default:
		return nil
	}
	if severity == domain.SeverityUnknown {
		severity = fallback
	}
	rule, title := res.Policy, res.Policy
	if res.Rule != "" && res.Rule != res.Policy {
		rule, title = res.Policy+"/"+res.Rule, res.Policy+": "+res.Rule
	}
	var text []string
	for _, t := range []string{note, strings.TrimSpace(res.Message)} {
		if t != "" {
			text = append(text, t)
		}
	}
	tool := res.Severity
	if tool == "" {
		tool = outcome
	}
	rf := domain.RawFinding{
		ScannerFamily: familyOf(res.Source), ScannerName: res.Source, Category: domain.CategoryCompliance, RuleID: normalize.NFC(rule), RuleName: res.Policy,
		ToolSeverity: tool, Severity: severity, Title: normalize.NFC(title), Description: normalize.NFC(strings.Join(text, "\n\n")),
		Attributes: kube.Attributes(raw), RawPayload: raw,
	}
	var out []domain.RawFinding
	seen := map[string]bool{}
	for _, at := range subjects(o, res) {
		if seen[at] {
			continue
		}
		seen[at] = true
		one := rf
		if at != "" {
			one.Location.Resource = &domain.ResourceLocation{Address: at, Key: at, Type: "kubernetes"}
		}
		out = append(out, one)
	}
	return out
}

// subjects says what a result is about: the resources it lists; without a list, the subject of the report. A resource that is the
// report's own subject goes by the name of the subject, which does not change with a new version of the workload.
func subjects(o *object, res result) []string {
	var scope kube.Ref
	if o.Scope != nil {
		scope = *o.Scope
	}
	whole := o.Subject(scope)
	if len(res.Subjects) == 0 {
		return []string{whole}
	}
	own := map[string]bool{scope.Key(): true}
	for _, r := range o.Metadata.OwnerReferences {
		r.Namespace = o.Metadata.Namespace
		own[r.Key()] = true
	}
	var out []string
	for _, r := range res.Subjects {
		if k := r.Key(); k != "" && !own[k] {
			out = append(out, k)
		} else {
			out = append(out, whole)
		}
	}
	return out
}
