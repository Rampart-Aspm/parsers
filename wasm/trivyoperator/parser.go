// Package main parses the reports that Trivy Operator keeps in a cluster (group aquasecurity.github.io): vulnerabilities, exposed
// secrets, and the checks of configuration, RBAC and infrastructure.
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

// family is that of the `trivy` parser: it is the same scanner.
const family = "trivy"

// Labels of the operator (pkg/trivyoperator/constants.go). A name too long for a label is in the annotation of the same key.
const (
	labelKind      = "trivy-operator.resource.kind"
	labelName      = "trivy-operator.resource.name"
	labelNamespace = "trivy-operator.resource.namespace"
	labelContainer = "trivy-operator.container.name"
)

// Parser reads Trivy Operator reports.
type Parser struct{}

// NewParser returns a Trivy Operator parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "trivy-operator" }

type object struct {
	kube.Meta
	Report *struct {
		Artifact struct {
			Repository string `json:"repository"`
			Digest     string `json:"digest"`
			Tag        string `json:"tag"`
		} `json:"artifact"`
		Registry struct {
			Server string `json:"server"`
		} `json:"registry"`
		OS struct {
			Family string `json:"family"`
		} `json:"os"`
		Scanner struct {
			Version string `json:"version"`
		} `json:"scanner"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
		Secrets         []json.RawMessage `json:"secrets"`
		Checks          []json.RawMessage `json:"checks"`
	} `json:"report"`
}

type vulnerability struct {
	ID               string   `json:"vulnerabilityID"`
	Resource         string   `json:"resource"`
	InstalledVersion string   `json:"installedVersion"`
	FixedVersion     string   `json:"fixedVersion"`
	Severity         string   `json:"severity"`
	Title            string   `json:"title"`
	Description      string   `json:"description"`
	Score            *float64 `json:"score"`
	Target           string   `json:"target"`
	Class            string   `json:"class"`
	PackageType      string   `json:"packageType"`
	PackagePath      string   `json:"packagePath"`
	PackagePURL      string   `json:"packagePURL"`
	CVSS             map[string]struct {
		V3Vector string  `json:"V3Vector"`
		V3Score  float64 `json:"V3Score"`
	} `json:"cvss"`
}

type exposedSecret struct {
	Target   string `json:"target"`
	RuleID   string `json:"ruleID"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Match    string `json:"match"`
}

type check struct {
	ID          string   `json:"checkID"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Messages    []string `json:"messages"`
	Remediation string   `json:"remediation"`
	Success     *bool    `json:"success"`
	Scope       *struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"scope"`
}

var errStop = errors.New("stop")

// Parse streams the findings of a report, or of a list of them.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		emit := func(rf domain.RawFinding) error {
			if ctx.Err() != nil || !yield(rf, nil) {
				return errStop
			}
			return nil
		}
		read, unreadable := 0, false
		versions := map[string]bool{}
		if told := pc.RecordError; told != nil {
			pc.RecordError = func(re domain.RecordError) { unreadable = true; told(re) }
		}
		whole, err := kube.Objects(r, pc, func(raw json.RawMessage) error {
			read++
			return walk(raw, pc, func(version string) { versions[version] = true }, emit)
		})
		if errors.Is(err, errStop) {
			return
		}
		if err != nil {
			yield(domain.RawFinding{}, fmt.Errorf("trivy-operator: %w", err))
			return
		}
		// An empty list says nothing about anybody. A record that could not be read may be one that is still found.
		if whole && read > 0 && !unreadable && pc.Scanner != nil {
			version := ""
			if len(versions) == 1 { // reports of two versions stand side by side while the operator is updated
				for version = range versions {
				}
			}
			pc.Scanner(family, version)
		}
	}
}

func walk(raw json.RawMessage, pc domain.ParseContext, version func(string), emit func(domain.RawFinding) error) error {
	var o object
	if err := kube.Read(raw, &o, "the object"); err != nil {
		return err
	}
	var category domain.FindingCategory
	switch strings.TrimPrefix(o.Kind, "Cluster") {
	case "VulnerabilityReport":
		category = domain.CategorySCA
	case "ExposedSecretReport":
		category = domain.CategorySecret
	case "ConfigAuditReport", "RbacAssessmentReport":
		category = domain.CategoryIaC
	case "InfraAssessmentReport":
		category = domain.CategoryCompliance
	default:
		return &domain.RecordError{Where: o.Where(), Message: fmt.Sprintf("a %q is not a report this parser reads", o.Kind)}
	}
	if o.Report == nil {
		return &domain.RecordError{Where: o.Where(), Message: "it has no report"}
	}
	version(o.Report.Scanner.Version)
	s := scan{o: &o, category: category, container: o.Metadata.Labels[labelContainer], subject: subjectOf(&o), image: imageOf(&o)}
	records := map[domain.FindingCategory][]json.RawMessage{domain.CategorySCA: o.Report.Vulnerabilities, domain.CategorySecret: o.Report.Secrets}[category]
	if category == domain.CategoryIaC || category == domain.CategoryCompliance {
		return s.checks(pc, emit)
	}
	for i, rec := range records {
		where := fmt.Sprintf("%s, record %d", o.Where(), i+1)
		var rf domain.RawFinding
		var err error
		if category == domain.CategorySCA {
			rf, err = s.vulnerability(rec, where)
		} else {
			rf, err = s.secret(rec, where)
		}
		if err = give(rf, err, pc, emit); err != nil {
			return err
		}
	}
	return nil
}

// give sends a finding on. A record that cannot be read is told to the server, and the others are still read.
func give(rf domain.RawFinding, err error, pc domain.ParseContext, emit func(domain.RawFinding) error) error {
	var re *domain.RecordError
	if errors.As(err, &re) && pc.RecordError != nil {
		pc.RecordError(*re)
		return nil
	}
	if err != nil {
		return err
	}
	return emit(rf)
}

func subjectOf(o *object) string {
	name := o.Metadata.Labels[labelName]
	if name == "" {
		name = o.Metadata.Annotations[labelName]
	}
	return o.Subject(kube.Ref{Kind: o.Metadata.Labels[labelKind], Namespace: o.Metadata.Labels[labelNamespace], Name: name})
}

func imageOf(o *object) string {
	a := o.Report.Artifact
	if a.Repository == "" {
		return ""
	}
	ref := a.Repository
	if s := strings.TrimSuffix(o.Report.Registry.Server, "/"); s != "" {
		ref = s + "/" + ref
	}
	switch {
	case a.Digest != "":
		return ref + "@" + a.Digest
	case a.Tag != "":
		return ref + ":" + a.Tag
	}
	return ref
}

type scan struct {
	o                         *object
	category                  domain.FindingCategory
	container, subject, image string
}

func (s *scan) finding(raw json.RawMessage, rule, severity string, score float64) domain.RawFinding {
	return domain.RawFinding{
		ScannerFamily: family, ScannerName: "trivy-operator", ScannerVersion: s.o.Report.Scanner.Version, Category: s.category, RuleID: rule,
		ToolSeverity: severity, Severity: parseutil.Severity(severity, score), Attributes: kube.Attributes(raw), RawPayload: raw,
		Location: domain.Location{Image: s.image, Resource: s.resource()},
	}
}

func (s *scan) resource() *domain.ResourceLocation {
	if s.subject == "" {
		return nil
	}
	return &domain.ResourceLocation{Address: s.subject, Key: s.subject, Type: "kubernetes"}
}

// in puts the container before a path in its image: two containers of a workload are fixed one by one.
func (s *scan) in(path string) string {
	return strings.Trim(s.container+"/"+strings.TrimPrefix(path, "/"), "/")
}

func (s *scan) vulnerability(raw json.RawMessage, where string) (domain.RawFinding, error) {
	var v vulnerability
	if err := kube.Read(raw, &v, where); err != nil {
		return domain.RawFinding{}, err
	}
	if v.ID == "" {
		return domain.RawFinding{}, &domain.RecordError{Where: where, Message: "it has no vulnerabilityID"}
	}
	score, vector := 0.0, ""
	for _, c := range v.CVSS {
		if c.V3Score > score || c.V3Score == score && c.V3Vector > vector { // a map has no order: the same report gives the same finding
			score, vector = c.V3Score, c.V3Vector
		}
	}
	if score == 0 && v.Score != nil {
		score = *v.Score
	}
	path := v.PackagePath
	if path == "" && v.Class == "lang-pkgs" {
		path = v.Target
	}
	rf := s.finding(raw, v.ID, v.Severity, score)
	rf.Title, rf.Description, rf.VulnIDs, rf.CVSSVector = normalize.NFC(v.Title), normalize.NFC(v.Description), []string{v.ID}, vector
	if rf.Title == "" {
		rf.Title = v.Resource + ": " + v.ID
	}
	purl := v.PackagePURL
	if purl == "" {
		purl = s.derivePURL(v)
	}
	rf.Location.Package = parseutil.Package(purl, v.Resource, v.InstalledVersion, v.FixedVersion, s.in(path))
	return rf, nil
}

// derivePURL names the package of a report that does not: the operator leaves packagePURL out for some, and older ones never have it.
func (s *scan) derivePURL(v vulnerability) string {
	typ, name, ns := parseutil.PurlType(v.PackageType), v.Resource, ""
	os := strings.ToLower(s.o.Report.OS.Family)
	if typ == "" && (v.Class == "" || v.Class == "os-pkgs") {
		typ = parseutil.PurlType(os)
	}
	if typ == "" || name == "" {
		return ""
	}
	switch typ {
	case "apk", "deb", "rpm":
		ns = os
	case "maven":
		if g, a, ok := strings.Cut(name, ":"); ok {
			ns, name = g, a
		}
	}
	purl := "pkg:" + typ + "/"
	if ns != "" {
		purl += ns + "/"
	}
	purl += name
	if v.InstalledVersion != "" {
		purl += "@" + v.InstalledVersion
	}
	return purl
}

func (s *scan) secret(raw json.RawMessage, where string) (domain.RawFinding, error) {
	var x exposedSecret
	if err := kube.Read(raw, &x, where); err != nil {
		return domain.RawFinding{}, err
	}
	if x.RuleID == "" {
		return domain.RawFinding{}, &domain.RecordError{Where: where, Message: "it has no ruleID"}
	}
	rf := s.finding(raw, x.RuleID, x.Severity, 0)
	rf.Title = normalize.NFC(x.Title)
	if rf.Title == "" {
		rf.Title = x.RuleID
	}
	rf.SecretValue = x.Match // the operator has masked it; it still tells two secrets of one file apart
	rf.Location.Code = &domain.CodeLocation{FilePath: normalize.CleanPath(s.in(x.Target))}
	return rf, nil
}

// checks gives one finding for each check that failed. The operator repeats a check for each container it failed for, and puts the
// changing name of the ReplicaSet in the message: the message is evidence, and not what tells two findings apart.
func (s *scan) checks(pc domain.ParseContext, emit func(domain.RawFinding) error) error {
	type failed struct {
		c   check
		raw json.RawMessage
	}
	var order []string
	found := map[string]*failed{}
	for i, raw := range s.o.Report.Checks {
		where := fmt.Sprintf("%s, record %d", s.o.Where(), i+1)
		var c check
		err := kube.Read(raw, &c, where)
		if err == nil && (c.ID == "" || c.Success == nil) {
			err = &domain.RecordError{Where: where, Message: "it has no checkID, or does not say whether it passed"}
		}
		if err != nil {
			if err = give(domain.RawFinding{}, err, pc, emit); err != nil {
				return err
			}
			continue
		}
		if *c.Success {
			continue
		}
		key := c.ID
		if c.Scope != nil {
			key += "\x00" + c.Scope.Type + "\x00" + c.Scope.Value
		}
		if f := found[key]; f != nil {
			f.c.Messages = append(f.c.Messages, c.Messages...)
			continue
		}
		found[key] = &failed{c, raw}
		order = append(order, key)
	}
	for _, key := range order {
		c, raw := found[key].c, found[key].raw
		rf := s.finding(raw, c.ID, c.Severity, 0)
		rf.RuleName, rf.Title = c.Title, normalize.NFC(c.Title)
		if rf.Title == "" {
			rf.Title = c.ID
		}
		var text []string
		for _, t := range append(c.Messages, c.Description, c.Remediation) {
			if t = strings.TrimSpace(t); t != "" {
				text = append(text, t)
			}
		}
		rf.Description = normalize.NFC(strings.Join(text, "\n\n"))
		if c.Scope != nil && c.Scope.Value != "" {
			at := strings.Trim(s.subject+"/"+strings.ToLower(c.Scope.Type)+"/"+c.Scope.Value, "/")
			rf.Location.Resource = &domain.ResourceLocation{Address: at, Key: at, Type: "kubernetes"}
		}
		if err := emit(rf); err != nil {
			return err
		}
	}
	return nil
}
