// Package sonarqube parses what the Web API of SonarQube Server and SonarQube Cloud answers: `api/issues/search` and
// `api/hotspots/search`. SonarQube has no report file of its own, so CI downloads the pages and uploads them as one file:
// one page after the other, or a JSON array of pages. The shapes are those of the response examples in SonarQube's source.
package main

import (
	"bufio"
	"cmp"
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

// The families. Issues and hotspots are apart, because they are two questions to the API: an upload that holds only one of
// them must not close what the other found.
const (
	familyIssues   = "sonarqube"
	familyHotspots = "sonarqube-hotspots"
)

// maxResults is where one search ends. SonarQube Cloud also stops counting there: it says that the total is 10000 when it
// is more, so an answer with this total may lack results.
const maxResults = 10000

// Parser reads pages of SonarQube's Web API.
type Parser struct{}

// NewParser returns a SonarQube parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "sonarqube-json" }

var errStop = errors.New("stop")

type textRange struct {
	StartLine   int  `json:"startLine"`
	EndLine     int  `json:"endLine"`
	StartOffset *int `json:"startOffset"` // from 0
	EndOffset   *int `json:"endOffset"`
}

type impact struct {
	SoftwareQuality string `json:"softwareQuality"`
	Severity        string `json:"severity"`
}

// record is an issue or a hotspot: they share most fields.
type record struct {
	Key       string    `json:"key"`
	Component string    `json:"component"`
	Project   string    `json:"project"`
	Line      int       `json:"line"`
	TextRange textRange `json:"textRange"`
	Message   string    `json:"message"`
	Status    string    `json:"status"`

	Rule        string   `json:"rule"`
	Type        string   `json:"type"`     // CODE_SMELL, BUG or VULNERABILITY; newer servers may leave it out
	Severity    string   `json:"severity"` // of the type, on the old scale
	Impacts     []impact `json:"impacts"`
	IssueStatus string   `json:"issueStatus"`
	Resolution  string   `json:"resolution"`
	Hash        string   `json:"hash"` // of the line's text, so it stays when the line moves

	RuleKey     string `json:"ruleKey"`
	Probability string `json:"vulnerabilityProbability"`

	raw json.RawMessage
}

type page struct {
	records  []record
	count    int // elements of the array, also those that could not be read
	family   string
	index    int
	total    int
	hasTotal bool
	paths    map[string]string // component key -> path
	rules    map[string]string // rule key -> name
	refused  string            // what the server said instead of an answer
}

// query is a question to the API whose answer comes in pages.
type query struct {
	family      string
	total, seen int // seen counts a result once, however many pages hold it
	hasTotal    bool
	keys        map[string]bool
}

// add counts the results of a page.
func (q *query) add(pg page) {
	q.seen += pg.count - len(pg.records) // those that could not be read
	for _, rec := range pg.records {
		if rec.Key == "" || !q.keys[rec.Key] {
			q.keys[rec.Key] = true
			q.seen++
		}
	}
	q.total, q.hasTotal = max(q.total, pg.total), q.hasTotal || pg.hasTotal
}

// Parse streams the security findings of the pages.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		br := bufio.NewReader(r)
		first, err := parseutil.FirstByte(br)
		if err != nil {
			yield(domain.RawFinding{}, errors.New("sonarqube: the file is empty"))
			return
		}
		dec := json.NewDecoder(br)
		var queries []*query
		given := map[string]bool{} // two searches of one upload may both find an issue
		one := func() error {
			pg, err := readPage(dec, pc)
			if err != nil {
				return err
			}
			switch {
			case pg.refused != "":
				return fmt.Errorf("the server answered an error: %s", pg.refused)
			case pg.family == "":
				return errors.New("a page has neither issues nor hotspots: it is not an answer of api/issues/search or api/hotspots/search")
			}
			if len(queries) == 0 || pg.index <= 1 || queries[len(queries)-1].family != pg.family {
				queries = append(queries, &query{family: pg.family, keys: map[string]bool{}})
			}
			queries[len(queries)-1].add(pg)
			for _, rec := range pg.records {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				f, ok := mapRecord(rec, pg)
				if !ok || rec.Key != "" && given[pg.family+rec.Key] {
					continue
				}
				given[pg.family+rec.Key] = true
				if !yield(f, nil) {
					return errStop
				}
			}
			return nil
		}
		if first == '[' {
			err = parseutil.Array(dec, one)
		} else {
			for err == nil && dec.More() {
				err = one()
			}
		}
		if err == nil {
			err = complete(queries, pc)
		}
		if err != nil && !errors.Is(err, errStop) {
			yield(domain.RawFinding{}, fmt.Errorf("sonarqube: %w", err))
		}
	}
}

// complete names the families whose answer is all here. A missing page looks like fixed findings, so it is reported: the
// server then closes nothing.
func complete(queries []*query, pc domain.ParseContext) error {
	partial, named := map[string]bool{}, map[string]bool{}
	for _, q := range queries {
		if q.hasTotal && q.seen >= q.total && q.total < maxResults {
			continue
		}
		partial[q.family] = true
		re := domain.RecordError{Where: "paging of " + q.family, Message: "the page does not say how many results there are, so it is not known whether some are missing"}
		switch {
		case q.hasTotal && q.total >= maxResults:
			re.Message = fmt.Sprintf("the search found %d results or more, and SonarQube gives only the first %d: narrow it to security, with impactSoftwareQualities=SECURITY and with types=VULNERABILITY", q.total, maxResults)
		case q.hasTotal:
			re.Message = fmt.Sprintf("the file holds %d of %d results: download every page", q.seen, q.total)
		}
		if pc.RecordError == nil {
			return &re
		}
		pc.RecordError(re)
	}
	for _, q := range queries {
		if pc.Scanner != nil && !partial[q.family] && !named[q.family] {
			named[q.family] = true
			pc.Scanner(q.family, "")
		}
	}
	return nil
}

func readPage(dec *json.Decoder, pc domain.ParseContext) (page, error) {
	pg := page{index: 1, paths: map[string]string{}, rules: map[string]string{}}
	records := func(key, family string) error {
		pg.family = family
		return parseutil.ArrayWith(dec, pc, key, func() error {
			pg.count++
			var rec record
			raw, err := parseutil.Element(dec, &rec)
			if err != nil {
				return err
			}
			rec.raw = raw
			pg.records = append(pg.records, rec)
			return nil
		})
	}
	err := parseutil.Object(dec, func(key string) error {
		switch key {
		case "issues":
			return records(key, familyIssues)
		case "hotspots":
			return records(key, familyHotspots)
		case "paging":
			var v struct {
				PageIndex int  `json:"pageIndex"`
				Total     *int `json:"total"`
			}
			if err := dec.Decode(&v); err != nil {
				return err
			}
			if v.PageIndex > 0 {
				pg.index = v.PageIndex
			}
			if v.Total != nil {
				pg.total, pg.hasTotal = *v.Total, true
			}
			return nil
		case "components":
			var v []struct {
				Key  string `json:"key"`
				Path string `json:"path"`
			}
			if err := dec.Decode(&v); err != nil {
				return err
			}
			for _, c := range v {
				pg.paths[c.Key] = c.Path
			}
			return nil
		case "rules":
			var v []struct {
				Key  string `json:"key"`
				Name string `json:"name"`
			}
			if err := dec.Decode(&v); err != nil {
				return err
			}
			for _, r := range v {
				pg.rules[r.Key] = r.Name
			}
			return nil
		case "errors":
			var v []struct {
				Msg string `json:"msg"`
			}
			if err := dec.Decode(&v); err != nil {
				return err
			}
			pg.refused = "no reason given"
			if len(v) > 0 && v[0].Msg != "" {
				pg.refused = v[0].Msg
			}
			return nil
		}
		return parseutil.Skip(dec)
	})
	return pg, err
}

// mapRecord gives the finding of a record. It is false for one that is not about security, or that someone already
// decided or fixed in SonarQube.
func mapRecord(rec record, pg page) (domain.RawFinding, bool) {
	rule := cmp.Or(rec.Rule, rec.RuleKey)
	var word string
	var sev domain.Severity
	if pg.family == familyHotspots {
		if rec.Status != "" && rec.Status != "TO_REVIEW" {
			return domain.RawFinding{}, false
		}
		word, sev = rec.Probability, hotspotSeverity(rec.Probability)
	} else {
		if !isOpen(rec) {
			return domain.RawFinding{}, false
		}
		var security bool
		if word, sev, security = issueSeverity(rec); !security {
			return domain.RawFinding{}, false
		}
	}
	if rule == "" {
		return domain.RawFinding{}, false
	}
	code := &domain.CodeLocation{FilePath: normalize.CleanPath(filePath(rec, pg.paths)), StartLine: rec.TextRange.StartLine, EndLine: rec.TextRange.EndLine, SnippetHash: rec.Hash}
	if code.StartLine == 0 {
		code.StartLine, code.EndLine = rec.Line, rec.Line
	}
	if rec.TextRange.StartOffset != nil && rec.TextRange.EndOffset != nil {
		code.StartColumn, code.EndColumn = *rec.TextRange.StartOffset+1, *rec.TextRange.EndOffset+1
	}
	message := normalize.NFC(rec.Message)
	f := domain.RawFinding{
		ScannerFamily: pg.family, ScannerName: "SonarQube", Category: category(rule),
		RuleID: rule, RuleName: pg.rules[rule], ToolRecordID: rec.Key, ToolSeverity: word, Severity: sev,
		Title: title(cmp.Or(message, pg.rules[rule], rule)), Description: message,
		Location: domain.Location{Code: code}, RawPayload: rec.raw,
	}
	_ = json.Unmarshal(rec.raw, &f.Attributes)
	return f, true
}

func isOpen(rec record) bool {
	if rec.IssueStatus != "" {
		return rec.IssueStatus == "OPEN" || rec.IssueStatus == "CONFIRMED"
	}
	return rec.Resolution == "" && rec.Status != "RESOLVED" && rec.Status != "CLOSED"
}

// issueSeverity reads the severity of the impact on security. Without one the type VULNERABILITY counts: a server before
// 10.2 has no impacts, and a newer one can have a vulnerability whose impact is on another quality. The scale of the type
// is one word off: its CRITICAL is the HIGH of an impact, and its MAJOR the MEDIUM.
func issueSeverity(rec record) (word string, sev domain.Severity, security bool) {
	for _, i := range rec.Impacts {
		if i.SoftwareQuality == "SECURITY" {
			return i.Severity, severityOf(i.Severity), true
		}
	}
	if rec.Type != "VULNERABILITY" {
		return "", "", false
	}
	return rec.Severity, severityOf(map[string]string{"CRITICAL": "HIGH", "MAJOR": "MEDIUM", "MINOR": "LOW"}[rec.Severity], rec.Severity), true
}

func severityOf(words ...string) domain.Severity {
	switch cmp.Or(words...) {
	case "BLOCKER":
		return domain.SeverityCritical
	case "HIGH":
		return domain.SeverityHigh
	case "LOW":
		return domain.SeverityLow
	case "INFO":
		return domain.SeverityInfo
	}
	return domain.SeverityMedium
}

// hotspotSeverity is one step under the probability: a hotspot is code to review, not yet a vulnerability.
func hotspotSeverity(probability string) domain.Severity {
	switch probability {
	case "HIGH":
		return domain.SeverityMedium
	case "LOW":
		return domain.SeverityInfo
	}
	return domain.SeverityLow
}

// category goes by the rule's repository, the part before the colon.
func category(rule string) domain.FindingCategory {
	repo, _, _ := strings.Cut(rule, ":")
	switch repo {
	case "secrets":
		return domain.CategorySecret
	case "docker", "dockercompose", "terraform", "kubernetes", "cloudformation", "azureresourcemanager", "ansible":
		return domain.CategoryIaC
	}
	return domain.CategorySAST
}

// filePath is the path the page gives for the component, else the component's key without its project.
func filePath(rec record, paths map[string]string) string {
	if p := paths[rec.Component]; p != "" {
		return p
	}
	if rec.Component == rec.Project {
		return "" // an issue of the whole project
	}
	return strings.TrimPrefix(rec.Component, rec.Project+":")
}

func title(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}
