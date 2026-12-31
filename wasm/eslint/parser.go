// Package eslint parses the JSON of ESLint: `eslint -f json`, an array of files, and `eslint -f json-with-metadata`, which adds
// the working directory and what each rule says of itself. The fields are those of LintResult and LintMessage in ESLint's
// Node.js API.
//
// Most rules of ESLint are about style and bugs. The rules that are about security are in rules.go, and only they are read.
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
	"regexp"
	"strings"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/normalize"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

const family = "eslint"

// Parser reads the JSON output of ESLint.
type Parser struct{}

// NewParser returns an ESLint parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "eslint-json" }

var errStop = errors.New("stop")

type lintedFile struct {
	FilePath string            `json:"filePath"` // absolute
	Messages []json.RawMessage `json:"messages"`
	Source   string            `json:"source"` // of a file with messages
	Output   string            `json:"output"` // in place of source after --fix
}

type message struct {
	RuleID    string `json:"ruleId"` // null when the message is ESLint's own
	Severity  int    `json:"severity"`
	Fatal     bool   `json:"fatal"`
	Message   string `json:"message"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	EndLine   int    `json:"endLine"`
	EndColumn int    `json:"endColumn"`

	raw json.RawMessage
}

type metadata struct {
	CWD       string `json:"cwd"`
	RulesMeta map[string]struct {
		Docs struct {
			Description string `json:"description"`
			URL         string `json:"url"`
		} `json:"docs"`
	} `json:"rulesMeta"`
}

// Parse streams the findings of the security rules.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		rd := &reader{pc: pc, yield: yield}
		if err := rd.read(ctx, bufio.NewReader(r)); err != nil {
			if !errors.Is(err, errStop) {
				yield(domain.RawFinding{}, fmt.Errorf("eslint: %w", err))
			}
			return
		}
		if pc.Scanner != nil && !rd.unread {
			pc.Scanner(family, "")
		}
	}
}

type reader struct {
	pc     domain.ParseContext
	yield  func(domain.RawFinding, error) bool
	files  int
	unread bool // a file or a message could not be read, so the report does not say everything
}

func (rd *reader) read(ctx context.Context, br *bufio.Reader) error {
	first, err := parseutil.FirstByte(br)
	if err != nil {
		return errors.New("the file is empty: ESLint did not finish, or it was run without -f json")
	}
	dec := json.NewDecoder(br)
	switch first {
	case '[':
		err = rd.results(ctx, dec, func(f domain.RawFinding) error { return rd.send(f, metadata{}) }, func(re domain.RecordError) error { return rd.report(re, metadata{}) })
	case '{':
		err = rd.withMetadata(ctx, dec)
	default:
		return errors.New("this is not JSON: run ESLint with -f json or -f json-with-metadata")
	}
	if err == nil && rd.files == 0 {
		// Every file ESLint looks at is in the report, also a clean one. Without any it says nothing about the code.
		return errors.New("ESLint looked at no file")
	}
	return err
}

// withMetadata keeps the findings until the metadata is read, because ESLint writes it after the results.
func (rd *reader) withMetadata(ctx context.Context, dec *json.Decoder) error {
	var meta metadata
	var findings []domain.RawFinding
	var bad []domain.RecordError
	found := false
	err := parseutil.Object(dec, func(key string) error {
		switch key {
		case "results":
			found = true
			return rd.results(ctx, dec,
				func(f domain.RawFinding) error { findings = append(findings, f); return nil },
				func(re domain.RecordError) error { bad = append(bad, re); return nil })
		case "metadata":
			return dec.Decode(&meta)
		}
		return parseutil.Skip(dec)
	})
	if err != nil {
		return err
	}
	if !found {
		return errors.New("the report has no results: it is not one of ESLint's")
	}
	for _, f := range findings {
		if err := rd.send(f, meta); err != nil {
			return err
		}
	}
	for _, re := range bad {
		if err := rd.report(re, meta); err != nil {
			return err
		}
	}
	return nil
}

func (rd *reader) results(ctx context.Context, dec *json.Decoder, found func(domain.RawFinding) error, bad func(domain.RecordError) error) error {
	n := 0
	return parseutil.Array(dec, func() error {
		n++
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var file lintedFile
		_, err := parseutil.Element(dec, &file)
		var re *domain.RecordError
		if errors.As(err, &re) {
			return bad(domain.RecordError{Where: fmt.Sprintf("result %d", n), Message: re.Message})
		}
		if err != nil {
			return err
		}
		if file.FilePath == "" {
			return bad(domain.RecordError{Where: fmt.Sprintf("result %d", n), Message: "the record has no filePath: it is not a result of ESLint"})
		}
		rd.files++
		for i, raw := range file.Messages {
			m := message{raw: raw}
			if err := json.Unmarshal(raw, &m); err != nil {
				if err := bad(domain.RecordError{Where: file.FilePath, Message: fmt.Sprintf("message %d does not have the shape ESLint writes", i+1)}); err != nil {
					return err
				}
				continue
			}
			if m.Fatal {
				// No rule ran on such a file, so what it had before is not fixed. The text can quote the code.
				if err := bad(domain.RecordError{Where: file.FilePath, Message: fmt.Sprintf("line %d: ESLint could not parse the file, so it did not check it", m.Line)}); err != nil {
					return err
				}
				continue
			}
			if cwes, ok := security(m.RuleID); ok {
				if err := found(finding(file, m, cwes)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (rd *reader) send(f domain.RawFinding, meta metadata) error {
	f.Location.Code.FilePath = relative(f.Location.Code.FilePath, meta.CWD)
	docs := meta.RulesMeta[f.RuleID].Docs
	f.RuleName = normalize.NFC(docs.Description)
	if docs.URL != "" {
		f.RuleDescription = f.RuleName + "\n\n" + docs.URL
	}
	if !rd.yield(f, nil) {
		return errStop
	}
	return nil
}

func (rd *reader) report(re domain.RecordError, meta metadata) error {
	rd.unread = true
	re.Where = relative(re.Where, meta.CWD)
	if rd.pc.RecordError == nil {
		return &re
	}
	rd.pc.RecordError(re)
	return nil
}

func finding(file lintedFile, m message, cwes []int) domain.RawFinding {
	code := &domain.CodeLocation{FilePath: file.FilePath, StartLine: m.Line, EndLine: max(m.EndLine, m.Line), StartColumn: m.Column, EndColumn: m.EndColumn}
	lines := linesOf(cmp.Or(file.Source, file.Output), code.StartLine, code.EndLine)
	// The team sets the level of a rule, so it is the severity: the same scale as for SARIF.
	word, sev := "warning", domain.SeverityMedium
	if m.Severity == 2 {
		word, sev = "error", domain.SeverityHigh
	}
	text := normalize.NFC(m.Message)
	f := domain.RawFinding{
		ScannerFamily: family, ScannerName: "ESLint", Category: domain.CategorySAST, RuleID: m.RuleID, ToolSeverity: word, Severity: sev,
		Title: title(cmp.Or(text, m.RuleID)), Description: text, CWEs: cwes, Location: domain.Location{Code: code},
	}
	if !isSecret(m.RuleID, cwes) {
		code.Snippet, code.SnippetHash = clip(lines), normalize.ComputeSnippetHash(lines)
		f.RawPayload = m.raw
		_ = json.Unmarshal(m.raw, &f.Attributes)
		return f
	}
	// The source holds the secret and so may the message: neither is kept. The value goes where the server hashes it. When it is
	// not in the message, the hash of the lines tells one secret from another.
	f.Category, f.Severity = domain.CategorySecret, domain.SeverityHigh
	if strings.HasPrefix(m.RuleID, "no-secrets/") {
		about, value, ok := cutSecret(text)
		f.SecretValue, f.Title, f.Description = value, about, about
		if !ok {
			f.Title, f.Description = "Possible secret in the code", ""
		}
	}
	if f.SecretValue == "" {
		code.SnippetHash = normalize.ComputeSnippetHash(lines)
	}
	f.Attributes = map[string]any{"ruleId": m.RuleID, "severity": m.Severity}
	return f
}

// cutSecret takes apart what eslint-plugin-no-secrets says: `Found a string with entropy 4.3 : "<the secret>"`.
func cutSecret(text string) (about, value string, ok bool) {
	about, value, ok = strings.Cut(text, ` : "`)
	if !ok || !strings.HasSuffix(value, `"`) || len(value) < 2 {
		return "", "", false
	}
	return about, strings.TrimSuffix(value, `"`), true
}

func linesOf(source string, from, to int) string {
	if source == "" || from < 1 {
		return ""
	}
	all := strings.Split(source, "\n")
	if from > len(all) {
		return ""
	}
	return strings.Join(all[from-1:min(to, len(all))], "\n")
}

const maxSnippet = 2000

func clip(s string) string { // a line of minified code can be the whole file
	if r := []rune(s); len(r) > maxSnippet {
		return string(r[:maxSnippet])
	}
	return s
}

func title(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

// hosted is where the runners that GitHub hosts, and its containers, check a repository out: GITHUB_WORKSPACE is
// /home/runner/work/<repository>/<repository>.
var hosted = regexp.MustCompile(`^(?:/home/runner/work|/Users/runner/work|/__w|[A-Za-z]:/a)/([^/]+)/([^/]+)/(.+)$`)

// relative gives the path in the repository. ESLint writes absolute paths, and with one the same finding would be another on a
// different machine.
func relative(path, cwd string) string {
	path, cwd = strings.ReplaceAll(path, `\`, "/"), strings.TrimRight(strings.ReplaceAll(cwd, `\`, "/"), "/")
	if m := hosted.FindStringSubmatch(path); m != nil && m[1] == m[2] {
		return normalize.CleanPath(m[3])
	}
	if cwd != "" {
		if rest, ok := strings.CutPrefix(path, cwd+"/"); ok {
			return normalize.CleanPath(rest)
		}
	}
	return normalize.CleanPath(path)
}
