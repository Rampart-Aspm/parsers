// Package actionlint parses the JSON of actionlint: `actionlint -format '{{json .}}'`, one array, and
// `actionlint -format '{{range $err := .}}{{json $err}}{{end}}'`, one object per line. The fields are those of
// ErrorTemplateFields in actionlint's source.
//
// actionlint checks far more than security, and has no field that says which of its errors are about it. Three are read here,
// and the rest are left to the pipeline.
package main

import (
	"bufio"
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

const family = "actionlint"

// Parser reads the JSON output of actionlint.
type Parser struct{}

// NewParser returns an actionlint parser.
func NewParser() *Parser { return &Parser{} }

// Name identifies the parser.
func (p *Parser) Name() string { return "actionlint-json" }

var errStop = errors.New("stop")

type lintError struct {
	Message   string `json:"message"`
	Filepath  string `json:"filepath"`
	Line      int    `json:"line"`
	Column    int    `json:"column"` // from 1
	Kind      string `json:"kind"`
	Snippet   string `json:"snippet"`    // the line, and under it a line that marks the place
	EndColumn int    `json:"end_column"` // the last column, itself included
}

// Parse streams the security findings of the report.
func (p *Parser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		br := bufio.NewReader(r)
		first, err := parseutil.FirstByte(br)
		switch {
		case err != nil:
			err = errors.New("the file is empty: a clean run of actionlint -format '{{json .}}' writes []")
		case first != '[' && first != '{':
			err = errors.New("this is not JSON: run actionlint with -format '{{json .}}'")
		}
		if err != nil {
			yield(domain.RawFinding{}, fmt.Errorf("actionlint: %w", err))
			return
		}
		dec := json.NewDecoder(br)
		unread := false
		report := func(re domain.RecordError) error {
			unread = true
			if pc.RecordError == nil {
				return &re
			}
			pc.RecordError(re)
			return nil
		}
		n := 0
		one := func() error {
			n++
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var e lintError
			raw, err := parseutil.Element(dec, &e)
			var re *domain.RecordError
			if errors.As(err, &re) {
				return report(domain.RecordError{Where: fmt.Sprintf("error %d", n), Message: re.Message})
			}
			if err != nil {
				return err
			}
			if e.Kind == "" || e.Message == "" {
				return report(domain.RecordError{Where: fmt.Sprintf("error %d", n), Message: "the record has no kind or no message: it is not an error of actionlint"})
			}
			// No other check ran on such a file, so what it had before is not fixed.
			if e.Kind == "syntax-check" && strings.HasPrefix(e.Message, "could not parse as YAML") {
				return report(domain.RecordError{Where: e.Filepath, Message: fmt.Sprintf("line %d: actionlint could not read the file as YAML, so it did not check it", e.Line)})
			}
			if f, ok := mapError(e, raw); ok && !yield(f, nil) {
				return errStop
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
		if err != nil {
			if !errors.Is(err, errStop) {
				yield(domain.RawFinding{}, fmt.Errorf("actionlint: %w", err))
			}
			return
		}
		if pc.Scanner != nil && !unread {
			pc.Scanner(family, "")
		}
	}
}

var (
	quoted         = regexp.MustCompile(`"([^"]+)"`)
	unsafeCommands = regexp.MustCompile(`^workflow command "(set-env|add-path)"`)
)

// mapError gives the finding of an error. It is false for one that is not about security.
func mapError(e lintError, raw json.RawMessage) (domain.RawFinding, bool) {
	line, _, _ := strings.Cut(e.Snippet, "\n")
	code := &domain.CodeLocation{
		FilePath: normalize.CleanPath(e.Filepath), StartLine: e.Line, EndLine: e.Line, StartColumn: e.Column, EndColumn: e.EndColumn,
		Snippet: line, SnippetHash: normalize.ComputeSnippetHash(line),
	}
	f := domain.RawFinding{
		ScannerFamily: family, ScannerName: "actionlint", Category: domain.CategorySAST, ToolSeverity: "error",
		Description: normalize.NFC(e.Message), Location: domain.Location{Code: code},
	}
	switch {
	case e.Kind == "expression" && strings.Contains(e.Message, "potentially untrusted"):
		// "expression" is also the kind of every mistake in a ${{ }}, so the rule says which one this is.
		f.RuleID, f.RuleName = "expression/untrusted-input", "Script injection by potentially untrusted inputs"
		f.Severity, f.CWEs = domain.SeverityHigh, []int{94}
		f.Title, _, _ = strings.Cut(e.Message, ". ")
		// Two inputs in one line are two findings.
		if line != "" {
			for _, input := range quoted.FindAllString(f.Title, -1) {
				line += " " + input
			}
			code.SnippetHash = normalize.ComputeSnippetHash(line)
		}
	case e.Kind == "deprecated-commands" && unsafeCommands.MatchString(e.Message):
		// GitHub turned these two off for the injection of GHSA-mfwh-5m23-j46w, which it rates low. The other two are only old.
		command := unsafeCommands.FindStringSubmatch(e.Message)[1]
		f.RuleID, f.RuleName = "deprecated-commands/"+command, "Workflow command that allows environment variable injection"
		f.Severity, f.CWEs = domain.SeverityLow, []int{77}
		f.Title, _, _ = strings.Cut(e.Message, ". ")
	case e.Kind == "credentials":
		f.RuleID, f.RuleName = "credentials", "Hardcoded credentials"
		f.Category, f.Severity, f.CWEs = domain.CategorySecret, domain.SeverityHigh, []int{798}
		f.Title, _, _ = strings.Cut(e.Message, ". ")
		// The snippet is the line with the password: the value goes where the server hashes it, and nothing else keeps the line.
		f.SecretValue, code.Snippet, code.SnippetHash = marked(line, e.Column, e.EndColumn), "", ""
		f.Attributes = map[string]any{"kind": e.Kind, "message": e.Message}
		return f, true
	default:
		return domain.RawFinding{}, false
	}
	f.RawPayload = raw
	_ = json.Unmarshal(raw, &f.Attributes)
	return f, true
}

// marked is the part of the line from one column to another, without the quotes of YAML.
func marked(line string, from, to int) string {
	if from < 1 || to < from || to > len(line) {
		return ""
	}
	return strings.Trim(line[from-1:to], `"'`)
}
