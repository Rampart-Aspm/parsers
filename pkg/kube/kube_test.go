package kube

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/rampart-aspm/parsers/pkg/domain"
)

func TestObjects(t *testing.T) {
	for name, c := range map[string]struct {
		in    string
		names string // of the objects, in order
		ok    bool
		fails bool
	}{
		"one object":              {`{"kind":"A","metadata":{"name":"x"}}`, "x", true, false},
		"a list":                  {`{"kind":"List","items":[{"metadata":{"name":"x"}},{"metadata":{"name":"y"}}]}`, "x y", true, false},
		"items before the kind":   {`{"items":[{"metadata":{"name":"x"}}],"kind":"List"}`, "x", true, false},
		"an empty list":           {`{"kind":"List","items":[]}`, "", true, false},
		"a list of null":          {`{"kind":"List","items":null}`, "", true, false},
		"one that cannot be read": {`{"items":[{"metadata":{"name":7}},{"metadata":{"name":"y"}}]}`, "y", false, false},
		"cut short":               {`{"items":[{"metadata":{"name":"x"}}`, "x", false, true},
		"something after it":      {`{"kind":"A","metadata":{"name":"x"}} {}`, "", false, true},
		"an array":                {`[]`, "", false, true},
		"nothing":                 {``, "", false, true},
	} {
		var names []string
		told := 0
		pc := domain.ParseContext{RecordError: func(e domain.RecordError) {
			told++
			if e.Where == "" || strings.Contains(e.Message, "7") {
				t.Errorf("%s: the error is %+v", name, e)
			}
		}}
		ok, err := Objects(strings.NewReader(c.in), pc, func(raw json.RawMessage) error {
			var m Meta
			if err := Read(raw, &m, ""); err != nil {
				return err
			}
			names = append(names, m.Metadata.Name)
			return nil
		})
		if ok != c.ok || (err != nil) != c.fails || strings.Join(names, " ") != c.names {
			t.Errorf("%s: %v %v %q", name, ok, err, names)
		}
		if name == "one that cannot be read" && told != 1 {
			t.Errorf("%d errors told", told)
		}
	}
	// Without somebody to tell, a bad object ends the walk.
	_, err := Objects(strings.NewReader(`{"items":[{"metadata":7}]}`), domain.ParseContext{}, func(raw json.RawMessage) error { var m Meta; return Read(raw, &m, "x") })
	if re := (*domain.RecordError)(nil); !errors.As(err, &re) {
		t.Errorf("%v", err)
	}
}

func TestSubject(t *testing.T) {
	read := func(s string) *Meta {
		var m Meta
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return &m
	}
	m := read(`{"metadata":{"namespace":"shop","annotations":{"rampart.aspm.dev/subject":"prod/shop/Deployment/web"},"ownerReferences":[{"kind":"ReplicaSet","name":"web-1"}]}}`)
	if got := m.Subject(Ref{"Pod", "shop", "p"}); got != "prod/shop/Deployment/web" {
		t.Error(got)
	}
	m = read(`{"metadata":{"namespace":"shop","ownerReferences":[{"kind":"ReplicaSet","name":"web-1"}]}}`)
	if got := m.Subject(Ref{}, Ref{"Pod", "shop", "p"}); got != "shop/Pod/p" {
		t.Error(got)
	}
	if got := m.Subject(Ref{Kind: "Pod"}); got != "shop/ReplicaSet/web-1" {
		t.Error(got)
	}
	if got := read(`{}`).Subject(); got != "" {
		t.Error(got)
	}
	if got := (Ref{Kind: "Node", Name: "n1"}).Key(); got != "Node/n1" {
		t.Error(got)
	}
}
