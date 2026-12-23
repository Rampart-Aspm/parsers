// Package kube reads reports that are Kubernetes objects: one object, or a List of them as `kubectl get -o json` writes it.
package kube

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/rampart-aspm/parsers/pkg/domain"
	"github.com/rampart-aspm/parsers/pkg/parseutil"
)

// SubjectAnnotation is what Rampart's collector writes on an object: whose report it is, by a name that a new version of the
// workload does not change. A report itself names a ReplicaSet or a Pod, and their names change with every deploy.
const SubjectAnnotation = "rampart.aspm.dev/subject"

// Ref names one object.
type Ref struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Key is namespace/kind/name, or kind/name for an object of the cluster; "" when it names nothing.
func (r Ref) Key() string {
	if r.Kind == "" || r.Name == "" {
		return ""
	}
	if r.Namespace == "" {
		return r.Kind + "/" + r.Name
	}
	return r.Namespace + "/" + r.Kind + "/" + r.Name
}

// Meta is what every object has.
type Meta struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []Ref             `json:"ownerReferences"`
	} `json:"metadata"`
}

// Subject is whose report this is: what the collector says, else the first of the others that names something, else the owner.
func (m *Meta) Subject(others ...Ref) string {
	if s := strings.TrimSpace(m.Metadata.Annotations[SubjectAnnotation]); s != "" {
		return s
	}
	for _, r := range others {
		if k := r.Key(); k != "" {
			return k
		}
	}
	for _, o := range m.Metadata.OwnerReferences {
		o.Namespace = m.Metadata.Namespace
		if k := o.Key(); k != "" {
			return k
		}
	}
	return ""
}

// Where names the object in an error.
func (m *Meta) Where() string {
	return strings.TrimSpace(m.Kind + " " + strings.TrimPrefix(m.Metadata.Namespace+"/"+m.Metadata.Name, "/"))
}

// Objects calls each for every object of the document, one at a time. An object that cannot be read (a *domain.RecordError) is given to
// pc.RecordError and the walk goes on; without a receiver it ends the walk. ok is true when the document was a list, or an object,
// and all of it was read.
func Objects(r io.Reader, pc domain.ParseContext, each func(raw json.RawMessage) error) (ok bool, err error) {
	dec := json.NewDecoder(r)
	one, list, bad := map[string]json.RawMessage{}, false, false
	report := func(where string, err error) error {
		var re *domain.RecordError
		if !errors.As(err, &re) || pc.RecordError == nil {
			return err
		}
		bad = true
		rec := *re
		if rec.Where == "" {
			rec.Where = where
		}
		pc.RecordError(rec)
		return nil
	}
	err = parseutil.Object(dec, func(key string) error {
		if key != "items" {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return err
			}
			one[key] = raw
			return nil
		}
		list = true
		i := 0
		return parseutil.Array(dec, func() error {
			i++
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return err
			}
			return report(fmt.Sprintf("items %d", i), each(raw))
		})
	})
	if err != nil {
		return false, err
	}
	if _, more := dec.Token(); more != io.EOF {
		return false, errors.New("something follows the document")
	}
	if !list {
		raw, err := json.Marshal(one)
		if err != nil {
			return false, err
		}
		if err := report("the object", each(raw)); err != nil {
			return false, err
		}
	}
	return !bad, nil
}

// Read decodes an object or a part of one. The error names the field and the type and never the value: a report can hold secrets.
func Read(raw json.RawMessage, v any, where string) error {
	if err := json.Unmarshal(raw, v); err != nil {
		return &domain.RecordError{Where: where, Message: "it does not have the shape this tool writes (" + err.Error() + ")"}
	}
	return nil
}

// Attributes is a record as the evidence of its finding.
func Attributes(raw json.RawMessage) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}
