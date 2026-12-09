package rules

import (
	"sort"
	"strings"

	"github.com/andronaft/k8s-guardian/internal/manifest"
)

// IgnoreAnnotation lists rule IDs or names to skip for a resource,
// e.g. `k8s-guardian.io/ignore: "KG006,liveness-probe"`.
const IgnoreAnnotation = "k8s-guardian.io/ignore"

// Options controls which rules run.
type Options struct {
	Skip   map[string]bool // rule IDs/names (lower-case)
	Custom []*Rule         // user-defined rules, run after the built-ins
	// Profile is a Pod Security Standards level (baseline or restricted).
	// Empty runs the built-in rules only.
	Profile string
	// UnsafeFixes also applies fixes that can change runtime behaviour.
	UnsafeFixes bool
}

// Rules returns the built-in rules, the Pod Security rules for Profile,
// then custom rules.
func (o Options) Rules() []*Rule {
	rs := append(append([]*Rule{}, All...), standardsFor(o.Profile)...)
	return append(rs, o.Custom...)
}

// NewOptions builds Options from a comma separated skip list.
func NewOptions(skip string) Options {
	o := Options{Skip: map[string]bool{}}
	for _, s := range strings.Split(skip, ",") {
		if s = strings.TrimSpace(s); s != "" {
			o.Skip[strings.ToLower(s)] = true
		}
	}
	return o
}

// Enabled reports whether rule r should run for obj.
func (o Options) Enabled(r *Rule, obj *manifest.Object) bool {
	if o.ignored(r, obj) {
		return false
	}
	// A Pod Security check replaces the built-in rule for the same control,
	// so one problem is not reported twice. Skipping or ignoring the Pod
	// Security rule puts the built-in one back.
	if cover := o.cover(r.ID); cover != nil && !o.ignored(cover, obj) {
		return false
	}
	return true
}

// ignored reports whether r is skipped globally or on obj.
func (o Options) ignored(r *Rule, obj *manifest.Object) bool {
	if r == nil {
		return true
	}
	if o.Skip[strings.ToLower(r.ID)] || o.Skip[strings.ToLower(r.Name)] {
		return true
	}
	if obj == nil {
		return false
	}
	for _, s := range strings.Split(obj.Annotation(IgnoreAnnotation), ",") {
		s = strings.TrimSpace(s)
		if s == "*" || strings.EqualFold(s, r.ID) || strings.EqualFold(s, r.Name) {
			return true
		}
	}
	return false
}

// Validate runs every enabled rule against the objects.
func Validate(objs []*manifest.Object, opts Options) []Finding {
	var out []Finding
	set := NewSet(objs)
	for _, o := range objs {
		t := NewTarget(o)
		for _, r := range opts.Rules() {
			if !opts.Enabled(r, o) {
				continue
			}
			if r.Resource != nil {
				for _, msg := range r.Resource(o, set) {
					out = append(out, newResourceFinding(r, o, msg))
				}
			}
			if t == nil {
				continue
			}
			if r.Pod != nil {
				if msg := r.Pod(t); msg != "" {
					out = append(out, newFinding(r, t, nil, msg, opts))
				}
			}
			if r.Container != nil {
				for _, c := range t.Containers {
					if msg := r.Container(t, c); msg != "" {
						out = append(out, newFinding(r, t, c, msg, opts))
					}
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Line < out[j].Line
	})
	return out
}

// Fix applies the deterministic fixes for violated, enabled rules (unsafe
// ones only with opts.UnsafeFixes) and returns the number of changes made.
func Fix(objs []*manifest.Object, opts Options) int {
	n := 0
	for _, o := range objs {
		t := NewTarget(o)
		if t == nil {
			continue
		}
		for _, r := range opts.Rules() {
			if !r.AutoFix(opts) || !opts.Enabled(r, o) {
				continue
			}
			if r.Pod != nil && r.Pod(t) != "" && r.Fix(t, nil) {
				n++
			}
			if r.Container != nil {
				for _, c := range t.Containers {
					if r.Container(t, c) != "" && r.Fix(t, c) {
						n++
					}
				}
			}
		}
	}
	return n
}

func newFinding(r *Rule, t *Target, c *Container, msg string, opts Options) Finding {
	f := Finding{
		RuleID:    r.ID,
		Rule:      r.Name,
		Severity:  r.Severity,
		Message:   msg,
		Source:    t.Obj.Source,
		Resource:  t.Obj.Ref(),
		Namespace: t.Obj.Namespace(),
		Line:      t.PodSpec.Line,
		Fixable:   r.AutoFix(opts),
		UnsafeFix: r.Fix != nil && !r.AutoFix(opts),
	}
	if c != nil {
		f.Container = c.Name
		f.Line = c.Node.Line
	}
	return f
}

func newResourceFinding(r *Rule, o *manifest.Object, msg string) Finding {
	return Finding{
		RuleID:    r.ID,
		Rule:      r.Name,
		Severity:  r.Severity,
		Message:   msg,
		Source:    o.Source,
		Resource:  o.Ref(),
		Namespace: o.Namespace(),
		Line:      o.Root.Line,
	}
}
