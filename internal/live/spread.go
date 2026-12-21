package live

import (
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/andronaft/k8s-guardian/internal/cluster"
	"github.com/andronaft/k8s-guardian/internal/rules"
	"github.com/andronaft/k8s-guardian/internal/yamlx"
)

const hostnameKey = "kubernetes.io/hostname"

// spreadLimit is how many replicas a scheduling constraint lets run at once.
type spreadLimit struct {
	pods     int64
	why      string
	severity rules.Severity
}

// replicaSpread reports replicas that required pod anti-affinity against
// the workload's own pods, or a DoNotSchedule topology spread constraint,
// leave without a node. fitting are the nodes that can hold one pod, all is
// every node of the cluster. Only the tightest constraint is reported.
func (ch *checker) replicaSpread(t *rules.Target, p *placement, all, fitting []cluster.Node) {
	switch t.Obj.Kind() {
	case "Deployment", "StatefulSet", "ReplicaSet", "ReplicationController", "Rollout", "Pod":
	default:
		// DaemonSets run one pod per node, and the pods of a Job that don't
		// fit next to each other run one after the other.
		return
	}
	n := ch.scaled(t.Obj, replicas(t, 0))
	if p.bound || n < 1 {
		return
	}
	limits := append(p.antiAffinityLimits(t, ch.nsOf(t.Obj), fitting), p.topologyLimits(t, all, fitting)...)
	var tightest *spreadLimit
	for i, l := range limits {
		if l.pods < n && (tightest == nil || l.pods < tightest.pods) {
			tightest = &limits[i]
		}
	}
	if tightest == nil {
		return
	}
	if tightest.pods == 0 {
		ch.addSev("LV003", t.Obj, "", tightest.why+": pods will stay Pending", tightest.severity)
		return
	}
	pending := n - tightest.pods
	ch.addSev("LV003", t.Obj, "", fmt.Sprintf("%d replicas with %s: %d %s will stay Pending", n, tightest.why, pending, plural(pending, "pod")), tightest.severity)
}

// antiAffinityLimits covers required anti-affinity terms that select the
// workload's own pods: each topology domain then holds one replica.
func (p *placement) antiAffinityLimits(t *rules.Target, ns string, fitting []cluster.Node) (out []spreadLimit) {
	for _, term := range yamlx.Items(yamlx.Path(t.PodSpec, "affinity", "podAntiAffinity", "requiredDuringSchedulingIgnoredDuringExecution")) {
		key := yamlx.String(term, "topologyKey")
		what := "required pod anti-affinity on " + key
		if key == "" || !p.termInNamespace(term, ns, what) || len(yamlx.Items(yamlx.Get(term, "mismatchLabelKeys"))) > 0 ||
			!p.selectsOwnPods(yamlx.Get(term, "labelSelector"), t, what) {
			continue
		}
		domains := map[string]bool{}
		unlabelled := false
		for _, n := range fitting {
			if v, ok := n.Labels[key]; ok {
				domains[v] = true
			} else {
				unlabelled = true
			}
		}
		// The scheduler doesn't apply the term to a node without the label:
		// it takes any number of replicas.
		if unlabelled {
			if len(domains) == 0 {
				p.remark("%s has no effect, no matching node has that label", what)
			}
			continue
		}
		sev := rules.Warning
		if key == hostnameKey {
			sev = rules.Error
		}
		d := int64(len(domains))
		out = append(out, spreadLimit{d, fmt.Sprintf("%s but only %d %s can take the pod", what, d, plural(d, domainName(key))), sev})
	}
	return out
}

// topologyLimits covers topologySpreadConstraints with DoNotSchedule. On
// its own such a constraint doesn't limit the replicas (3 pods spread over
// 2 zones as 2 and 1). It does when the emptiest domain stays empty, since
// the others then hold at most maxSkew pods each: because the scheduler
// counts a domain the pod can't run in (tainted nodes are counted by
// default), or because there are fewer domains than minDomains.
func (p *placement) topologyLimits(t *rules.Target, all, fitting []cluster.Node) (out []spreadLimit) {
	var hard []*yaml.Node
	var keys []string
	for _, c := range yamlx.Items(yamlx.Get(t.PodSpec, "topologySpreadConstraints")) {
		if w, k := yamlx.String(c, "whenUnsatisfiable"), yamlx.String(c, "topologyKey"); k != "" && (w == "" || w == "DoNotSchedule") {
			hard, keys = append(hard, c), append(keys, k)
		}
	}
	// A node has to carry the keys of every constraint to be considered.
	labelled := func(n cluster.Node) bool {
		for _, k := range keys {
			if _, ok := n.Labels[k]; !ok {
				return false
			}
		}
		return true
	}
	for i, c := range hard {
		key := keys[i]
		what := "topology spread (DoNotSchedule) on " + key
		usable, counted := map[string]bool{}, map[string]bool{}
		for _, n := range fitting {
			if labelled(n) {
				usable[n.Labels[key]] = true
			}
		}
		if len(usable) == 0 {
			return []spreadLimit{{0, fmt.Sprintf("topology spread (DoNotSchedule) needs nodes labelled %s, and no node that can take the pod is", strings.Join(keys, ", ")), rules.Error}}
		}
		if !p.selectsOwnPods(yamlx.Get(c, "labelSelector"), t, what) {
			continue
		}
		for _, n := range all {
			if !labelled(n) ||
				yamlx.String(c, "nodeAffinityPolicy") != "Ignore" && p.mismatch(n) != "" ||
				yamlx.String(c, "nodeTaintsPolicy") == "Honor" && p.untolerated(n) != "" {
				continue
			}
			counted[n.Labels[key]] = true
		}
		skew, u, total := number(c, "maxSkew"), int64(len(usable)), int64(len(counted))
		var reason string
		switch m := number(c, "minDomains"); {
		case m > total:
			reason = fmt.Sprintf("minDomains is %d and there are only %d", m, total)
		case total > u:
			reason = fmt.Sprintf("the scheduler also counts %d %s that can't take the pod", total-u, plural(total-u, domainName(key)))
		default:
			continue
		}
		out = append(out, spreadLimit{skew * u, fmt.Sprintf("%s, maxSkew %d and %d usable %s (%s)", what, skew, u, plural(u, domainName(key)), reason), rules.Warning})
	}
	return out
}

// termInNamespace reports whether an anti-affinity term covers pods in ns.
func (p *placement) termInNamespace(term *yaml.Node, ns, what string) bool {
	names, sel := yamlx.Items(yamlx.Get(term, "namespaces")), yamlx.Get(term, "namespaceSelector")
	for _, n := range names {
		if n.Value == ns {
			return true
		}
	}
	if sel == nil || sel.Kind != yaml.MappingNode {
		return len(names) == 0
	}
	if len(yamlx.Items(yamlx.Get(sel, "matchExpressions"))) > 0 || hasEntries(yamlx.Get(sel, "matchLabels")) {
		p.remark("%s: namespaceSelector not evaluated, treated as satisfiable", what)
		return false
	}
	return true // {} selects all namespaces
}

// selectsOwnPods evaluates a LabelSelector against the pod template's
// labels. No selector selects nothing, an empty one everything. What can't
// be evaluated counts as not selected, so nothing is reported by mistake.
func (p *placement) selectsOwnPods(sel *yaml.Node, t *rules.Target, what string) bool {
	if sel == nil || sel.Kind != yaml.MappingNode {
		return false
	}
	own := map[string]string{}
	path := []string{"spec", "template", "metadata", "labels"}
	if t.Obj.Kind() == "Pod" {
		path = []string{"metadata", "labels"}
	}
	if l := yamlx.Path(t.Obj.Root, path...); hasEntries(l) {
		for i := 0; i+1 < len(l.Content); i += 2 {
			own[l.Content[i].Value] = l.Content[i+1].Value
		}
	}
	if want := yamlx.Get(sel, "matchLabels"); hasEntries(want) {
		for i := 0; i+1 < len(want.Content); i += 2 {
			if v, ok := own[want.Content[i].Value]; !ok || v != want.Content[i+1].Value {
				return false
			}
		}
	}
	for _, e := range yamlx.Items(yamlx.Get(sel, "matchExpressions")) {
		switch op := yamlx.String(e, "operator"); op {
		case "In", "NotIn", "Exists", "DoesNotExist":
			if !p.requirement(e, own) {
				return false
			}
		default:
			p.remark("%s: label selector operator %q not evaluated, treated as satisfiable", what, op)
			return false
		}
	}
	return true
}

func hasEntries(m *yaml.Node) bool {
	return m != nil && m.Kind == yaml.MappingNode && len(m.Content) > 0
}

// number reads a positive integer field; maxSkew and minDomains are 1 by default.
func number(m *yaml.Node, key string) int64 {
	if v, err := strconv.ParseInt(yamlx.String(m, key), 10, 32); err == nil && v > 0 {
		return v
	}
	return 1
}

func domainName(key string) string {
	switch key {
	case hostnameKey:
		return "node"
	case "topology.kubernetes.io/zone":
		return "zone"
	case "topology.kubernetes.io/region":
		return "region"
	}
	return "domain"
}

func plural(n int64, s string) string {
	if n == 1 {
		return s
	}
	return s + "s"
}
