package live

import (
	"strings"
	"testing"

	"github.com/andronaft/k8s-guardian/internal/cluster"
	"github.com/andronaft/k8s-guardian/internal/manifest"
	"github.com/andronaft/k8s-guardian/internal/rules"
)

const app = `apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: prod}
spec:
  replicas: 3
  selector: {matchLabels: {app: api}}
  template:
    metadata: {labels: {app: api}}
    spec:
      serviceAccountName: api
      nodeSelector: {pool: general}
      containers:
        - name: api
          image: ghcr.io/x/api:1.0
          envFrom:
            - configMapRef: {name: api-config}
            - secretRef: {name: api-secrets}
          resources:
            requests: {cpu: "2", memory: 1Gi}
            limits: {memory: 1Gi}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: api-config, namespace: prod}
---
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata: {name: api, namespace: prod}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: staging}
spec:
  serviceName: db
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec:
      containers:
        - name: db
          image: postgres:16
          resources:
            requests: {cpu: 64, memory: 1Ti}
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        storageClassName: fast-ssd
`

func fake() *cluster.Fake {
	return &cluster.Fake{
		GitVersion: "v1.30.2",
		APIs:       map[string]bool{"v1": true, "apps/v1": true},
		NodeList: []cluster.Node{
			{Name: "n1", Labels: map[string]string{"pool": "general"}, AllocCPU: "3920m", AllocMemory: "15Gi"},
			{Name: "n2", Labels: map[string]string{"pool": "gpu"}, AllocCPU: "32", AllocMemory: "120Gi"},
		},
		Namespaces: map[string]*cluster.Namespace{
			"prod": {Name: "prod", Exists: true,
				Quotas: []cluster.Quota{{Name: "compute",
					Hard: map[string]string{"requests.cpu": "8", "limits.memory": "16Gi", "pods": "20"},
					Used: map[string]string{"requests.cpu": "4", "limits.memory": "2Gi", "pods": "4"}}},
				Names: map[string]map[string]bool{"serviceaccount": {"api": true}},
			},
			"staging": {Name: "staging", Exists: true, Names: map[string]map[string]bool{}},
		},
		SCs: &cluster.StorageClasses{Names: map[string]bool{"standard": true}, Default: "standard"},
	}
}

func run(t *testing.T, c cluster.Cluster) map[string][]string {
	t.Helper()
	f, err := manifest.Parse([]byte(app), "app.yaml")
	if err != nil {
		t.Fatal(err)
	}
	res := Check(c, f.Objects, "", rules.NewOptions(""))
	got := map[string][]string{}
	for _, fd := range res.Findings {
		got[fd.RuleID] = append(got[fd.RuleID], fd.Resource+": "+fd.Message)
	}
	return got
}

func TestLiveChecks(t *testing.T) {
	got := run(t, fake())
	expect := map[string][]string{
		"LV001": {"ServiceMonitor", "CRD"},
		"LV003": {"StatefulSet/db", "64 CPU", "(n2) has 32"},
		"LV004": {"Deployment/api", "requests.cpu=6", "only has 4 left"},
		"LV006": {"Secret \"api-secrets\""},
		"LV007": {"fast-ssd"},
	}
	for id, parts := range expect {
		joined := strings.Join(got[id], "\n")
		for _, p := range parts {
			if !strings.Contains(joined, p) {
				t.Errorf("%s: expected %q in %q", id, p, joined)
			}
		}
	}
	if len(got["LV002"]) != 0 {
		t.Errorf("unexpected LV002: %v", got["LV002"])
	}
	if strings.Contains(strings.Join(got["LV006"], ""), "api-config") {
		t.Error("ConfigMap created by the same set must not be reported")
	}
}

func TestQuotaCountsOnlyDelta(t *testing.T) {
	c := fake()
	// The deployment already runs with 2 replicas of 2 CPU: +2 CPU fits into the 4 left.
	existing, _ := manifest.Parse([]byte(strings.Replace(strings.Split(app, "---")[0], "replicas: 3", "replicas: 2", 1)), "cluster")
	c.Objects = map[string]*manifest.Object{"Deployment/prod/api": existing.Objects[0]}
	if lv4 := run(t, c)["LV004"]; len(lv4) != 0 {
		t.Errorf("expected no quota finding for a +1 replica change, got %v", lv4)
	}
}

// An HPA in the set scales the Deployment to minReplicas right away, so the
// quota has to hold that many pods, not spec.replicas.
func TestQuotaCountsHPAMinReplicas(t *testing.T) {
	deploy := strings.Replace(strings.Split(app, "---")[0], "replicas: 3", "replicas: 1", 1)
	quota := func(docs string) []string {
		f, err := manifest.Parse([]byte(docs), "app.yaml")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, fd := range Check(fake(), f.Objects, "", rules.NewOptions("")).Findings {
			if fd.RuleID == "LV004" {
				out = append(out, fd.Message)
			}
		}
		return out
	}
	if got := quota(deploy); len(got) != 0 {
		t.Fatalf("1 replica of 2 CPU fits into the 4 left: %v", got)
	}
	hpa := `---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata: {name: api, namespace: prod}
spec:
  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: api}
  minReplicas: 3
  maxReplicas: 10
`
	if got := quota(deploy + hpa); len(got) != 1 || !strings.Contains(got[0], "needs requests.cpu=6 more (3 replica(s))") {
		t.Errorf("HPA minReplicas 3: %v", got)
	}
	// maxReplicas caps spec.replicas.
	if got := quota(strings.Replace(deploy, "replicas: 1", "replicas: 20", 1) + strings.Replace(hpa, "maxReplicas: 10", "maxReplicas: 3", 1)); len(got) != 1 || !strings.Contains(got[0], "(3 replica(s))") {
		t.Errorf("maxReplicas 3: %v", got)
	}
}

func TestMissingNamespace(t *testing.T) {
	c := fake()
	delete(c.Namespaces, "staging")
	if got := run(t, c)["LV002"]; len(got) != 1 || !strings.Contains(got[0], `"staging"`) {
		t.Errorf("expected LV002 for staging, got %v", got)
	}
}

// lv003 checks a workload with the given pod spec lines (indented by 6)
// on nodes, and returns the LV003 findings and all notes.
func lv003(t *testing.T, nodes []cluster.Node, kind, spec string) (findings []rules.Finding, notes []string) {
	t.Helper()
	doc := "apiVersion: apps/v1\nkind: " + kind + "\nmetadata: {name: app, namespace: prod}\nspec:\n  selector: {matchLabels: {app: app}}\n  template:\n    metadata: {labels: {app: app}}\n    spec:\n" +
		spec + "      containers:\n        - name: app\n          image: r.io/app:1\n          resources: {requests: {cpu: \"8\", memory: 1Gi}}\n"
	f, err := manifest.Parse([]byte(doc), "app.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c := fake()
	c.NodeList = nodes
	res := Check(c, f.Objects, "", rules.NewOptions(""))
	for _, fd := range res.Findings {
		if fd.RuleID == "LV003" {
			findings = append(findings, fd)
		}
	}
	return findings, res.Notes
}

func TestNodeFitSchedulingConstraints(t *testing.T) {
	small := cluster.Node{Name: "small", Labels: map[string]string{"pool": "general", "cores": "4"}, AllocCPU: "4", AllocMemory: "16Gi"}
	gpu := cluster.Node{Name: "gpu", Labels: map[string]string{"pool": "gpu", "cores": "32"}, AllocCPU: "32", AllocMemory: "128Gi",
		Taints: []cluster.Taint{{Key: "dedicated", Value: "gpu", Effect: "NoSchedule"}, {Key: "spot", Effect: "PreferNoSchedule"}}}
	big := cluster.Node{Name: "big", Labels: map[string]string{"pool": "general", "cores": "16"}, AllocCPU: "16", AllocMemory: "64Gi"}
	cordoned := big
	cordoned.Name, cordoned.Unschedulable = "cordoned", true
	affinity := func(terms string) string {
		return "      affinity:\n        nodeAffinity:\n          requiredDuringSchedulingIgnoredDuringExecution:\n            nodeSelectorTerms:\n" + terms
	}

	for _, tc := range []struct {
		name  string
		nodes []cluster.Node
		kind  string
		spec  string
		want  string // "" = no LV003 finding
	}{
		{name: "big enough node is tainted", nodes: []cluster.Node{small, gpu},
			want: "the largest matching node (small) has 4 allocatable; nodes with enough room are excluded (taint dedicated=gpu:NoSchedule: gpu)"},
		{name: "taint tolerated", nodes: []cluster.Node{small, gpu},
			spec: "      tolerations: [{key: dedicated, operator: Equal, value: gpu, effect: NoSchedule}]\n"},
		{name: "toleration without operator defaults to Equal", nodes: []cluster.Node{small, gpu},
			spec: "      tolerations: [{key: dedicated, value: gpu}]\n"},
		{name: "toleration with another value", nodes: []cluster.Node{small, gpu},
			spec: "      tolerations: [{key: dedicated, value: cpu}]\n", want: "taint dedicated=gpu:NoSchedule: gpu"},
		{name: "toleration for another effect", nodes: []cluster.Node{small, gpu},
			spec: "      tolerations: [{key: dedicated, operator: Exists, effect: NoExecute}]\n", want: "taint dedicated=gpu:NoSchedule: gpu"},
		{name: "Exists with a key", nodes: []cluster.Node{small, gpu},
			spec: "      tolerations: [{key: dedicated, operator: Exists}]\n"},
		{name: "Exists without a key tolerates everything", nodes: []cluster.Node{small, gpu},
			spec: "      tolerations: [{operator: Exists}]\n"},
		{name: "only tainted nodes", nodes: []cluster.Node{gpu},
			want: "no node accepts the pod (taint dedicated=gpu:NoSchedule: gpu): pods will stay Pending"},
		{name: "affinity excludes every node", nodes: []cluster.Node{small, big},
			spec: affinity("              - matchExpressions: [{key: pool, operator: In, values: [gpu]}]\n"),
			want: "no node accepts the pod (node affinity: small, big)"},
		{name: "affinity matches the small node only", nodes: []cluster.Node{small, big},
			spec: affinity("              - matchExpressions: [{key: cores, operator: Lt, values: [\"8\"]}]\n"),
			want: "the largest matching node (small) has 4 allocatable; nodes with enough room are excluded (node affinity: big)"},
		{name: "affinity matches the big node", nodes: []cluster.Node{small, big},
			spec: affinity("              - matchExpressions: [{key: cores, operator: Gt, values: [\"8\"]}, {key: pool, operator: NotIn, values: [gpu]}]\n")},
		{name: "terms are ORed", nodes: []cluster.Node{small, big},
			spec: affinity("              - matchExpressions: [{key: pool, operator: DoesNotExist}]\n              - matchFields: [{key: metadata.name, operator: In, values: [big]}]\n")},
		{name: "expressions in a term are ANDed", nodes: []cluster.Node{small, big},
			spec: affinity("              - matchExpressions: [{key: pool, operator: Exists}]\n                matchFields: [{key: metadata.name, operator: NotIn, values: [big]}]\n"),
			want: "nodes with enough room are excluded (node affinity: big)"},
		{name: "nodeSelector and affinity both apply", nodes: []cluster.Node{small, gpu},
			spec: "      nodeSelector: {pool: gpu}\n      tolerations: [{operator: Exists}]\n" + affinity("              - matchExpressions: [{key: cores, operator: Lt, values: [\"8\"]}]\n"),
			want: "no node accepts the pod (nodeSelector: small; node affinity: gpu)"},
		{name: "cordoned node", nodes: []cluster.Node{small, cordoned},
			want: "nodes with enough room are excluded (cordoned: cordoned)"},
		{name: "nodeName bypasses the scheduler", nodes: []cluster.Node{small, cordoned, gpu},
			spec: "      nodeName: gpu\n"},
		{name: "nodeName still needs NoExecute tolerated", nodes: []cluster.Node{small, {Name: "big", AllocCPU: "16", AllocMemory: "64Gi",
			Taints: []cluster.Taint{{Key: "evict", Effect: "NoExecute"}}}},
			spec: "      nodeName: big\n", want: "taint evict:NoExecute: big"},
		{name: "DaemonSets tolerate cordoned nodes", nodes: []cluster.Node{small, cordoned}, kind: "DaemonSet"},
		{name: "DaemonSet on no node", nodes: []cluster.Node{small, big}, kind: "DaemonSet",
			spec: "      nodeSelector: {pool: gpu}\n",
			want: "no node accepts the pod (nodeSelector: small, big): the DaemonSet runs no pods"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind := tc.kind
			if kind == "" {
				kind = "Deployment"
			}
			got, notes := lv003(t, tc.nodes, kind, tc.spec)
			if len(notes) != 0 {
				t.Errorf("unexpected notes: %v", notes)
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Errorf("expected no LV003, got %q", got[0].Message)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0].Message, tc.want) {
				t.Fatalf("expected one LV003 containing %q, got %v", tc.want, got)
			}
			if kind == "DaemonSet" && got[0].Severity != rules.Warning {
				t.Errorf("a DaemonSet that runs nowhere is a warning, got %v", got[0].Severity)
			}
		})
	}
}

func TestNodeFitUnknownSchedulingFieldsMatch(t *testing.T) {
	gpu := cluster.Node{Name: "gpu", Labels: map[string]string{"pool": "gpu"}, AllocCPU: "32", AllocMemory: "128Gi",
		Taints: []cluster.Taint{{Key: "nvidia.com/gpu-count", Value: "8", Effect: "NoSchedule"}}}
	spec := "      tolerations: [{key: nvidia.com/gpu-count, operator: Gt, value: \"4\"}]\n" +
		"      affinity:\n        nodeAffinity:\n          requiredDuringSchedulingIgnoredDuringExecution:\n            nodeSelectorTerms:\n" +
		"              - matchExpressions: [{key: pool, operator: Like, values: [g*]}]\n"
	got, notes := lv003(t, []cluster.Node{gpu}, "Deployment", spec)
	if len(got) != 0 {
		t.Errorf("fields that can't be evaluated must not exclude a node, got %q", got[0].Message)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{`LV003 Deployment/app: toleration operator "Gt" not evaluated`, `node affinity operator "Like" not evaluated`} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes miss %q:\n%s", want, joined)
		}
	}
}

func TestNodeFitFreeCapacity(t *testing.T) {
	nodes := []cluster.Node{
		{Name: "a", AllocCPU: "16", AllocMemory: "64Gi"},
		{Name: "b", AllocCPU: "16", AllocMemory: "64Gi"},
	}
	run := func(kind string, requested map[string]cluster.Requests, existing bool) []rules.Finding {
		doc := "apiVersion: apps/v1\nkind: " + kind + "\nmetadata: {name: app, namespace: prod}\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: r.io/app:1\n          resources: {requests: {cpu: \"8\", memory: 1Gi}}\n"
		f, err := manifest.Parse([]byte(doc), "app.yaml")
		if err != nil {
			t.Fatal(err)
		}
		c := fake()
		c.NodeList, c.Requested = nodes, requested
		if existing {
			c.Objects = map[string]*manifest.Object{kind + "/prod/app": f.Objects[0]}
		}
		var out []rules.Finding
		for _, fd := range Check(c, f.Objects, "", rules.NewOptions("")).Findings {
			if fd.RuleID == "LV003" {
				out = append(out, fd)
			}
		}
		return out
	}
	full := map[string]cluster.Requests{"a": {MilliCPU: 12000, Bytes: 8 << 30}, "b": {MilliCPU: 9000, Bytes: 60 << 30}}
	got := run("Deployment", full, false)
	if len(got) != 1 || got[0].Severity != rules.Warning || !strings.Contains(got[0].Message, "none has that much free after the requests of running pods (most: b has 7 CPU free, a has 56Gi memory free)") {
		t.Errorf("full nodes: %+v", got)
	}
	if got := run("Deployment", map[string]cluster.Requests{"a": {MilliCPU: 12000}}, false); len(got) != 0 {
		t.Errorf("node b is free: %+v", got)
	}
	if got := run("Deployment", nil, false); len(got) != 0 {
		t.Errorf("without usage data there is nothing to report: %+v", got)
	}
	// Updating a StatefulSet replaces its pods in place: their requests are
	// already counted, so the check is skipped. A new one is checked.
	if got := run("StatefulSet", full, true); len(got) != 0 {
		t.Errorf("existing StatefulSet: %+v", got)
	}
	if got := run("StatefulSet", full, false); len(got) != 1 {
		t.Errorf("new StatefulSet: %+v", got)
	}
}

// sidecarPod has a native sidecar (restartPolicy Always) between two init
// containers.
const sidecarPod = `apiVersion: apps/v1
kind: Deployment
metadata: {name: app, namespace: prod}
spec:
  template:
    spec:
      initContainers:
        - {name: setup, image: setup:1, resources: {requests: {cpu: 500m, memory: 2Gi}}}
        - {name: proxy, image: proxy:1, restartPolicy: Always, resources: {requests: {cpu: "2", memory: 512Mi}, limits: {cpu: "2", memory: 512Mi}}}
        - {name: warm, image: warm:1, resources: {requests: {cpu: 2500m, memory: 256Mi}}}
      containers:
        - {name: app, image: app:1, resources: {requests: {cpu: "1", memory: 1Gi}, limits: {cpu: "1", memory: 1Gi}}}
`

// The scheduler and ResourceQuota count a sidecar next to the app
// containers, and next to the init containers started after it.
func TestPodResourcesCountSidecars(t *testing.T) {
	f, err := manifest.Parse([]byte(sidecarPod), "app.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pr := podResources(rules.NewTarget(f.Objects[0]), nil)
	// app 1 + proxy 2 = 3 CPU, but warm runs next to proxy: 2.5 + 2 = 4.5.
	// Memory: setup's 2Gi beats app 1Gi + proxy 512Mi and warm 256Mi + 512Mi.
	if pr.req[cpuKey] != 4500 || pr.req[memKey] != 2<<30 {
		t.Errorf("requests: cpu %dm, memory %d", pr.req[cpuKey], pr.req[memKey])
	}
	if pr.lim[cpuKey] != 3000 || pr.lim[memKey] != 1536<<20 {
		t.Errorf("limits: cpu %dm, memory %d", pr.lim[cpuKey], pr.lim[memKey])
	}
}

func TestReplicaSpread(t *testing.T) {
	node := func(name, zone string, taints ...cluster.Taint) cluster.Node {
		return cluster.Node{Name: name, Labels: map[string]string{hostnameKey: name, "topology.kubernetes.io/zone": zone}, AllocCPU: "16", AllocMemory: "64Gi", Taints: taints}
	}
	control := cluster.Taint{Key: "node-role.kubernetes.io/control-plane", Effect: "NoSchedule"}
	two := []cluster.Node{node("a", "z1"), node("b", "z2")}
	withControl := append(two[:2:2], node("cp", "z3", control))
	small := node("small", "z3")
	small.AllocCPU = "2"
	anti := func(key, rest string) string {
		return "      affinity:\n        podAntiAffinity:\n          requiredDuringSchedulingIgnoredDuringExecution:\n            - {topologyKey: " + key + ", " + rest + "}\n"
	}
	spread := func(key, rest string) string {
		return "      topologySpreadConstraints:\n        - {topologyKey: " + key + ", " + rest + "}\n"
	}
	const own, zone = "labelSelector: {matchLabels: {app: app}}", "topology.kubernetes.io/zone"
	const hard = "maxSkew: 1, whenUnsatisfiable: DoNotSchedule, " + own
	const antiHost = "3 replicas with required pod anti-affinity on kubernetes.io/hostname but only 2 nodes can take the pod: 1 pod will stay Pending"

	for _, tc := range []struct {
		name     string
		nodes    []cluster.Node
		kind     string
		replicas string // default 3
		spec     string
		hpa      string
		want     string
		sev      rules.Severity
		note     string
	}{
		{name: "one per node", nodes: two, spec: anti(hostnameKey, own), want: antiHost, sev: rules.Error},
		{name: "enough nodes", nodes: two, replicas: "2", spec: anti(hostnameKey, own)},
		{name: "a tainted node doesn't help", nodes: withControl, spec: anti(hostnameKey, own), want: antiHost, sev: rules.Error},
		{name: "a node that is too small doesn't help", nodes: append(two[:2:2], small), spec: anti(hostnameKey, own), want: antiHost, sev: rules.Error},
		{name: "one per zone", nodes: append(two[:2:2], node("c", "z2")), spec: anti(zone, own), want: "only 2 zones can take the pod: 1 pod will stay Pending", sev: rules.Warning},
		{name: "matchExpressions", nodes: two, spec: anti(hostnameKey, "labelSelector: {matchExpressions: [{key: app, operator: In, values: [app, web]}]}"), want: antiHost, sev: rules.Error},
		{name: "another workload", nodes: two, spec: anti(hostnameKey, "labelSelector: {matchLabels: {app: db}}")},
		{name: "no selector selects nothing", nodes: two, spec: anti(hostnameKey, "namespaces: [prod]")},
		{name: "another namespace", nodes: two, spec: anti(hostnameKey, "namespaces: [dev], "+own)},
		{name: "all namespaces", nodes: two, spec: anti(hostnameKey, "namespaceSelector: {}, "+own), want: antiHost, sev: rules.Error},
		{name: "namespaceSelector", nodes: two, spec: anti(hostnameKey, "namespaceSelector: {matchLabels: {team: x}}, "+own), note: "namespaceSelector not evaluated"},
		{name: "unknown selector operator", nodes: two, spec: anti(hostnameKey, "labelSelector: {matchExpressions: [{key: app, operator: Like, values: [a]}]}"), note: `operator "Like" not evaluated`},
		{name: "anti-affinity on a label no node has", nodes: two, spec: anti("example.com/rack", own), note: "has no effect"},
		{name: "HPA minReplicas", nodes: two, replicas: "1", spec: anti(hostnameKey, own), hpa: "3", want: antiHost, sev: rules.Error},
		{name: "StatefulSet", nodes: two, kind: "StatefulSet", spec: anti(hostnameKey, own), want: antiHost, sev: rules.Error},
		{name: "DaemonSet", nodes: two, kind: "DaemonSet", spec: anti(hostnameKey, own)},
		{name: "scaled to zero", nodes: two, replicas: "0", spec: spread("example.com/rack", hard)},

		{name: "3 replicas spread over 2 zones as 2 and 1", nodes: two, spec: spread(zone, hard)},
		{name: "ScheduleAnyway", nodes: withControl, spec: spread(hostnameKey, "maxSkew: 1, whenUnsatisfiable: ScheduleAnyway, "+own)},
		{name: "tainted node counts as an empty domain", nodes: withControl, spec: spread(hostnameKey, hard),
			want: "3 replicas with topology spread (DoNotSchedule) on kubernetes.io/hostname, maxSkew 1 and 2 usable nodes (the scheduler also counts 1 node that can't take the pod): 1 pod will stay Pending", sev: rules.Warning},
		{name: "maxSkew 2 leaves room", nodes: withControl, spec: spread(hostnameKey, "maxSkew: 2, whenUnsatisfiable: DoNotSchedule, "+own)},
		{name: "nodeTaintsPolicy Honor", nodes: withControl, spec: spread(hostnameKey, "nodeTaintsPolicy: Honor, "+hard)},
		{name: "nodeSelector leaves nodes out", nodes: withControl, spec: "      nodeSelector: {" + zone + ": z1}\n" + spread(hostnameKey, hard)},
		{name: "nodeAffinityPolicy Ignore counts them", nodes: withControl, spec: "      nodeSelector: {" + zone + ": z1}\n" + spread(hostnameKey, "nodeAffinityPolicy: Ignore, "+hard),
			want: "1 usable node (the scheduler also counts 2 nodes that can't take the pod): 2 pods will stay Pending", sev: rules.Warning},
		{name: "minDomains", nodes: two, spec: spread(zone, "minDomains: 3, "+hard), want: "2 usable zones (minDomains is 3 and there are only 2): 1 pod will stay Pending", sev: rules.Warning},
		{name: "spread that selects other pods", nodes: withControl, spec: spread(hostnameKey, "maxSkew: 1, whenUnsatisfiable: DoNotSchedule, labelSelector: {matchLabels: {app: db}}")},
		{name: "spread on a label no node has", nodes: two, spec: spread("example.com/rack", hard),
			want: "needs nodes labelled example.com/rack, and no node that can take the pod is: pods will stay Pending", sev: rules.Error},
		{name: "the tightest constraint is reported", nodes: withControl, replicas: "9", spec: anti(hostnameKey, own) + spread(hostnameKey, "maxSkew: 3, whenUnsatisfiable: DoNotSchedule, "+own),
			want: "9 replicas with required pod anti-affinity on kubernetes.io/hostname but only 2 nodes can take the pod: 7 pods", sev: rules.Error},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind, replicas := tc.kind, tc.replicas
			if kind == "" {
				kind = "Deployment"
			}
			if replicas == "" {
				replicas = "3"
			}
			doc := "apiVersion: apps/v1\nkind: " + kind + "\nmetadata: {name: app, namespace: prod}\nspec:\n  replicas: " + replicas +
				"\n  selector: {matchLabels: {app: app}}\n  template:\n    metadata: {labels: {app: app}}\n    spec:\n" + tc.spec +
				"      containers:\n        - {name: app, image: \"r.io/app:1\", resources: {requests: {cpu: \"8\", memory: 1Gi}}}\n"
			if tc.hpa != "" {
				doc += "---\napiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: app, namespace: prod}\nspec:\n  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: app}\n  minReplicas: " + tc.hpa + "\n  maxReplicas: 10\n"
			}
			f, err := manifest.Parse([]byte(doc), "app.yaml")
			if err != nil {
				t.Fatal(err)
			}
			c := fake()
			c.NodeList = tc.nodes
			res := Check(c, f.Objects, "", rules.NewOptions(""))
			var got []rules.Finding
			for _, fd := range res.Findings {
				if fd.RuleID == "LV003" {
					got = append(got, fd)
				}
			}
			switch notes := strings.Join(res.Notes, "\n"); {
			case tc.note == "" && notes != "", !strings.Contains(notes, tc.note):
				t.Errorf("notes %q, want %q", notes, tc.note)
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Errorf("expected no LV003, got %q", got[0].Message)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0].Message, tc.want) || got[0].Severity != tc.sev {
				t.Errorf("want one %v containing %q, got %+v", tc.sev, tc.want, got)
			}
		})
	}
}
