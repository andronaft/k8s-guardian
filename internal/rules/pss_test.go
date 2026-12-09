package rules_test

import (
	"os"
	"strings"
	"testing"

	"github.com/andronaft/k8s-guardian/internal/manifest"
	"github.com/andronaft/k8s-guardian/internal/rules"
)

func profileFindings(t *testing.T, profile, doc string) map[string]int {
	t.Helper()
	f, err := manifest.Parse([]byte(doc), "pod.yaml")
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.NewOptions("")
	opts.Profile = profile
	return ids(rules.Validate(f.Objects, opts))
}

func has(m map[string]int, id string) bool { return m[id] > 0 }

const restrictedOK = `
apiVersion: v1
kind: Pod
metadata: {name: ok}
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile: {type: RuntimeDefault}
  containers:
  - name: app
    image: app:1.2.3
    securityContext:
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
        add: ["NET_BIND_SERVICE"]
`

func TestRestrictedProfileAcceptsACompliantPod(t *testing.T) {
	got := profileFindings(t, rules.ProfileRestricted, restrictedOK)
	for id := range got {
		if strings.HasPrefix(id, "PS") {
			t.Errorf("compliant pod failed %s", id)
		}
	}
}

func TestBaselineIsThePodSecurityBaseline(t *testing.T) {
	// Unset seccomp, non-root and privilege escalation are allowed at baseline.
	// An NFS volume is allowed; hostPath is not.
	ok := profileFindings(t, rules.ProfileBaseline, `
apiVersion: v1
kind: Pod
metadata: {name: ok}
spec:
  volumes:
  - name: data
    nfs: {server: nfs.example, path: /data}
  containers:
  - name: app
    image: app:1
    securityContext:
      capabilities:
        add: ["CHOWN", "NET_BIND_SERVICE"]
`)
	for _, id := range []string{"PS010", "PS013", "PS014", "PS015", "PS016", "PS012", "PS004"} {
		if has(ok, id) {
			t.Errorf("baseline flagged %s: %v", id, ok)
		}
	}

	bad := profileFindings(t, rules.ProfileBaseline, `
apiVersion: v1
kind: Pod
metadata:
  name: bad
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: unconfined
spec:
  hostNetwork: true
  hostPID: true
  securityContext:
    seLinuxOptions: {type: spc_t, user: user_u}
    sysctls: [{name: kernel.msgmax, value: "1024"}]
    seccompProfile: {type: Unconfined}
    appArmorProfile: {type: Unconfined}
    windowsOptions: {hostProcess: true}
  volumes:
  - name: host
    hostPath: {path: /var/run}
  containers:
  - name: app
    image: app:1
    ports: [{containerPort: 80, hostPort: 80}]
    securityContext:
      privileged: true
      procMount: Unmasked
      capabilities: {add: ["NET_RAW"]}
  ephemeralContainers:
  - name: debug
    image: busybox:1
    securityContext: {privileged: true}
`)
	for _, id := range []string{"PS001", "PS002", "PS003", "PS004", "PS005", "PS006", "PS007", "PS008", "PS009", "PS010", "PS011"} {
		if !has(bad, id) {
			t.Errorf("baseline missed %s: %v", id, bad)
		}
	}
	// Restricted-only controls stay off.
	for _, id := range []string{"PS012", "PS013", "PS014", "PS015", "PS016", "PS017"} {
		if has(bad, id) {
			t.Errorf("baseline ran restricted control %s", id)
		}
	}
}

func TestRestrictedTightensAndReplacesBaseline(t *testing.T) {
	got := profileFindings(t, rules.ProfileRestricted, `
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  volumes:
  - name: data
    nfs: {server: nfs.example, path: /}
  - name: host
    hostPath: {path: /tmp}
  containers:
  - name: app
    image: app:1
    securityContext:
      seccompProfile: {type: Unconfined}
      capabilities: {add: ["NET_RAW"]}
`)
	for _, id := range []string{"PS012", "PS013", "PS014", "PS015", "PS016"} {
		if !has(got, id) {
			t.Errorf("restricted missed %s: %v", id, got)
		}
	}
	// The stricter control replaces the baseline one.
	for _, id := range []string{"PS004", "PS005", "PS010"} {
		if has(got, id) {
			t.Errorf("restricted also reported the baseline control %s", id)
		}
	}
	if !strings.Contains(joinMessages(t, rules.ProfileRestricted, `
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  containers:
  - name: app
    image: app:1
    securityContext:
      runAsUser: 0
      runAsNonRoot: false
`), "runAsUser=0") {
		t.Fatal("runAsUser 0 was not reported")
	}
}

func TestPodLevelSeccompAndNonRootCoverContainers(t *testing.T) {
	got := profileFindings(t, rules.ProfileRestricted, `
apiVersion: v1
kind: Pod
metadata: {name: ok}
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile: {type: RuntimeDefault}
  containers:
  - name: app
    image: app:1
    securityContext:
      allowPrivilegeEscalation: false
      capabilities: {drop: ["ALL"]}
  - name: sidecar
    image: app:1
    securityContext:
      allowPrivilegeEscalation: false
      capabilities: {drop: ["ALL"]}
`)
	for _, id := range []string{"PS015", "PS016"} {
		if has(got, id) {
			t.Errorf("pod-level setting did not cover containers: %s %v", id, got)
		}
	}

	over := profileFindings(t, rules.ProfileRestricted, `
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile: {type: RuntimeDefault}
  containers:
  - name: app
    image: app:1
    securityContext:
      runAsNonRoot: false
      seccompProfile: {type: Unconfined}
      allowPrivilegeEscalation: false
      capabilities: {drop: ["ALL"]}
`)
	if !has(over, "PS015") || !has(over, "PS016") {
		t.Errorf("container override should fail restricted: %v", over)
	}
}

func TestUserNamespaceAndWindowsExemptions(t *testing.T) {
	// hostUsers: false relaxes runAsNonRoot, runAsUser and procMount.
	// It does not relax privileged.
	ns := profileFindings(t, rules.ProfileRestricted, `
apiVersion: v1
kind: Pod
metadata: {name: userns}
spec:
  hostUsers: false
  securityContext:
    runAsUser: 0
    seccompProfile: {type: RuntimeDefault}
  containers:
  - name: app
    image: app:1
    securityContext:
      procMount: Unmasked
      allowPrivilegeEscalation: false
      capabilities: {drop: ["ALL"]}
`)
	for _, id := range []string{"PS009", "PS016", "PS017"} {
		if has(ns, id) {
			t.Errorf("user namespace should relax %s: %v", id, ns)
		}
	}
	if !has(profileFindings(t, rules.ProfileBaseline, `
apiVersion: v1
kind: Pod
metadata: {name: userns}
spec:
  hostUsers: false
  containers:
  - name: app
    image: app:1
    securityContext: {privileged: true}
`), "PS003") {
		t.Error("user namespace must not relax privileged")
	}

	win := profileFindings(t, rules.ProfileRestricted, `
apiVersion: v1
kind: Pod
metadata: {name: win}
spec:
  os: {name: windows}
  containers:
  - name: app
    image: app:1
`)
	for _, id := range []string{"PS013", "PS014", "PS015"} {
		if has(win, id) {
			t.Errorf("windows pod should skip %s: %v", id, win)
		}
	}
	if !has(win, "PS016") {
		t.Errorf("windows pod still needs runAsNonRoot: %v", win)
	}
}

func TestProfileReplacesOverlappingBuiltins(t *testing.T) {
	doc := string(mustRead(t, "../../examples/insecure-deployment.yaml"))
	base := profileFindings(t, rules.ProfileBaseline, doc)
	if !has(base, "PS002") || !has(base, "PS003") {
		t.Fatalf("baseline: %v", base)
	}
	if has(base, "KG004") || has(base, "KG011") {
		t.Errorf("baseline should replace KG004 and KG011: %v", base)
	}
	if !has(base, "KG013") || !has(base, "KG003") {
		t.Errorf("baseline keeps non-root and seccomp-required built-ins: %v", base)
	}
	if has(base, "PS010") {
		t.Error("missing seccomp is not a baseline violation")
	}

	rest := profileFindings(t, rules.ProfileRestricted, doc)
	for _, id := range []string{"PS002", "PS003", "PS013", "PS014", "PS015", "PS016"} {
		if !has(rest, id) {
			t.Errorf("restricted missed %s: %v", id, rest)
		}
	}
	for _, id := range []string{"KG003", "KG004", "KG011", "KG013"} {
		if has(rest, id) {
			t.Errorf("restricted should replace %s: %v", id, rest)
		}
	}

	// Skipping the Pod Security rule brings the built-in one back.
	f, err := manifest.Parse([]byte(doc), "pod.yaml")
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.NewOptions("PS003")
	opts.Profile = rules.ProfileRestricted
	skipped := ids(rules.Validate(f.Objects, opts))
	if has(skipped, "PS003") || !has(skipped, "KG004") {
		t.Errorf("skip PS003 should restore KG004: %v", skipped)
	}

	plain := ids(rules.Validate(f.Objects, rules.NewOptions("")))
	if has(plain, "PS003") || !has(plain, "KG004") {
		t.Errorf("no profile keeps the built-in rules: %v", plain)
	}
}

func TestSecureExamplePassesRestricted(t *testing.T) {
	f := load(t, "../../examples/secure-deployment.yaml")
	opts := rules.NewOptions("")
	opts.Profile = rules.ProfileRestricted
	for _, fd := range rules.Validate(f.Objects, opts) {
		t.Errorf("secure example: %+v", fd)
	}
}

func TestProfileParse(t *testing.T) {
	for _, v := range []string{"", "none", "off", "NONE"} {
		if p, err := rules.ParseProfile(v); err != nil || p != "" {
			t.Errorf("%q: %q %v", v, p, err)
		}
	}
	if p, err := rules.ParseProfile("Restricted"); err != nil || p != rules.ProfileRestricted {
		t.Errorf("Restricted: %q %v", p, err)
	}
	if _, err := rules.ParseProfile("strict"); err == nil {
		t.Error("strict should be rejected")
	}
}

func joinMessages(t *testing.T, profile, doc string) string {
	t.Helper()
	f, err := manifest.Parse([]byte(doc), "pod.yaml")
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.NewOptions("")
	opts.Profile = profile
	var b strings.Builder
	for _, fd := range rules.Validate(f.Objects, opts) {
		b.WriteString(fd.Message)
		b.WriteByte('\n')
	}
	return b.String()
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
