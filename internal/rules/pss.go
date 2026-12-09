package rules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/andronaft/k8s-guardian/internal/yamlx"
)

// Pod Security Standards levels. The checks follow Kubernetes 1.33 Pod
// Security Admission: the latest version of each control, including the
// user-namespace relaxation (hostUsers: false) that 1.33 enables by default.
const (
	ProfileBaseline   = "baseline"
	ProfileRestricted = "restricted"
)

// ParseProfile accepts baseline, restricted, none, off or empty.
func ParseProfile(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "none", "off":
		return "", nil
	case ProfileBaseline, ProfileRestricted:
		return strings.ToLower(strings.TrimSpace(v)), nil
	default:
		return "", fmt.Errorf("unknown profile %q (use baseline, restricted or none)", v)
	}
}

// Standards is every Pod Security control. A run uses standardsFor, which
// keeps only the controls the selected profile actually enforces.
var Standards = []*Rule{
	{ID: "PS001", Name: "pss-host-process", Level: ProfileBaseline, Severity: Error,
		Description: "Windows hostProcess pods are forbidden (Pod Security baseline).",
		Pod:         checkHostProcess},
	{ID: "PS002", Name: "pss-host-namespaces", Level: ProfileBaseline, Severity: Error,
		Description: "hostNetwork, hostPID and hostIPC must not be set (Pod Security baseline).",
		Pod:         checkHostNamespaces},
	{ID: "PS003", Name: "pss-privileged", Level: ProfileBaseline, Severity: Error,
		Description: "Privileged containers are forbidden (Pod Security baseline).",
		Pod:         checkPrivileged},
	{ID: "PS004", Name: "pss-capabilities", Level: ProfileBaseline, Severity: Error,
		Description: "Added capabilities must be from the default set; NET_RAW is forbidden (Pod Security baseline).",
		Pod:         checkCapabilitiesBaseline},
	{ID: "PS005", Name: "pss-host-path", Level: ProfileBaseline, Severity: Error,
		Description: "hostPath volumes are forbidden (Pod Security baseline).",
		Pod:         checkHostPath},
	{ID: "PS006", Name: "pss-host-port", Level: ProfileBaseline, Severity: Error,
		Description: "Host ports are forbidden (Pod Security baseline).",
		Pod:         checkHostPorts},
	{ID: "PS007", Name: "pss-apparmor", Level: ProfileBaseline, Severity: Error,
		Description: "AppArmor profiles must be runtime default or localhost (Pod Security baseline).",
		Pod:         checkAppArmor},
	{ID: "PS008", Name: "pss-selinux", Level: ProfileBaseline, Severity: Error,
		Description: "SELinux type must be a container type; user and role must be unset (Pod Security baseline).",
		Pod:         checkSELinux},
	{ID: "PS009", Name: "pss-proc-mount", Level: ProfileBaseline, Severity: Error,
		Description: "procMount must be Default, except in a user namespace (Pod Security baseline).",
		Pod:         checkProcMount},
	{ID: "PS010", Name: "pss-seccomp", Level: ProfileBaseline, Severity: Error,
		Description: "An explicit seccomp profile must be RuntimeDefault or Localhost (Pod Security baseline). Unset is allowed.",
		Pod:         checkSeccompBaseline},
	{ID: "PS011", Name: "pss-sysctls", Level: ProfileBaseline, Severity: Error,
		Description: "Only the safe sysctls are allowed (Pod Security baseline, Kubernetes 1.32+ list).",
		Pod:         checkSysctls},
	{ID: "PS012", Name: "pss-volume-types", Level: ProfileRestricted, Severity: Error,
		Description: "Volumes must be configMap, csi, downwardAPI, emptyDir, ephemeral, image, persistentVolumeClaim, projected or secret (Pod Security restricted).",
		Pod:         checkRestrictedVolumes},
	{ID: "PS013", Name: "pss-privilege-escalation", Level: ProfileRestricted, Severity: Error,
		Description: "allowPrivilegeEscalation must be false (Pod Security restricted).",
		Pod:         checkPrivilegeEscalation},
	{ID: "PS014", Name: "pss-capabilities-restricted", Level: ProfileRestricted, Severity: Error,
		Description: "Containers must drop ALL capabilities and may only add NET_BIND_SERVICE (Pod Security restricted).",
		Pod:         checkCapabilitiesRestricted},
	{ID: "PS015", Name: "pss-seccomp-restricted", Level: ProfileRestricted, Severity: Error,
		Description: "seccompProfile must be set to RuntimeDefault or Localhost (Pod Security restricted).",
		Pod:         checkSeccompRestricted},
	{ID: "PS016", Name: "pss-run-as-non-root", Level: ProfileRestricted, Severity: Error,
		Description: "runAsNonRoot must be true on the pod or every container (Pod Security restricted).",
		Pod:         checkRunAsNonRoot},
	{ID: "PS017", Name: "pss-run-as-user", Level: ProfileRestricted, Severity: Error,
		Description: "runAsUser must not be 0 (Pod Security restricted).",
		Pod:         checkRunAsUser},
}

// baselineOverridden are baseline controls that a stricter restricted
// control replaces, the way Pod Security Admission's OverrideCheckIDs does.
var baselineOverridden = map[string]bool{
	"PS004": true, // capabilities
	"PS005": true, // hostPath, covered by restricted volume types
	"PS010": true, // seccomp
}

// profileCovers maps a built-in rule to the Pod Security rule that reports
// the same control. The built-in rule still runs when that Pod Security
// rule is skipped or ignored.
var profileCovers = map[string]map[string]string{
	ProfileBaseline: {
		"KG004": "PS003",
		"KG011": "PS002",
		"KG012": "PS005",
		"KG019": "PS006",
	},
	ProfileRestricted: {
		"KG003": "PS016",
		"KG004": "PS003",
		"KG005": "PS013",
		"KG007": "PS014",
		"KG011": "PS002",
		"KG012": "PS012",
		"KG013": "PS015",
		"KG019": "PS006",
	},
}

// standardsFor returns the controls profile enforces, in catalog order.
func standardsFor(profile string) []*Rule {
	if profile != ProfileBaseline && profile != ProfileRestricted {
		return nil
	}
	var out []*Rule
	for _, r := range Standards {
		if r.Level == ProfileRestricted && profile != ProfileRestricted {
			continue
		}
		if profile == ProfileRestricted && baselineOverridden[r.ID] {
			continue
		}
		out = append(out, r)
	}
	return out
}

func standardByID(id string) *Rule {
	for _, r := range Standards {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// cover is the Pod Security rule that replaces built-in id under the
// selected profile, or nil.
func (o Options) cover(id string) *Rule {
	covers := profileCovers[o.Profile]
	if covers == nil {
		return nil
	}
	return standardByID(covers[id])
}

// ---- evaluation (Kubernetes 1.33 pod-security-admission) -------------------

type ctr struct {
	name string
	node *yaml.Node
}

func podContainers(t *Target) []ctr {
	var out []ctr
	for _, c := range t.Containers {
		out = append(out, ctr{c.Name, c.Node})
	}
	for _, n := range yamlx.Items(yamlx.Get(t.PodSpec, "ephemeralContainers")) {
		if n.Kind == yaml.MappingNode {
			out = append(out, ctr{yamlx.String(n, "name"), n})
		}
	}
	return out
}

func field(n *yaml.Node, keys ...string) *yaml.Node {
	v := yamlx.Path(n, keys...)
	if v == nil || v.Tag == "!!null" {
		return nil
	}
	return v
}

func windowsPod(pod *yaml.Node) bool {
	return strings.EqualFold(yamlx.String(pod, "os", "name"), "windows")
}

// userNamespace reports hostUsers: false. Kubernetes 1.33 relaxes a few
// controls for pods that run in a user namespace.
func userNamespace(pod *yaml.Node) bool {
	return yamlx.IsFalse(field(pod, "hostUsers"))
}

func securityContext(n *yaml.Node) *yaml.Node { return field(n, "securityContext") }

func quoted(list []string) string {
	parts := make([]string, len(list))
	for i, s := range list {
		parts[i] = strconv.Quote(s)
	}
	return strings.Join(parts, ", ")
}

func noun(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func seqStrings(n *yaml.Node) []string {
	var out []string
	for _, c := range yamlx.Items(n) {
		if c.Kind == yaml.ScalarNode && c.Tag != "!!null" {
			out = append(out, c.Value)
		}
	}
	return out
}

func mappingKeys(m *yaml.Node) []string {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	var keys []string
	for i := 0; i+1 < len(m.Content); i += 2 {
		keys = append(keys, m.Content[i].Value)
	}
	return keys
}

func scalarInt(n *yaml.Node) (int64, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return 0, false
	}
	i, err := strconv.ParseInt(strings.TrimSpace(n.Value), 10, 64)
	return i, err == nil
}

func podAnnotations(t *Target) map[string]string {
	var meta *yaml.Node
	switch t.Obj.Kind() {
	case "Pod":
		meta = yamlx.Get(t.Obj.Root, "metadata")
	case "CronJob":
		meta = yamlx.Path(t.Obj.Root, "spec", "jobTemplate", "spec", "template", "metadata")
	default:
		meta = yamlx.Path(t.Obj.Root, "spec", "template", "metadata")
	}
	ann := field(meta, "annotations")
	if ann == nil || ann.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]string{}
	for i := 0; i+1 < len(ann.Content); i += 2 {
		if ann.Content[i+1].Kind == yaml.ScalarNode {
			out[ann.Content[i].Value] = ann.Content[i+1].Value
		}
	}
	return out
}

func checkHostProcess(t *Target) string {
	var who []string
	if yamlx.IsTrue(field(securityContext(t.PodSpec), "windowsOptions", "hostProcess")) {
		who = append(who, "pod")
	}
	var containers []string
	for _, c := range podContainers(t) {
		if yamlx.IsTrue(field(securityContext(c.node), "windowsOptions", "hostProcess")) {
			containers = append(containers, c.name)
		}
	}
	if len(containers) > 0 {
		who = append(who, fmt.Sprintf("%s %s", noun(len(containers), "container", "containers"), quoted(containers)))
	}
	if len(who) == 0 {
		return ""
	}
	return "hostProcess: " + strings.Join(who, " and ") + " must not set securityContext.windowsOptions.hostProcess=true"
}

func checkHostNamespaces(t *Target) string {
	var on []string
	for _, key := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if yamlx.IsTrue(field(t.PodSpec, key)) {
			on = append(on, key)
		}
	}
	if len(on) == 0 {
		return ""
	}
	return "host namespaces: " + strings.Join(on, ", ") + " must not be true"
}

func checkPrivileged(t *Target) string {
	var names []string
	for _, c := range podContainers(t) {
		if yamlx.IsTrue(field(securityContext(c.node), "privileged")) {
			names = append(names, c.name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("privileged: %s %s must not set securityContext.privileged=true",
		noun(len(names), "container", "containers"), quoted(names))
}

// Baseline capability allowlist from pod-security-admission 1.33.
// NET_RAW is deliberately absent.
var baselineCapabilities = map[string]bool{
	"AUDIT_WRITE": true, "CHOWN": true, "DAC_OVERRIDE": true, "FOWNER": true,
	"FSETID": true, "KILL": true, "MKNOD": true, "NET_BIND_SERVICE": true,
	"SETFCAP": true, "SETGID": true, "SETPCAP": true, "SETUID": true, "SYS_CHROOT": true,
}

func checkCapabilitiesBaseline(t *Target) string {
	var names []string
	bad := map[string]bool{}
	for _, c := range podContainers(t) {
		var extra []string
		for _, cap := range seqStrings(field(securityContext(c.node), "capabilities", "add")) {
			if !baselineCapabilities[cap] {
				extra = append(extra, cap)
				bad[cap] = true
			}
		}
		if len(extra) > 0 {
			names = append(names, c.name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	caps := make([]string, 0, len(bad))
	for c := range bad {
		caps = append(caps, c)
	}
	sort.Strings(caps)
	return fmt.Sprintf("non-default capabilities: %s %s must not include %s in securityContext.capabilities.add",
		noun(len(names), "container", "containers"), quoted(names), quoted(caps))
}

func checkHostPath(t *Target) string {
	var names []string
	for _, vol := range yamlx.Items(yamlx.Get(t.PodSpec, "volumes")) {
		if field(vol, "hostPath") != nil {
			names = append(names, yamlx.String(vol, "name"))
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("hostPath volumes: %s %s must not use hostPath",
		noun(len(names), "volume", "volumes"), quoted(names))
}

func checkHostPorts(t *Target) string {
	var names []string
	for _, c := range podContainers(t) {
		for _, p := range yamlx.Items(yamlx.Get(c.node, "ports")) {
			if n, ok := scalarInt(field(p, "hostPort")); ok && n > 0 {
				names = append(names, c.name)
				break
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("hostPort: %s %s must not set ports.hostPort",
		noun(len(names), "container", "containers"), quoted(names))
}

const apparmorAnnotationPrefix = "container.apparmor.security.beta.kubernetes.io/"

func allowedAppArmorType(typ string) bool {
	return typ == "RuntimeDefault" || typ == "Localhost"
}

func allowedAppArmorAnnotation(v string) bool {
	return v == "" || v == "runtime/default" || strings.HasPrefix(v, "localhost/")
}

func checkAppArmor(t *Target) string {
	var who []string
	bad := map[string]bool{}
	if p := field(securityContext(t.PodSpec), "appArmorProfile"); p != nil {
		typ := yamlx.String(p, "type")
		if !allowedAppArmorType(typ) {
			who = append(who, "pod")
			bad[typ] = true
		}
	}
	var containers []string
	for _, c := range podContainers(t) {
		if p := field(securityContext(c.node), "appArmorProfile"); p != nil {
			typ := yamlx.String(p, "type")
			if !allowedAppArmorType(typ) {
				containers = append(containers, c.name)
				bad[typ] = true
			}
		}
	}
	if len(containers) > 0 {
		who = append(who, fmt.Sprintf("%s %s", noun(len(containers), "container", "containers"), quoted(containers)))
	}
	var anns []string
	for k, v := range podAnnotations(t) {
		if strings.HasPrefix(k, apparmorAnnotationPrefix) && !allowedAppArmorAnnotation(v) {
			anns = append(anns, fmt.Sprintf("%s=%s", k, strconv.Quote(v)))
		}
	}
	sort.Strings(anns)
	if len(anns) > 0 {
		who = append(who, noun(len(anns), "annotation", "annotations"))
		for _, a := range anns {
			bad[a] = true
		}
	}
	if len(who) == 0 {
		return ""
	}
	values := make([]string, 0, len(bad))
	for v := range bad {
		values = append(values, v)
	}
	sort.Strings(values)
	return fmt.Sprintf("forbidden AppArmor profile: %s must not set AppArmor to %s",
		strings.Join(who, " and "), quoted(values))
}

var selinuxTypes = map[string]bool{
	"": true, "container_t": true, "container_init_t": true,
	"container_kvm_t": true, "container_engine_t": true,
}

func checkSELinux(t *Target) string {
	var who []string
	badTypes := map[string]bool{}
	setUser, setRole := false, false
	consider := func(sc *yaml.Node) bool {
		opts := field(sc, "seLinuxOptions")
		if opts == nil {
			return true
		}
		ok := true
		typ := yamlx.String(opts, "type")
		if !selinuxTypes[typ] {
			ok = false
			badTypes[typ] = true
		}
		if yamlx.String(opts, "user") != "" {
			ok = false
			setUser = true
		}
		if yamlx.String(opts, "role") != "" {
			ok = false
			setRole = true
		}
		return ok
	}
	if !consider(securityContext(t.PodSpec)) {
		who = append(who, "pod")
	}
	var containers []string
	for _, c := range podContainers(t) {
		if !consider(securityContext(c.node)) {
			containers = append(containers, c.name)
		}
	}
	if len(containers) > 0 {
		who = append(who, fmt.Sprintf("%s %s", noun(len(containers), "container", "containers"), quoted(containers)))
	}
	if len(who) == 0 {
		return ""
	}
	var detail []string
	if len(badTypes) > 0 {
		types := make([]string, 0, len(badTypes))
		for typ := range badTypes {
			types = append(types, typ)
		}
		sort.Strings(types)
		detail = append(detail, fmt.Sprintf("%s %s", noun(len(types), "type", "types"), quoted(types)))
	}
	if setUser {
		detail = append(detail, "user may not be set")
	}
	if setRole {
		detail = append(detail, "role may not be set")
	}
	return fmt.Sprintf("seLinuxOptions: %s set forbidden securityContext.seLinuxOptions: %s",
		strings.Join(who, " and "), strings.Join(detail, "; "))
}

func checkProcMount(t *Target) string {
	if userNamespace(t.PodSpec) {
		return ""
	}
	var names []string
	bad := map[string]bool{}
	for _, c := range podContainers(t) {
		n := field(securityContext(c.node), "procMount")
		if n == nil || n.Kind != yaml.ScalarNode {
			continue
		}
		if n.Value != "Default" {
			names = append(names, c.name)
			bad[n.Value] = true
		}
	}
	if len(names) == 0 {
		return ""
	}
	vals := make([]string, 0, len(bad))
	for v := range bad {
		vals = append(vals, v)
	}
	sort.Strings(vals)
	return fmt.Sprintf("procMount: %s %s must not set securityContext.procMount to %s",
		noun(len(names), "container", "containers"), quoted(names), quoted(vals))
}

func seccompOf(sc *yaml.Node) (typ string, set bool) {
	p := field(sc, "seccompProfile")
	if p == nil {
		return "", false
	}
	return yamlx.String(p, "type"), true
}

func validSeccomp(typ string) bool {
	return typ == "RuntimeDefault" || typ == "Localhost"
}

func checkSeccompBaseline(t *Target) string {
	var who []string
	bad := map[string]bool{}
	if typ, set := seccompOf(securityContext(t.PodSpec)); set && !validSeccomp(typ) {
		who = append(who, "pod")
		bad[typ] = true
	}
	var containers []string
	for _, c := range podContainers(t) {
		if typ, set := seccompOf(securityContext(c.node)); set && !validSeccomp(typ) {
			containers = append(containers, c.name)
			bad[typ] = true
		}
	}
	if len(containers) > 0 {
		who = append(who, fmt.Sprintf("%s %s", noun(len(containers), "container", "containers"), quoted(containers)))
	}
	if len(who) == 0 {
		return ""
	}
	vals := make([]string, 0, len(bad))
	for v := range bad {
		vals = append(vals, v)
	}
	sort.Strings(vals)
	return fmt.Sprintf("seccompProfile: %s must not set securityContext.seccompProfile.type to %s",
		strings.Join(who, " and "), quoted(vals))
}

// Safe sysctls as of the Kubernetes 1.32 Pod Security check, which 1.33 keeps.
var safeSysctls = map[string]bool{
	"kernel.shm_rmid_forced":              true,
	"net.ipv4.ip_local_port_range":        true,
	"net.ipv4.tcp_syncookies":             true,
	"net.ipv4.ping_group_range":           true,
	"net.ipv4.ip_unprivileged_port_start": true,
	"net.ipv4.ip_local_reserved_ports":    true,
	"net.ipv4.tcp_keepalive_time":         true,
	"net.ipv4.tcp_fin_timeout":            true,
	"net.ipv4.tcp_keepalive_intvl":        true,
	"net.ipv4.tcp_keepalive_probes":       true,
	"net.ipv4.tcp_rmem":                   true,
	"net.ipv4.tcp_wmem":                   true,
}

func checkSysctls(t *Target) string {
	var bad []string
	for _, s := range yamlx.Items(field(securityContext(t.PodSpec), "sysctls")) {
		name := yamlx.String(s, "name")
		if name != "" && !safeSysctls[name] {
			bad = append(bad, name)
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return "forbidden sysctls: " + strings.Join(bad, ", ")
}

var restrictedVolumeKeys = map[string]bool{
	"configMap": true, "csi": true, "downwardAPI": true, "emptyDir": true,
	"ephemeral": true, "image": true, "persistentVolumeClaim": true,
	"projected": true, "secret": true,
}

func checkRestrictedVolumes(t *Target) string {
	var names, types []string
	seen := map[string]bool{}
	for _, vol := range yamlx.Items(yamlx.Get(t.PodSpec, "volumes")) {
		found, bad := false, ""
		for _, key := range mappingKeys(vol) {
			if key == "name" {
				continue
			}
			found = true
			if !restrictedVolumeKeys[key] {
				bad = key
				break
			}
		}
		if !found {
			bad = "unknown"
		}
		if bad == "" {
			continue
		}
		names = append(names, yamlx.String(vol, "name"))
		if !seen[bad] {
			seen[bad] = true
			types = append(types, bad)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(types)
	return fmt.Sprintf("restricted volume types: %s %s %s %s %s",
		noun(len(names), "volume", "volumes"), quoted(names),
		noun(len(names), "uses", "use"),
		noun(len(types), "restricted volume type", "restricted volume types"),
		quoted(types))
}

func checkPrivilegeEscalation(t *Target) string {
	if windowsPod(t.PodSpec) {
		return ""
	}
	var names []string
	for _, c := range podContainers(t) {
		n := field(securityContext(c.node), "allowPrivilegeEscalation")
		if !yamlx.IsFalse(n) {
			names = append(names, c.name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("allowPrivilegeEscalation != false: %s %s must set securityContext.allowPrivilegeEscalation=false",
		noun(len(names), "container", "containers"), quoted(names))
}

func checkCapabilitiesRestricted(t *Target) string {
	if windowsPod(t.PodSpec) {
		return ""
	}
	var missing, adding []string
	forbidden := map[string]bool{}
	for _, c := range podContainers(t) {
		sc := securityContext(c.node)
		dropped := false
		for _, d := range seqStrings(field(sc, "capabilities", "drop")) {
			if d == "ALL" {
				dropped = true
				break
			}
		}
		if !dropped {
			missing = append(missing, c.name)
		}
		var extra []string
		for _, a := range seqStrings(field(sc, "capabilities", "add")) {
			if a != "NET_BIND_SERVICE" {
				extra = append(extra, a)
				forbidden[a] = true
			}
		}
		if len(extra) > 0 {
			adding = append(adding, c.name)
		}
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, fmt.Sprintf("%s %s must set securityContext.capabilities.drop=[\"ALL\"]",
			noun(len(missing), "container", "containers"), quoted(missing)))
	}
	if len(adding) > 0 {
		caps := make([]string, 0, len(forbidden))
		for c := range forbidden {
			caps = append(caps, c)
		}
		sort.Strings(caps)
		parts = append(parts, fmt.Sprintf("%s %s must not include %s in securityContext.capabilities.add",
			noun(len(adding), "container", "containers"), quoted(adding), quoted(caps)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "unrestricted capabilities: " + strings.Join(parts, "; ")
}

func checkSeccompRestricted(t *Target) string {
	if windowsPod(t.PodSpec) {
		return ""
	}
	var who []string
	bad := map[string]bool{}
	podSet := false
	if typ, set := seccompOf(securityContext(t.PodSpec)); set {
		if validSeccomp(typ) {
			podSet = true
		} else {
			who = append(who, "pod")
			bad[typ] = true
		}
	}
	var explicit, implicit []string
	for _, c := range podContainers(t) {
		typ, set := seccompOf(securityContext(c.node))
		switch {
		case set && !validSeccomp(typ):
			explicit = append(explicit, c.name)
			bad[typ] = true
		case !set && !podSet:
			implicit = append(implicit, c.name)
		}
	}
	if len(explicit) > 0 {
		who = append(who, fmt.Sprintf("%s %s", noun(len(explicit), "container", "containers"), quoted(explicit)))
	}
	if len(who) > 0 {
		vals := make([]string, 0, len(bad))
		for v := range bad {
			vals = append(vals, v)
		}
		sort.Strings(vals)
		return fmt.Sprintf("seccompProfile: %s must not set securityContext.seccompProfile.type to %s",
			strings.Join(who, " and "), quoted(vals))
	}
	if len(implicit) > 0 {
		return fmt.Sprintf("seccompProfile: pod or %s %s must set securityContext.seccompProfile.type to \"RuntimeDefault\" or \"Localhost\"",
			noun(len(implicit), "container", "containers"), quoted(implicit))
	}
	return ""
}

func checkRunAsNonRoot(t *Target) string {
	if userNamespace(t.PodSpec) {
		return ""
	}
	var who []string
	podSet := false
	if v, set := boolField(securityContext(t.PodSpec), "runAsNonRoot"); set {
		if !v {
			who = append(who, "pod")
		} else {
			podSet = true
		}
	}
	var explicit, implicit []string
	for _, c := range podContainers(t) {
		v, set := boolField(securityContext(c.node), "runAsNonRoot")
		switch {
		case set && !v:
			explicit = append(explicit, c.name)
		case !set && !podSet:
			implicit = append(implicit, c.name)
		}
	}
	if len(explicit) > 0 {
		who = append(who, fmt.Sprintf("%s %s", noun(len(explicit), "container", "containers"), quoted(explicit)))
	}
	if len(who) > 0 {
		return "runAsNonRoot != true: " + strings.Join(who, " and ") + " must not set securityContext.runAsNonRoot=false"
	}
	if len(implicit) > 0 {
		return fmt.Sprintf("runAsNonRoot != true: pod or %s %s must set securityContext.runAsNonRoot=true",
			noun(len(implicit), "container", "containers"), quoted(implicit))
	}
	return ""
}

func boolField(n *yaml.Node, key string) (val, set bool) {
	f := field(n, key)
	if f == nil {
		return false, false
	}
	if yamlx.IsTrue(f) {
		return true, true
	}
	if yamlx.IsFalse(f) {
		return false, true
	}
	return false, false
}

func checkRunAsUser(t *Target) string {
	if userNamespace(t.PodSpec) {
		return ""
	}
	var who []string
	if n, ok := scalarInt(field(securityContext(t.PodSpec), "runAsUser")); ok && n == 0 {
		who = append(who, "pod")
	}
	var containers []string
	for _, c := range podContainers(t) {
		if n, ok := scalarInt(field(securityContext(c.node), "runAsUser")); ok && n == 0 {
			containers = append(containers, c.name)
		}
	}
	if len(containers) > 0 {
		who = append(who, fmt.Sprintf("%s %s", noun(len(containers), "container", "containers"), quoted(containers)))
	}
	if len(who) == 0 {
		return ""
	}
	return "runAsUser=0: " + strings.Join(who, " and ") + " must not set runAsUser=0"
}
