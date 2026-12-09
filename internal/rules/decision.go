package rules

import "sort"

// Where a rule's decision is repeated.
const (
	// DecisionAdmission means export vap and export kyverno emit the same
	// check, and the e2e suite compares the two.
	DecisionAdmission = "admission"
	// DecisionPodSecurity means Pod Security Admission enforces it. check
	// --profile runs the same control.
	DecisionPodSecurity = "pod-security"
	// DecisionPreflight means the check needs the rest of the manifest set
	// or the cluster, so it stays in check, live or diff.
	DecisionPreflight = "preflight"
	// DecisionCustom means a user rule. export includes it when it compiles
	// to CEL and prints it when it does not.
	DecisionCustom = "custom"
)

// admissionRules are the built-in rules with a hand-written CEL equivalent.
// export.builtinPolicies must list exactly these IDs; a test keeps them aligned.
var admissionRules = map[string]bool{
	"KG001": true, "KG002": true, "KG003": true, "KG004": true,
	"KG005": true, "KG006": true, "KG007": true, "KG010": true,
	"KG011": true, "KG012": true, "KG013": true, "KG014": true,
	"KG019": true,
}

// Decision reports where r's decision is repeated.
func Decision(r *Rule) string {
	if r == nil {
		return DecisionPreflight
	}
	if r.Custom {
		return DecisionCustom
	}
	if r.Level != "" {
		return DecisionPodSecurity
	}
	if admissionRules[r.ID] {
		return DecisionAdmission
	}
	return DecisionPreflight
}

// AdmissionIDs lists the built-in rules that export to admission policies.
func AdmissionIDs() []string {
	ids := make([]string, 0, len(admissionRules))
	for id := range admissionRules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
