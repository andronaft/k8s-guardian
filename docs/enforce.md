# Enforcing rules in the cluster: `export`

Use the same rules in CI and at admission time.

```bash
k8s-guardian export vap > guardrails.yaml          # built-in + .k8s-guardian/rules
k8s-guardian export vap --builtin KG001,KG010 --rules policies/ --action Warn
kubectl apply -f guardrails.yaml

k8s-guardian export kyverno > kyverno-policies.yaml   # if you already run Kyverno (>= 1.11, CEL)
```

## ValidatingAdmissionPolicy

`export vap` generates native **ValidatingAdmissionPolicies** (Kubernetes ≥ 1.30, CEL). The API server then enforces your guardrails, so no Kyverno, OPA or webhook needs to run.

* Severities map to actions: `error` becomes Deny, `warning` becomes Warn, `info` becomes Audit.
* `kube-system` is excluded by default.

```text
$ kubectl apply -f deploy.yaml
The deployments "api" is invalid: ValidatingAdmissionPolicy 'k8s-guardian-org001-require-contact-email' denied request:
ORG001 require-contact-email: add metadata.annotations['example.com/contact'] with a valid email
```

CI and the cluster make **the same decision**. An e2e suite starts a real kube-apiserver, applies the exported policies and compares each admission decision with the CLI engine. It covers Pods, Deployments and CronJobs, and every custom-rule operator (see [`test/e2e`](../test/e2e)).

## Kyverno

`error` becomes Enforce, and everything else becomes Audit (policy reports). An e2e test runs the exported ClusterPolicies with the real Kyverno CLI and checks that it reports **exactly** the same rules as the CLI engine.

## Where the same decision is made

`k8s-guardian rules` prints a `where` column, and `rules --format json` an `enforce` field, so a finding's fate is not a surprise:

| `where` | What repeats the decision |
|---------|---------------------------|
| `admission` | `export vap` and `export kyverno`. An e2e suite compares those policies with the CLI. |
| `pod-security` | Pod Security Admission, once the namespace is labeled. `check --profile baseline\|restricted` runs the same controls first. These are not exported: the API server already has them. |
| `preflight` | `check`, `--live` or `diff` only. The rule needs other objects in the manifest set, or the cluster. |
| `custom` | Your rules. `export` includes a rule when it compiles to CEL and names it when it does not. |

## What can be exported

* **Built-in rules:** KG001–KG007, KG010–KG014 and KG019. The others need the whole manifest set or the cluster (Service wiring, HPAs, PodDisruptionBudgets, RBAC), or are heuristics (probes, literal secrets, removed APIs are checked by the API server itself).
* **Custom rules** are exported too, including the paths from `rules:` in the [config file](configuration.md). Resource-scoped custom rules need `match.kinds` to be exported.
* **Rules that need other resources or the cluster stay in `check`.** These include Service/workload wiring, HPA-aware replica counts, RBAC and quotas.
* **Argo Rollouts are not part of the exported policies.**
