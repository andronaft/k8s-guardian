# Live cluster checks: `--live`

The YAML is valid, but will it actually run in `prod`?

```bash
k8s-guardian check -f deploy.yaml --live            # uses your current kubectl context
kubectl guard -f deploy.yaml --live -n prod
```

```text
examples/costly-app.yaml  Deployment/orders-api
  ✖ error   LV005  container "api": requests.cpu 4 exceeds LimitRange "shop-limits" max 2
  ✖ error   LV003  pod requests 4 CPU but the largest matching node (node-a) has 3920m allocatable: pods will stay Pending
  ✖ error   LV004  needs requests.cpu=15 more (4 replica(s)) but ResourceQuota "shop-compute" in namespace "shop"
                   only has 9 left (hard 12, used 3): pods will be rejected
```

| ID | Check |
|----|-------|
| LV001 | apiVersion served by the cluster (CRD installed? API removed in this version?) |
| LV002 | Namespace exists, or is created by the same manifest set |
| LV003 | Some node the pod can be scheduled on can fit its requests (and has them free: a warning otherwise). Like the scheduler, it skips cordoned nodes, nodes that don't match `nodeSelector` or required node affinity, and nodes with a `NoSchedule`/`NoExecute` taint the pod doesn't tolerate, and the message names which nodes were excluded and why. Required pod anti-affinity and `DoNotSchedule` topology spread must leave a node for every replica |
| LV004 | Enough ResourceQuota is left for the *delta* against what is already running, and quota-mandated requests/limits are set (LimitRange defaults are taken into account). An HPA in the manifest set decides the replica count: it scales to `minReplicas` right away |
| LV005 | Requests/limits within LimitRange min/max |
| LV006 | Referenced ConfigMaps, Secrets, ServiceAccounts, PVCs and PriorityClasses exist in the cluster or in the manifest set |
| LV007 | StorageClass exists, or the cluster has a default one |

Everything is read-only (`kubectl get`). Checks that RBAC doesn't allow are skipped with a note. Every `kubectl` call has a 30 s timeout (`K8S_GUARDIAN_KUBECTL_TIMEOUT` changes it), so an unreachable cluster fails fast instead of hanging.

```text
✖ error   LV003  pod requests 8 CPU but the largest matching node (node-a) has 3920m allocatable;
                 nodes with enough room are excluded (taint dedicated=gpu:NoSchedule: gpu-1): pods will stay Pending
```

A pod's requests are counted like the scheduler and ResourceQuota count them: the containers plus native sidecars (init containers with `restartPolicy: Always`, which keep running), or an init container plus the sidecars started before it, if that is more.

DaemonSet pods tolerate cordoned and not-ready nodes, as the DaemonSet controller adds those tolerations. Pods with `nodeName` bypass the scheduler, so for them only `NoExecute` taints count. A DaemonSet that no node accepts is a warning ("runs no pods"), because it creates no pods rather than Pending ones.

When a pod fits a node's allocatable resources but no candidate node has that much **free** after the requests of the pods already running on it, LV003 reports a **warning**: the pods stay Pending until capacity is freed, or the cluster autoscaler adds a node. This reads the pods of all namespaces (`kubectl get pods -A`, read-only); without that permission the check is skipped with a note. Updates of existing StatefulSets and DaemonSets are not checked, because they replace each pod in place.

### Replicas that can't be spread

```text
✖ error   LV003  3 replicas with required pod anti-affinity on kubernetes.io/hostname but only 2 nodes can take the pod:
                 1 pod will stay Pending
```

LV003 compares the replica count (an HPA's `minReplicas` included) with what the workload's own constraints allow:

* **Required pod anti-affinity** that selects the workload's own pods allows one replica per value of `topologyKey`. More replicas are an error with `kubernetes.io/hostname` and a warning with other keys. Nodes without the label are not limited by it, as in the scheduler.
* **`topologySpreadConstraints` with `DoNotSchedule`** need nodes that carry the topology label; if there are none, that is an error. They limit the replicas to `maxSkew` per domain when one domain has to stay empty, which is a warning. That happens when there are fewer domains than `minDomains`, or when the scheduler counts a domain the pod can't run in. The usual case is a tainted control-plane node: `nodeTaintsPolicy: Honor` leaves it out.

DaemonSets, Jobs and CronJobs are not checked for this. A `namespaceSelector` with labels is not evaluated and is reported in a note.

**Limits.** The capacity check is about one pod: it doesn't add up the requests of all replicas. Preferred affinity, pod affinity, and anti-affinity against other workloads are not modelled. "Fits" means "a node the pod may be scheduled on has room for it", not "the scheduler will place every replica now". Fields it can't evaluate (a toleration or affinity operator it doesn't know, `matchFields` other than `metadata.name`) count as matching and are reported in a note, so a node is never excluded by mistake.
