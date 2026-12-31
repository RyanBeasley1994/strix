---
name: cloud-k8s-review
description: Cloud and Kubernetes security review playbook — IAM/permissions, secrets, network rules and exposed dashboards across AWS/Azure/GCP accounts and Kubernetes clusters, using Prowler, kube-bench, kube-hunter and Trivy; requires the client's own read-only/audit credentials or kubeconfig supplied out-of-band
---

# Cloud & Kubernetes Security Review

Use this skill for a **cloud and/or Kubernetes security review**: permissions
(least privilege), secrets handling, network rules, and management dashboards or
APIs exposed to the internet. This is a configuration/posture review driven by
real audit tools, not a web-app exploitation pass.

Pair this with the provider-specific skills already in the catalog — `aws`,
`azure`, `gcp`, `kubernetes` (category `cloud`) — load the one(s) matching the
target for the deeper per-provider attack/misconfiguration detail.

## Credentials — required, supplied out-of-band

A cloud account review needs the **client's own read-only / audit-role
credentials**, and a cluster review needs an **exposed API endpoint or a
kubeconfig**. Strix does not obtain these for you. They are supplied out-of-band
through the environment the scan runs in — the same mechanism any authenticated
scan uses: environment variables (e.g. `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`
/ `AWS_SESSION_TOKEN`, `AZURE_*`, `GOOGLE_APPLICATION_CREDENTIALS`) or a mounted
config file (`~/.aws/credentials`, `~/.kube/config`).

First, check what you were actually given, and **say so honestly** if nothing is
present rather than guessing or reporting a clean result you cannot stand behind:

```bash
aws sts get-caller-identity 2>/dev/null && echo "AWS creds present"
az account show 2>/dev/null && echo "Azure creds present"
gcloud auth list 2>/dev/null && echo "GCP creds present"
kubectl config current-context 2>/dev/null && echo "kubeconfig present"
```

If none are present, report that the review could not run because audit
credentials were not supplied, and state exactly what the client needs to provide
(a read-only audit role / a kubeconfig). Do not fabricate findings.

Use **read-only** credentials. This is an audit, not an intrusion — do not create,
modify or delete cloud resources.

## 1. Cloud account posture — Prowler

`Prowler` runs hundreds of CIS/least-privilege/exposure checks across AWS, Azure
and GCP. Install with pipx if absent (it is a Python tool):

```bash
pipx install prowler 2>/dev/null || pip install prowler

# AWS (read-only). JSON output so findings can be parsed into reports.
prowler aws --output-formats json-ocsf --output-directory ./prowler-out

# Azure / GCP equivalents when those creds are the ones supplied:
prowler azure --output-formats json-ocsf --output-directory ./prowler-out
prowler gcp   --output-formats json-ocsf --output-directory ./prowler-out
```

Prioritise, from Prowler's output: over-permissive IAM (wildcards, `*:*`,
`AdministratorAccess` on humans/service accounts), public storage buckets, secrets
in environment/user-data, security groups open to `0.0.0.0/0` on sensitive ports,
and management consoles/APIs reachable from the internet. Report each with the
resource ARN/id and the least-privilege fix.

## 2. Kubernetes — kube-bench, kube-hunter, Trivy

```bash
# CIS benchmark of the cluster/node config (run against the cluster you have access to).
kube-bench --json 2>/dev/null | tee kube-bench.json

# Remote/affected-surface enumeration. --remote for an exposed API endpoint.
kube-hunter --report json --remote <API_ENDPOINT> 2>/dev/null | tee kube-hunter.json

# Misconfiguration + exposed-secret scan of the cluster and its manifests/images.
trivy k8s --report summary cluster 2>/dev/null | tee trivy-k8s.txt
```

Prioritise: RBAC that grants `cluster-admin` broadly or `*` verbs/resources;
Secrets stored unencrypted or exposed via env/ConfigMaps; absent NetworkPolicies
(flat pod-to-pod networking); the Kubernetes Dashboard, kubelet read-only port
(10255), etcd (2379), or any management UI exposed to the internet; and
privileged / hostPath / hostNetwork pods. The `kubernetes` cloud skill has the
full attack-surface detail — load it.

## 3. IaC / container misconfig — Trivy (if source available)

If the client also handed over infrastructure-as-code or container images (this
overlaps with a white-box review), scan them for misconfig and secrets:

```bash
trivy config --severity HIGH,CRITICAL .
trivy fs --scanners secret,misconfig .
```

## Reporting

Report findings grouped by theme (IAM/permissions, secrets, network rules,
exposed dashboards) with the exact resource identifier and the concrete
least-privilege / network-restriction / enable-encryption fix. Where a check
could not run because a credential or endpoint was missing, state that plainly as
a coverage gap — never present an unaudited area as clean.
