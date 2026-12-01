# OKE experiment cluster (`terraform/oke`)

Self-contained Terraform root module for the fixed-size benchmark cluster on
Oracle Cloud Infrastructure (OCI). It is independent of the GKE code under
`terraform/infra`, `terraform/foundation`, etc.

What it creates:

| Piece | Setting |
| --- | --- |
| OKE cluster | `BASIC_CLUSTER` (hard-coded, guarded by a postcondition), no add-ons, no virtual nodes |
| Pod networking | `FLANNEL_OVERLAY`. Calico is installed afterwards, outside Terraform, in policy-only mode |
| Node pool | exactly 3 nodes (validated), `VM.Standard.E4.Flex`, 2 OCPU / 16 GB, no autoscaling, spread over availability domains (fault domains in single-AD regions) |
| Worker image | newest Oracle Linux 8 x86_64 OKE image for the chosen Kubernetes version, or `node_image_id` |
| Network | one VCN; API endpoint subnet (private by default), private worker subnet (NAT + service gateway), public LB subnet, public benchmark-VM subnet; NSGs with Oracle's flannel example rules |
| Benchmark VM | `VM.Standard.E4.Flex`, 2 OCPU / 8 GB, Oracle Linux 8, same VCN; cloud-init installs kubectl (cluster version), git, jq, Python 3.11 + pip, OCI CLI |

## Prerequisites

- Terraform >= 1.5 and the OCI CLI on your workstation, with a working
  `~/.oci/config` profile (`oci setup config`). The provider reads that file;
  no credentials go into Terraform variables.
- IAM permissions in the target compartment to manage `cluster-family`,
  `virtual-network-family` and `instance-family`. Only if you set
  `create_instance_principal_policy = true`: permission to manage dynamic
  groups and policies in the tenancy.
- Service limits in the region for 8 OCPUs / 56 GB of the chosen flexible
  shape (3 workers + benchmark VM), one OKE cluster, one NAT gateway.
- An SSH key pair and your public IP as a CIDR (`ssh_allowed_cidr`).
- A Kubernetes version that OKE offers in the region:
  `oci ce cluster-options get --cluster-option-id all --query 'data."kubernetes-versions"'`

## Apply

Run from the repository root.

```bash
cp terraform/oke/terraform.tfvars.example terraform/oke/terraform.tfvars
# edit terraform/oke/terraform.tfvars (never commit it)

terraform -chdir=terraform/oke init
terraform -chdir=terraform/oke plan -out=oke.tfplan
terraform -chdir=terraform/oke apply oke.tfplan
```

Cluster and node pool creation takes roughly 10 to 20 minutes.

After the first apply, copy the `node_image_id` output into `terraform.tfvars`
so that a later rebuild uses the same worker image.

## Record the infrastructure for a run

```bash
terraform -chdir=terraform/oke output -json msef_infra > infra.json
terraform version -json > terraform-version.json   # provider version; the lock file is git-ignored
```

`msef_infra` holds cluster OCID and type, Kubernetes version, CNI, node pool
OCID, shape, OCPUs, memory, node count, worker image OCID and name, VCN and
subnet OCIDs, benchmark VM IPs and the region. It contains no secrets.

## Kubeconfig on the benchmark VM

The VM always uses the private API endpoint, whatever `api_endpoint_public` is.

```bash
ssh opc@"$(terraform -chdir=terraform/oke output -raw bench_vm_public_ip)"

# on the VM
cloud-init status --wait            # first boot only
cat /var/lib/msef/tool-versions.txt
msef-kubeconfig                     # writes ~/.kube/config and runs kubectl get nodes
```

`msef-kubeconfig` is a small wrapper installed by cloud-init around:

```bash
oci ce cluster create-kubeconfig --cluster-id <cluster_id> --region <region> \
  --file ~/.kube/config --token-version 2.0.0 --kube-endpoint PRIVATE_ENDPOINT
```

It needs OCI CLI authentication on the VM. Two ways:

1. `create_instance_principal_policy = true`. Terraform creates a dynamic
   group matching only this VM and a policy
   `Allow dynamic-group ... to manage clusters in compartment id ...`.
   Nothing to copy; the wrapper sets `OCI_CLI_AUTH=instance_principal` in the
   kubeconfig. `manage` is what gives the VM cluster-admin; note that it also
   lets the VM modify or delete clusters in that compartment, so use a
   dedicated compartment. Allow a minute or two for the policy to take effect.
2. Default (`false`). Give the VM a user credential yourself: run
   `oci setup config` on the VM and upload the generated API public key to
   your OCI user, then run `msef-kubeconfig`. Remove the key when the
   experiments are done. A kubeconfig generated elsewhere and copied over does
   not avoid this, because OKE kubeconfigs call `oci ce cluster generate-token`
   on every request.

From a workstation (only when `api_endpoint_public = true` and your CIDR is in
`api_allowed_cidrs`), use `--kube-endpoint PUBLIC_ENDPOINT` instead.

Next step, not done by Terraform: install Calico in policy-only mode for
NetworkPolicy enforcement with `scripts/install-calico-oke.sh`, before any
workload is deployed.

Oracle's guide ("Installing Calico and setting up network policies") states
that Kubernetes Engine does not support the Calico policy engine alongside the
flannel CNI plugin; its supported paths are replacing flannel with Calico or
VCN-native pod networking. The script's combination (Calico CNI plugin with
host-local IPAM for policy, flannel for inter-node routes) is therefore
unsupported by Oracle. It was checked on the 2026-11-30 cluster (v1.34.10,
Calico v3.28.2): cross-node traffic, DNS and egress work and a deny-all ingress
policy blocks traffic. Report it as such.

Worker nodes run CRI-O with two unqualified search registries
(`container-registry.oracle.com`, `docker.io`), so image names without a
registry (`nginx:1.27.4`, `curlimages/curl`, `staocube/...`) fail with
`ImageInspectError ... short name mode is enforcing` unless the name has an
alias in `/etc/containers/registries.conf.d/000-shortnames.conf` (`busybox`
and `alpine` do). The node start-up script (`cloud-init/worker-init.sh`)
therefore restricts the search list to `docker.io`.

The same script sets CRI-O's `enable_pod_events = true`. The OKE image leaves
it off, and Falco's container plugin then fails to attach pod and namespace
names to most events from containers started after Falco, so the
namespace-scoped MSEF rules never fire. Check on a node with
`crio status config | grep pod_events`.

## Things to know

- The worker and LB subnets each have a security list that Terraform creates
  empty and then ignores. The OCI cloud-controller-manager writes rules there
  for `LoadBalancer` Services. All Terraform-owned rules are in NSGs.
- The node pool image and the benchmark VM image are not changed by later
  applies. To roll one deliberately:
  `terraform -chdir=terraform/oke apply -replace=oci_containerengine_node_pool.workers`
  or `-replace=oci_core_instance.bench`.
- `node_count`, the cluster type and the CNI are locked by validation. Changing
  them means changing the experiment design, not a variable.
- If the shape is not offered in every availability domain, set
  `node_availability_domains`.

## State

State is local (`terraform/oke/terraform.tfstate`) and git-ignored, like
`.terraform/` and `.terraform.lock.hcl`. Keep the state file safe until the
cluster is destroyed. For shared state, OCI Object Storage can be used through
its S3-compatible API with Terraform's `s3` backend (customer secret key,
namespace endpoint, path-style access); this module does not configure it.

## Destroy

```bash
# first delete Kubernetes Services of type LoadBalancer and PVCs, so that the
# load balancers and block volumes OKE created for them are removed
kubectl delete svc --all-namespaces --field-selector spec.type=LoadBalancer
kubectl delete applications --all -n argocd --wait=false   # or Argo CD recreates the PVCs
kubectl delete pvc --all -A
terraform -chdir=terraform/oke destroy
```

The node pool is deleted with a 5-minute eviction grace period and then
forced (`node_eviction_node_pool_settings`). With OKE's defaults the last node
never drains, because Gatekeeper, Kyverno and Calico typha have
PodDisruptionBudgets, and the destroy times out. A pool created before that
setting existed can be removed with
`oci ce node-pool delete --node-pool-id <id> --override-eviction-grace-duration PT0M --is-force-deletion-after-override-grace-duration true`,
followed by `terraform destroy` again. Afterwards check the compartment for
leftover block volumes.

## Cost

Everything here is billed while it exists: three worker VMs, the benchmark VM,
their boot volumes, the NAT gateway and any load balancers created by
Services. A basic cluster has no control-plane management fee. Check current
prices in the OCI cost estimator, and destroy the stack between experiment
campaigns.
