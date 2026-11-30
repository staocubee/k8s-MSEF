# ---------------------------------------------------------------------------
# Identity / placement
# ---------------------------------------------------------------------------

variable "tenancy_ocid" {
  description = "Tenancy OCID. Used to list availability domains and, optionally, to create the instance-principal dynamic group and policy."
  type        = string
}

variable "compartment_ocid" {
  description = "Compartment OCID that holds every resource of the experiment."
  type        = string
}

variable "region" {
  description = "OCI region identifier, e.g. eu-frankfurt-1."
  type        = string
}

variable "home_region" {
  description = "Tenancy home region (only needed for create_instance_principal_policy when it differs from region)."
  type        = string
  default     = null
}

variable "oci_config_profile" {
  description = "Profile in ~/.oci/config used by the provider."
  type        = string
  default     = "DEFAULT"
}

variable "name_prefix" {
  description = "Prefix for resource display names."
  type        = string
  default     = "msef"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-21 chars of lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "freeform_tags" {
  description = "Extra freeform tags added to every resource."
  type        = map(string)
  default     = {}
}

# ---------------------------------------------------------------------------
# Cluster
# ---------------------------------------------------------------------------

variable "kubernetes_version" {
  description = "Kubernetes version for control plane and node pool, e.g. v1.33.1. Deliberately has no default: the version must be a recorded choice. List valid values with `oci ce cluster-options get --cluster-option-id all`."
  type        = string

  validation {
    condition     = can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+$", var.kubernetes_version))
    error_message = "kubernetes_version must look like v1.33.1 (leading v, three numeric components)."
  }
}

variable "cni_type" {
  description = "Pod networking CNI. Only FLANNEL_OVERLAY is supported by this module (see cluster.tf for why)."
  type        = string
  default     = "FLANNEL_OVERLAY"

  validation {
    condition     = var.cni_type == "FLANNEL_OVERLAY"
    error_message = "This module only provisions the network for FLANNEL_OVERLAY (Calico is added later in policy-only mode). OCI_VCN_IP_NATIVE needs a pod subnet and different security rules that are not defined here."
  }
}

variable "api_endpoint_public" {
  description = "Give the Kubernetes API endpoint a public IP. The benchmark VM always uses the private endpoint over the VCN regardless of this setting."
  type        = bool
  default     = false
}

variable "api_allowed_cidrs" {
  description = "CIDRs allowed to reach the PUBLIC Kubernetes API endpoint on 6443. Only used when api_endpoint_public = true."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.api_allowed_cidrs : can(cidrhost(c, 0)) && !endswith(c, "/0")])
    error_message = "api_allowed_cidrs entries must be valid CIDRs and must not be a /0."
  }
}

variable "pods_cidr" {
  description = "Flannel overlay pod CIDR (must not overlap the VCN)."
  type        = string
  default     = "10.244.0.0/16"
}

variable "services_cidr" {
  description = "Kubernetes service CIDR (must not overlap the VCN)."
  type        = string
  default     = "10.96.0.0/16"
}

# ---------------------------------------------------------------------------
# Node pool: fixed size, no autoscaling
# ---------------------------------------------------------------------------

variable "node_shape" {
  description = "Worker node shape (x86 flexible VM shape)."
  type        = string
  default     = "VM.Standard.E4.Flex"

  validation {
    condition     = can(regex("^VM\\.Standard(\\.E[0-9]+|[0-9]+)\\.Flex$", var.node_shape))
    error_message = "node_shape must be an x86 flexible VM shape such as VM.Standard.E4.Flex, VM.Standard.E5.Flex or VM.Standard3.Flex (no Arm A1/A2, no GPU, no bare metal)."
  }
}

variable "node_ocpus" {
  description = "OCPUs per worker node."
  type        = number
  default     = 2

  validation {
    condition     = var.node_ocpus >= 1 && floor(var.node_ocpus) == var.node_ocpus
    error_message = "node_ocpus must be a positive integer."
  }
}

variable "node_memory_gbs" {
  description = "Memory per worker node in GB."
  type        = number
  default     = 16

  validation {
    condition     = var.node_memory_gbs >= 1
    error_message = "node_memory_gbs must be at least 1."
  }
}

variable "node_count" {
  description = "Number of worker nodes. The experiment design fixes this at exactly 3."
  type        = number
  default     = 3

  validation {
    condition     = var.node_count == 3
    error_message = "node_count must be exactly 3: the benchmark cluster is fixed-size by design (no autoscaling)."
  }
}

variable "node_boot_volume_gbs" {
  description = "Worker boot volume size in GB."
  type        = number
  default     = 50

  validation {
    condition     = var.node_boot_volume_gbs >= 50
    error_message = "node_boot_volume_gbs must be at least 50."
  }
}

variable "node_image_id" {
  description = "Explicit worker image OCID. When null, the newest Oracle Linux 8 x86_64 OKE image for kubernetes_version is selected automatically."
  type        = string
  default     = null
}

variable "node_availability_domains" {
  description = "Availability domain names to place workers in. Null means every AD in the region. Restrict this if node_shape is not offered in all ADs."
  type        = list(string)
  default     = null
}

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

variable "vcn_cidr" {
  description = "VCN CIDR."
  type        = string
  default     = "10.0.0.0/16"
}

variable "api_subnet_cidr" {
  description = "Kubernetes API endpoint subnet CIDR."
  type        = string
  default     = "10.0.0.0/28"
}

variable "worker_subnet_cidr" {
  description = "Worker node subnet CIDR (private)."
  type        = string
  default     = "10.0.1.0/24"
}

variable "lb_subnet_cidr" {
  description = "Service load balancer subnet CIDR (public)."
  type        = string
  default     = "10.0.2.0/24"
}

variable "bench_subnet_cidr" {
  description = "Benchmark VM subnet CIDR (public)."
  type        = string
  default     = "10.0.3.0/28"
}

# ---------------------------------------------------------------------------
# Benchmark VM
# ---------------------------------------------------------------------------

variable "ssh_public_key" {
  description = "SSH public key (contents, not a path) installed for user opc on the benchmark VM and on the worker nodes."
  type        = string

  validation {
    condition     = can(regex("^(ssh-(rsa|ed25519)|ecdsa-sha2-nistp[0-9]+) AAAA", trimspace(var.ssh_public_key)))
    error_message = "ssh_public_key must be the contents of an OpenSSH public key (ssh-ed25519 AAAA..., ssh-rsa AAAA...)."
  }
}

variable "ssh_allowed_cidr" {
  description = "CIDR allowed to SSH to the benchmark VM, e.g. 203.0.113.7/32. Required, no default; a /0 is rejected."
  type        = string

  validation {
    condition     = can(cidrhost(var.ssh_allowed_cidr, 0)) && !endswith(var.ssh_allowed_cidr, "/0")
    error_message = "ssh_allowed_cidr must be a valid CIDR and must not be open to the world (/0)."
  }
}

variable "bench_vm_shape" {
  description = "Benchmark VM shape (x86 flexible VM shape)."
  type        = string
  default     = "VM.Standard.E4.Flex"
}

variable "bench_vm_ocpus" {
  description = "Benchmark VM OCPUs."
  type        = number
  default     = 2
}

variable "bench_vm_memory_gbs" {
  description = "Benchmark VM memory in GB."
  type        = number
  default     = 8
}

variable "bench_vm_boot_volume_gbs" {
  description = "Benchmark VM boot volume size in GB."
  type        = number
  default     = 50
}

variable "bench_vm_image_id" {
  description = "Explicit benchmark VM image OCID. When null, the newest Oracle Linux 8 x86_64 platform image for bench_vm_shape is used. The cloud-init assumes Oracle Linux 8 (dnf)."
  type        = string
  default     = null
}

variable "bench_vm_availability_domain" {
  description = "Availability domain name for the benchmark VM. Null means the first AD in the region."
  type        = string
  default     = null
}

variable "create_instance_principal_policy" {
  description = "Create a dynamic group (matching only the benchmark VM) and a policy so the VM can fetch a kubeconfig and authenticate to the cluster as an instance principal. Needs tenancy-level IAM permissions, hence default false."
  type        = bool
  default     = false
}

variable "instance_principal_cluster_verb" {
  description = "IAM verb granted to the benchmark VM on clusters in the compartment. `manage` maps to Kubernetes cluster-admin (what the harness needs to install Calico and workloads); `use` requires an admin to add RBAC bindings for the instance OCID."
  type        = string
  default     = "manage"

  validation {
    condition     = contains(["use", "manage"], var.instance_principal_cluster_verb)
    error_message = "instance_principal_cluster_verb must be \"use\" or \"manage\"."
  }
}
