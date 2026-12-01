# ---------------------------------------------------------------------------
# Worker image selection
# ---------------------------------------------------------------------------

# Every image OKE offers for node pools. Filtering is done locally on the
# image name so that the selection rule is explicit and auditable.
data "oci_containerengine_node_pool_option" "all" {
  node_pool_option_id            = "all"
  compartment_id                 = var.compartment_ocid
  should_list_all_patch_versions = true
}

# Only read when an explicit image OCID is supplied, to report its name.
data "oci_core_image" "node_override" {
  count    = var.node_image_id != null ? 1 : 0
  image_id = var.node_image_id
}

locals {
  k8s_version_bare = trimprefix(var.kubernetes_version, "v")
  # "1.33" from "v1.33.1"; used to install a matching kubectl on the bench VM.
  k8s_minor = join(".", slice(split(".", local.k8s_version_bare), 0, 2))

  # OKE x86_64 Oracle Linux 8 worker images are named like
  #   Oracle-Linux-8.10-2025.05.19-0-OKE-1.33.1-950
  # Arm images carry "-aarch64-" and GPU images "-Gen2-GPU-" before the date,
  # so anchoring the date directly after the OS version excludes both.
  node_image_pattern = "^Oracle-Linux-8\\.[0-9]+-([0-9]{4}\\.[0-9]{2}\\.[0-9]{2})-([0-9]+)-OKE-${replace(local.k8s_version_bare, ".", "\\.")}-([0-9]+)$"

  # Sort key (image date, image revision, OKE build) => image, newest last.
  node_image_candidates = {
    for s in data.oci_containerengine_node_pool_option.all.sources :
    format(
      "%s-%04d-%08d",
      regex(local.node_image_pattern, s.source_name)[0],
      tonumber(regex(local.node_image_pattern, s.source_name)[1]),
      tonumber(regex(local.node_image_pattern, s.source_name)[2]),
    ) => s...
    if can(regex(local.node_image_pattern, s.source_name))
  }

  node_image_newest_key = length(local.node_image_candidates) > 0 ? reverse(sort(keys(local.node_image_candidates)))[0] : null
  node_image_auto       = local.node_image_newest_key != null ? local.node_image_candidates[local.node_image_newest_key][0] : null

  node_image_id = var.node_image_id != null ? var.node_image_id : try(local.node_image_auto.image_id, null)
  node_image_name = (
    var.node_image_id != null
    ? data.oci_core_image.node_override[0].display_name
    : try(local.node_image_auto.source_name, null)
  )
  node_image_selection = var.node_image_id != null ? "explicit" : "auto-newest-ol8-x86_64"
}

# ---------------------------------------------------------------------------
# Worker placement: spread over ADs, or over fault domains in single-AD regions
# ---------------------------------------------------------------------------

locals {
  node_ads_requested = var.node_availability_domains != null ? var.node_availability_domains : local.ad_names
  # Never more placements than nodes; OKE balances nodes across placements.
  node_ads = slice(local.node_ads_requested, 0, min(length(local.node_ads_requested), var.node_count))

  single_ad = length(local.node_ads) == 1
}

data "oci_identity_fault_domains" "single_ad" {
  count               = local.single_ad ? 1 : 0
  compartment_id      = var.tenancy_ocid
  availability_domain = local.node_ads[0]
}

locals {
  # Single-AD region: pin the pool to (up to) node_count distinct fault domains.
  # Multi-AD region: one placement per AD and let OKE choose fault domains.
  single_ad_fault_domains = local.single_ad ? slice(
    sort([for fd in data.oci_identity_fault_domains.single_ad[0].fault_domains : fd.name]),
    0,
    min(length(data.oci_identity_fault_domains.single_ad[0].fault_domains), var.node_count),
  ) : []
}

# ---------------------------------------------------------------------------
# Cluster
# ---------------------------------------------------------------------------

resource "oci_containerengine_cluster" "this" {
  compartment_id     = var.compartment_ocid
  name               = "${var.name_prefix}-oke"
  kubernetes_version = var.kubernetes_version
  vcn_id             = oci_core_vcn.this.id
  freeform_tags      = local.tags

  # Basic cluster, on purpose: the experiments must not depend on enhanced-only
  # features (managed add-ons such as the cluster autoscaler, virtual nodes,
  # workload identity, node cycling). Do not change this; the postcondition
  # below fails the run if the cluster is ever anything else.
  type = "BASIC_CLUSTER"

  # Flannel overlay, on purpose: Calico is installed afterwards (outside
  # Terraform) in policy-only mode to enforce NetworkPolicy. Flannel for pod
  # networking plus Calico for policy is the combination Oracle documents for
  # OKE; Calico is not supported alongside the OCI VCN-native CNI in that way.
  cluster_pod_network_options {
    cni_type = var.cni_type
  }

  endpoint_config {
    subnet_id            = oci_core_subnet.api.id
    is_public_ip_enabled = var.api_endpoint_public
    nsg_ids              = [oci_core_network_security_group.api.id]
  }

  options {
    service_lb_subnet_ids = [oci_core_subnet.lb.id]

    add_ons {
      is_kubernetes_dashboard_enabled = false
      is_tiller_enabled               = false
    }

    kubernetes_network_config {
      pods_cidr     = var.pods_cidr
      services_cidr = var.services_cidr
    }
  }

  lifecycle {
    precondition {
      condition     = !var.api_endpoint_public || length(var.api_allowed_cidrs) > 0
      error_message = "api_endpoint_public = true requires at least one entry in api_allowed_cidrs, otherwise the public endpoint is unreachable."
    }

    postcondition {
      condition     = self.type == "BASIC_CLUSTER"
      error_message = "The MSEF experiment cluster must be a BASIC_CLUSTER. An enhanced cluster invalidates the recorded experiment setup."
    }
  }

  # The control plane needs its NSG rules and the subnet routing in place.
  depends_on = [
    oci_core_network_security_group_security_rule.this,
    oci_core_route_table.private,
    oci_core_route_table.public,
  ]
}

# ---------------------------------------------------------------------------
# Node pool: exactly var.node_count (= 3) managed nodes, no autoscaling
# ---------------------------------------------------------------------------

resource "oci_containerengine_node_pool" "workers" {
  compartment_id     = var.compartment_ocid
  cluster_id         = oci_containerengine_cluster.this.id
  name               = "${var.name_prefix}-workers"
  kubernetes_version = var.kubernetes_version
  node_shape         = var.node_shape
  ssh_public_key     = trimspace(var.ssh_public_key)
  freeform_tags      = local.tags

  # Start-up script: resolves Docker Hub short image names, then runs the
  # default OKE initialisation. Only applied to nodes created after a change,
  # so roll the pool with -replace when the script changes.
  node_metadata = {
    user_data = base64encode(file("${path.module}/cloud-init/worker-init.sh"))
  }

  node_shape_config {
    ocpus         = var.node_ocpus
    memory_in_gbs = var.node_memory_gbs
  }

  node_source_details {
    source_type             = "IMAGE"
    image_id                = local.node_image_id
    boot_volume_size_in_gbs = var.node_boot_volume_gbs
  }

  node_config_details {
    # Fixed size. Nothing in this module (or in a basic cluster) resizes it.
    size          = var.node_count
    nsg_ids       = [oci_core_network_security_group.workers.id]
    freeform_tags = local.tags

    node_pool_pod_network_option_details {
      cni_type = var.cni_type
    }

    dynamic "placement_configs" {
      for_each = local.node_ads

      content {
        availability_domain = placement_configs.value
        subnet_id           = oci_core_subnet.workers.id
        fault_domains       = local.single_ad ? local.single_ad_fault_domains : null
      }
    }
  }

  initial_node_labels {
    key   = "msef.io/role"
    value = "benchmark-worker"
  }

  # Deleting the pool drains each node first. Gatekeeper, Kyverno and Calico
  # typha have PodDisruptionBudgets that cannot be met once the other nodes are
  # gone, so with OKE's defaults (60 min grace, no force) `terraform destroy`
  # ran into its own 50 min timeout and the delete then failed (2026-11-30).
  node_eviction_node_pool_settings {
    eviction_grace_duration              = "PT5M"
    is_force_delete_after_grace_duration = true
  }

  lifecycle {
    precondition {
      condition     = local.node_image_id != null
      error_message = "No Oracle Linux 8 x86_64 OKE worker image was found for this kubernetes_version. Check the version with `oci ce node-pool-options get --node-pool-option-id all`, or set node_image_id explicitly."
    }

    precondition {
      condition     = length(local.node_ads) > 0
      error_message = "No availability domain available for worker placement."
    }
  }
}
