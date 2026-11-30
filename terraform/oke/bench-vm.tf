# Benchmark VM: the latency-measurement client. It sits in the same VCN as the
# cluster and always talks to the PRIVATE Kubernetes API endpoint, so client to
# API server latency does not include an internet path.

data "oci_core_images" "bench" {
  compartment_id           = var.compartment_ocid
  operating_system         = "Oracle Linux"
  operating_system_version = "8"
  shape                    = var.bench_vm_shape
  state                    = "AVAILABLE"
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
}

locals {
  # Newest first (sorted by the API). Drop Arm and GPU builds defensively even
  # though the shape filter should already exclude them.
  bench_image_candidates = [
    for img in data.oci_core_images.bench.images : img
    if !can(regex("(?i)aarch64|gpu", img.display_name))
  ]

  bench_image_id = var.bench_vm_image_id != null ? var.bench_vm_image_id : try(local.bench_image_candidates[0].id, null)

  bench_ad = var.bench_vm_availability_domain != null ? var.bench_vm_availability_domain : local.ad_names[0]

  # "10.0.0.x:6443" -> used by the kubeconfig helper on the VM (not a secret).
  api_private_endpoint = oci_containerengine_cluster.this.endpoints[0].private_endpoint
}

resource "oci_core_instance" "bench" {
  compartment_id      = var.compartment_ocid
  availability_domain = local.bench_ad
  display_name        = "${var.name_prefix}-bench-vm"
  shape               = var.bench_vm_shape
  freeform_tags       = local.tags

  shape_config {
    ocpus         = var.bench_vm_ocpus
    memory_in_gbs = var.bench_vm_memory_gbs
  }

  source_details {
    source_type             = "image"
    source_id               = local.bench_image_id
    boot_volume_size_in_gbs = var.bench_vm_boot_volume_gbs
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.bench.id
    assign_public_ip = true
    nsg_ids          = [oci_core_network_security_group.bench.id]
    hostname_label   = "bench"
  }

  metadata = {
    ssh_authorized_keys = trimspace(var.ssh_public_key)
    user_data = base64encode(templatefile("${path.module}/cloud-init/bench-vm.yaml", {
      kubernetes_version     = var.kubernetes_version
      cluster_id             = oci_containerengine_cluster.this.id
      region                 = var.region
      use_instance_principal = var.create_instance_principal_policy
    }))
  }

  lifecycle {
    # "Newest platform image" moves over time; do not rebuild the measurement
    # client because of it. Replace deliberately with
    #   terraform apply -replace=oci_core_instance.bench
    # cloud-init only runs at first boot, so metadata changes are ignored too.
    ignore_changes = [source_details[0].source_id, metadata]

    precondition {
      condition     = local.bench_image_id != null
      error_message = "No Oracle Linux 8 x86_64 platform image found for bench_vm_shape. Set bench_vm_image_id explicitly."
    }
  }
}

# ---------------------------------------------------------------------------
# Optional: instance-principal access so the VM can fetch its own kubeconfig.
# Needs permission to manage dynamic groups and policies in the tenancy, so it
# is off by default. When off, see README "Kubeconfig on the benchmark VM".
# ---------------------------------------------------------------------------

resource "oci_identity_dynamic_group" "bench" {
  count    = var.create_instance_principal_policy ? 1 : 0
  provider = oci.home

  compartment_id = var.tenancy_ocid
  name           = "${var.name_prefix}-bench-vm-dg"
  description    = "MSEF benchmark VM (single instance) for OKE kubeconfig access"
  matching_rule  = "ANY {instance.id = '${oci_core_instance.bench.id}'}"
  freeform_tags  = local.tags
}

resource "oci_identity_policy" "bench" {
  count    = var.create_instance_principal_policy ? 1 : 0
  provider = oci.home

  compartment_id = var.tenancy_ocid
  name           = "${var.name_prefix}-bench-vm-oke-access"
  description    = "Lets the MSEF benchmark VM download a kubeconfig for, and authenticate to, OKE clusters in the experiment compartment"
  freeform_tags  = local.tags

  statements = [
    "Allow dynamic-group ${oci_identity_dynamic_group.bench[0].name} to ${var.instance_principal_cluster_verb} clusters in compartment id ${var.compartment_ocid}",
  ]
}
