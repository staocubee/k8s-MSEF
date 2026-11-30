# No secrets here: OCIDs, names, sizes and IP addresses only.

locals {
  # Reported from the node pool resource itself, i.e. what the nodes were
  # actually created from, not what the image lookup would pick today.
  out_node_image_id   = oci_containerengine_node_pool.workers.node_source_details[0].image_id
  out_node_image_name = try(oci_containerengine_node_pool.workers.node_source[0].source_name, local.node_image_name)

  msef_infra = {
    provider = "oci"
    platform = "oke"
    region   = var.region

    cluster_id           = oci_containerengine_cluster.this.id
    cluster_name         = oci_containerengine_cluster.this.name
    cluster_type         = oci_containerengine_cluster.this.type
    kubernetes_version   = oci_containerengine_cluster.this.kubernetes_version
    cni_type             = oci_containerengine_cluster.this.cluster_pod_network_options[0].cni_type
    pods_cidr            = var.pods_cidr
    services_cidr        = var.services_cidr
    api_endpoint_public  = var.api_endpoint_public
    api_private_endpoint = local.api_private_endpoint

    node_pool_id              = oci_containerengine_node_pool.workers.id
    node_shape                = oci_containerengine_node_pool.workers.node_shape
    node_ocpus                = oci_containerengine_node_pool.workers.node_shape_config[0].ocpus
    node_memory_gbs           = oci_containerengine_node_pool.workers.node_shape_config[0].memory_in_gbs
    node_count                = oci_containerengine_node_pool.workers.node_config_details[0].size
    node_boot_volume_gbs      = var.node_boot_volume_gbs
    node_autoscaling          = false
    node_init_script_sha256   = filesha256("${path.module}/cloud-init/worker-init.sh")
    node_unqualified_registry = "docker.io"
    node_crio_pod_events      = true
    node_availability_domains = local.node_ads
    node_fault_domains        = local.single_ad_fault_domains
    node_image_id             = local.out_node_image_id
    node_image_name           = local.out_node_image_name
    node_image_selection      = local.node_image_selection

    vcn_id           = oci_core_vcn.this.id
    vcn_cidr         = var.vcn_cidr
    api_subnet_id    = oci_core_subnet.api.id
    worker_subnet_id = oci_core_subnet.workers.id
    lb_subnet_id     = oci_core_subnet.lb.id
    bench_subnet_id  = oci_core_subnet.bench.id

    bench_vm_id                  = oci_core_instance.bench.id
    bench_vm_shape               = oci_core_instance.bench.shape
    bench_vm_ocpus               = oci_core_instance.bench.shape_config[0].ocpus
    bench_vm_memory_gbs          = oci_core_instance.bench.shape_config[0].memory_in_gbs
    bench_vm_image_id            = oci_core_instance.bench.source_details[0].source_id
    bench_vm_availability_domain = oci_core_instance.bench.availability_domain
    bench_vm_public_ip           = oci_core_instance.bench.public_ip
    bench_vm_private_ip          = oci_core_instance.bench.private_ip
    bench_vm_instance_principal  = var.create_instance_principal_policy
  }
}

output "region" {
  description = "OCI region."
  value       = local.msef_infra.region
}

output "cluster_id" {
  description = "OKE cluster OCID."
  value       = local.msef_infra.cluster_id
}

output "cluster_type" {
  description = "OKE cluster type (always BASIC_CLUSTER)."
  value       = local.msef_infra.cluster_type
}

output "kubernetes_version" {
  description = "Kubernetes version of control plane and node pool."
  value       = local.msef_infra.kubernetes_version
}

output "cni_type" {
  description = "Pod networking CNI."
  value       = local.msef_infra.cni_type
}

output "api_private_endpoint" {
  description = "Private Kubernetes API endpoint (ip:port) used by the benchmark VM."
  value       = local.msef_infra.api_private_endpoint
}

output "node_pool_id" {
  description = "Node pool OCID."
  value       = local.msef_infra.node_pool_id
}

output "node_shape" {
  description = "Worker node shape."
  value       = local.msef_infra.node_shape
}

output "node_ocpus" {
  description = "OCPUs per worker node."
  value       = local.msef_infra.node_ocpus
}

output "node_memory_gbs" {
  description = "Memory per worker node in GB."
  value       = local.msef_infra.node_memory_gbs
}

output "node_count" {
  description = "Number of worker nodes (fixed)."
  value       = local.msef_infra.node_count
}

output "node_image_id" {
  description = "Worker image OCID the node pool was created with."
  value       = local.msef_infra.node_image_id
}

output "node_image_name" {
  description = "Worker image display name."
  value       = local.msef_infra.node_image_name
}

output "vcn_id" {
  description = "VCN OCID."
  value       = local.msef_infra.vcn_id
}

output "subnet_ids" {
  description = "Subnet OCIDs by role."
  value = {
    api     = local.msef_infra.api_subnet_id
    workers = local.msef_infra.worker_subnet_id
    lb      = local.msef_infra.lb_subnet_id
    bench   = local.msef_infra.bench_subnet_id
  }
}

output "bench_vm_public_ip" {
  description = "Benchmark VM public IP (SSH as opc)."
  value       = local.msef_infra.bench_vm_public_ip
}

output "bench_vm_private_ip" {
  description = "Benchmark VM private IP."
  value       = local.msef_infra.bench_vm_private_ip
}

output "msef_infra" {
  description = "Everything the harness records per run: terraform output -json msef_infra > infra.json"
  value       = local.msef_infra
}
