# Network layout (follows Oracle's "Example network resource configurations"
# for OKE with the flannel overlay CNI):
#
#   api     subnet  regional, private by default (public if api_endpoint_public)
#   workers subnet  regional, private, NAT gateway + service gateway
#   lb      subnet  regional, public, for Kubernetes Services of type LoadBalancer
#   bench   subnet  regional, public, holds the latency-measurement client VM
#
# Rules that Terraform owns live in network security groups (NSGs). Each subnet
# also gets its own security list that starts EMPTY, so the permissive VCN
# default security list is never attached. The worker and LB security lists are
# left for the OCI cloud-controller-manager, which by default adds and removes
# rules there when LoadBalancer Services are created; Terraform ignores changes
# to those two lists so the two never fight.

locals {
  tags = merge(
    {
      project    = "k8s-msef"
      component  = "oke-experiment"
      managed-by = "terraform"
    },
    var.freeform_tags,
  )

  anywhere = "0.0.0.0/0"

  all_services_cidr = data.oci_core_services.all.services[0].cidr_block
  all_services_id   = data.oci_core_services.all.services[0].id

  ad_names = [for ad in data.oci_identity_availability_domains.this.availability_domains : ad.name]
}

data "oci_identity_availability_domains" "this" {
  compartment_id = var.tenancy_ocid
}

# "All <region> Services In Oracle Services Network" (used by the service
# gateway and by the SERVICE_CIDR_BLOCK security rules).
data "oci_core_services" "all" {
  filter {
    name   = "name"
    values = ["All .* Services In Oracle Services Network"]
    regex  = true
  }
}

# ---------------------------------------------------------------------------
# VCN and gateways
# ---------------------------------------------------------------------------

resource "oci_core_vcn" "this" {
  compartment_id = var.compartment_ocid
  display_name   = "${var.name_prefix}-oke-vcn"
  cidr_blocks    = [var.vcn_cidr]
  dns_label      = "msef"
  freeform_tags  = local.tags
}

resource "oci_core_internet_gateway" "this" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-igw"
  enabled        = true
  freeform_tags  = local.tags
}

resource "oci_core_nat_gateway" "this" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-natgw"
  freeform_tags  = local.tags
}

resource "oci_core_service_gateway" "this" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-sgw"
  freeform_tags  = local.tags

  services {
    service_id = local.all_services_id
  }
}

# ---------------------------------------------------------------------------
# Route tables
# ---------------------------------------------------------------------------

resource "oci_core_route_table" "public" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-rt-public"
  freeform_tags  = local.tags

  route_rules {
    description       = "Internet via internet gateway"
    destination       = local.anywhere
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_internet_gateway.this.id
  }
}

resource "oci_core_route_table" "private" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-rt-private"
  freeform_tags  = local.tags

  route_rules {
    description       = "Internet (image pulls, package repos) via NAT gateway"
    destination       = local.anywhere
    destination_type  = "CIDR_BLOCK"
    network_entity_id = oci_core_nat_gateway.this.id
  }

  route_rules {
    description       = "Oracle Services Network via service gateway"
    destination       = local.all_services_cidr
    destination_type  = "SERVICE_CIDR_BLOCK"
    network_entity_id = oci_core_service_gateway.this.id
  }
}

# ---------------------------------------------------------------------------
# Security lists (intentionally empty; see header comment)
# ---------------------------------------------------------------------------

resource "oci_core_security_list" "api" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-sl-api-empty"
  freeform_tags  = local.tags
}

resource "oci_core_security_list" "bench" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-sl-bench-empty"
  freeform_tags  = local.tags
}

resource "oci_core_security_list" "workers" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-sl-workers-ccm-managed"
  freeform_tags  = local.tags

  lifecycle {
    # Rules here are written by the OCI cloud-controller-manager.
    ignore_changes = [ingress_security_rules, egress_security_rules]
  }
}

resource "oci_core_security_list" "lb" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-sl-lb-ccm-managed"
  freeform_tags  = local.tags

  lifecycle {
    # Rules here are written by the OCI cloud-controller-manager.
    ignore_changes = [ingress_security_rules, egress_security_rules]
  }
}

# ---------------------------------------------------------------------------
# Subnets (all regional, so they span every availability domain)
# ---------------------------------------------------------------------------

resource "oci_core_subnet" "api" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.this.id
  display_name               = "${var.name_prefix}-subnet-api"
  cidr_block                 = var.api_subnet_cidr
  dns_label                  = "api"
  prohibit_public_ip_on_vnic = !var.api_endpoint_public
  route_table_id             = var.api_endpoint_public ? oci_core_route_table.public.id : oci_core_route_table.private.id
  security_list_ids          = [oci_core_security_list.api.id]
  freeform_tags              = local.tags
}

resource "oci_core_subnet" "workers" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.this.id
  display_name               = "${var.name_prefix}-subnet-workers"
  cidr_block                 = var.worker_subnet_cidr
  dns_label                  = "workers"
  prohibit_public_ip_on_vnic = true
  route_table_id             = oci_core_route_table.private.id
  security_list_ids          = [oci_core_security_list.workers.id]
  freeform_tags              = local.tags
}

resource "oci_core_subnet" "lb" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.this.id
  display_name               = "${var.name_prefix}-subnet-lb"
  cidr_block                 = var.lb_subnet_cidr
  dns_label                  = "lb"
  prohibit_public_ip_on_vnic = false
  route_table_id             = oci_core_route_table.public.id
  security_list_ids          = [oci_core_security_list.lb.id]
  freeform_tags              = local.tags
}

resource "oci_core_subnet" "bench" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.this.id
  display_name               = "${var.name_prefix}-subnet-bench"
  cidr_block                 = var.bench_subnet_cidr
  dns_label                  = "bench"
  prohibit_public_ip_on_vnic = false
  route_table_id             = oci_core_route_table.public.id
  security_list_ids          = [oci_core_security_list.bench.id]
  freeform_tags              = local.tags
}

# ---------------------------------------------------------------------------
# Network security groups
# ---------------------------------------------------------------------------

resource "oci_core_network_security_group" "api" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-nsg-api"
  freeform_tags  = local.tags
}

resource "oci_core_network_security_group" "workers" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-nsg-workers"
  freeform_tags  = local.tags
}

resource "oci_core_network_security_group" "bench" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.this.id
  display_name   = "${var.name_prefix}-nsg-bench"
  freeform_tags  = local.tags
}

locals {
  # One entry per rule. proto: "6" TCP, "1" ICMP, "all".
  # ports = [min, max] (TCP destination ports) or null for all ports.
  # icmp = [type, code] or null.
  nsg_rules = merge(
    {
      # ----- Kubernetes API endpoint ---------------------------------------
      api_in_workers_6443 = {
        nsg   = "api", dir = "INGRESS", proto = "6", peer = var.worker_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [6443, 6443], icmp = null, desc = "Workers to Kubernetes API"
      }
      api_in_workers_12250 = {
        nsg   = "api", dir = "INGRESS", proto = "6", peer = var.worker_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [12250, 12250], icmp = null, desc = "Workers to OKE control plane"
      }
      api_in_workers_pmtu = {
        nsg   = "api", dir = "INGRESS", proto = "1", peer = var.worker_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = null, icmp = [3, 4], desc = "Path MTU discovery from workers"
      }
      api_in_bench_6443 = {
        nsg   = "api", dir = "INGRESS", proto = "6", peer = var.bench_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [6443, 6443], icmp = null, desc = "Benchmark VM to Kubernetes API (private endpoint)"
      }
      api_out_services_443 = {
        nsg   = "api", dir = "EGRESS", proto = "6", peer = local.all_services_cidr, peer_type = "SERVICE_CIDR_BLOCK",
        ports = [443, 443], icmp = null, desc = "Control plane to OKE and other Oracle services"
      }
      # Oracle's flannel example lists 10250 (kubelet) as the port needed here;
      # all TCP ports towards the worker subnet only is a superset of that.
      api_out_workers_tcp = {
        nsg   = "api", dir = "EGRESS", proto = "6", peer = var.worker_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = null, icmp = null, desc = "Control plane to workers (kubelet 10250)"
      }
      api_out_workers_pmtu = {
        nsg   = "api", dir = "EGRESS", proto = "1", peer = var.worker_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = null, icmp = [3, 4], desc = "Path MTU discovery to workers"
      }

      # ----- Worker nodes --------------------------------------------------
      workers_in_workers_all = {
        nsg   = "workers", dir = "INGRESS", proto = "all", peer = var.worker_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = null, icmp = null, desc = "Worker to worker, all protocols (flannel VXLAN pod traffic)"
      }
      workers_in_api_tcp = {
        nsg   = "workers", dir = "INGRESS", proto = "6", peer = var.api_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = null, icmp = null, desc = "Control plane to workers"
      }
      workers_in_pmtu = {
        nsg   = "workers", dir = "INGRESS", proto = "1", peer = local.anywhere, peer_type = "CIDR_BLOCK",
        ports = null, icmp = [3, 4], desc = "Path MTU discovery"
      }
      workers_in_bench_ssh = {
        nsg   = "workers", dir = "INGRESS", proto = "6", peer = var.bench_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [22, 22], icmp = null, desc = "SSH from benchmark VM (debugging)"
      }
      workers_in_bench_nodeport = {
        nsg   = "workers", dir = "INGRESS", proto = "6", peer = var.bench_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [30000, 32767], icmp = null, desc = "Benchmark VM to NodePort services"
      }
      workers_in_lb_nodeport = {
        nsg   = "workers", dir = "INGRESS", proto = "6", peer = var.lb_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [30000, 32767], icmp = null, desc = "Load balancers to NodePort services"
      }
      workers_in_lb_healthz = {
        nsg   = "workers", dir = "INGRESS", proto = "6", peer = var.lb_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [10256, 10256], icmp = null, desc = "Load balancer health checks to kube-proxy"
      }
      workers_out_workers_all = {
        nsg   = "workers", dir = "EGRESS", proto = "all", peer = var.worker_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = null, icmp = null, desc = "Worker to worker, all protocols (flannel VXLAN pod traffic)"
      }
      workers_out_pmtu = {
        nsg   = "workers", dir = "EGRESS", proto = "1", peer = local.anywhere, peer_type = "CIDR_BLOCK",
        ports = null, icmp = [3, 4], desc = "Path MTU discovery"
      }
      workers_out_services_tcp = {
        nsg   = "workers", dir = "EGRESS", proto = "6", peer = local.all_services_cidr, peer_type = "SERVICE_CIDR_BLOCK",
        ports = null, icmp = null, desc = "Workers to Oracle services (OKE, OCIR, object storage)"
      }
      workers_out_api_6443 = {
        nsg   = "workers", dir = "EGRESS", proto = "6", peer = var.api_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [6443, 6443], icmp = null, desc = "Workers to Kubernetes API"
      }
      workers_out_api_12250 = {
        nsg   = "workers", dir = "EGRESS", proto = "6", peer = var.api_subnet_cidr, peer_type = "CIDR_BLOCK",
        ports = [12250, 12250], icmp = null, desc = "Workers to OKE control plane"
      }
      workers_out_internet_tcp = {
        nsg   = "workers", dir = "EGRESS", proto = "6", peer = local.anywhere, peer_type = "CIDR_BLOCK",
        ports = null, icmp = null, desc = "Workers to internet via NAT (image pulls from public registries)"
      }

      # ----- Benchmark VM --------------------------------------------------
      bench_in_ssh = {
        nsg   = "bench", dir = "INGRESS", proto = "6", peer = var.ssh_allowed_cidr, peer_type = "CIDR_BLOCK",
        ports = [22, 22], icmp = null, desc = "SSH from the operator CIDR"
      }
      bench_in_pmtu = {
        nsg   = "bench", dir = "INGRESS", proto = "1", peer = local.anywhere, peer_type = "CIDR_BLOCK",
        ports = null, icmp = [3, 4], desc = "Path MTU discovery"
      }
      bench_out_all = {
        nsg   = "bench", dir = "EGRESS", proto = "all", peer = local.anywhere, peer_type = "CIDR_BLOCK",
        ports = null, icmp = null, desc = "Benchmark VM outbound (API server, package repos, git)"
      }
    },
    # Public API endpoint only: explicitly listed client CIDRs.
    {
      for i, cidr in(var.api_endpoint_public ? var.api_allowed_cidrs : []) :
      "api_in_public_${i}_6443" => {
        nsg   = "api", dir = "INGRESS", proto = "6", peer = cidr, peer_type = "CIDR_BLOCK",
        ports = [6443, 6443], icmp = null, desc = "External client to public Kubernetes API endpoint"
      }
    },
  )

  nsg_ids = {
    api     = oci_core_network_security_group.api.id
    workers = oci_core_network_security_group.workers.id
    bench   = oci_core_network_security_group.bench.id
  }
}

resource "oci_core_network_security_group_security_rule" "this" {
  for_each = local.nsg_rules

  network_security_group_id = local.nsg_ids[each.value.nsg]
  direction                 = each.value.dir
  protocol                  = each.value.proto
  description               = each.value.desc
  stateless                 = false

  source           = each.value.dir == "INGRESS" ? each.value.peer : null
  source_type      = each.value.dir == "INGRESS" ? each.value.peer_type : null
  destination      = each.value.dir == "EGRESS" ? each.value.peer : null
  destination_type = each.value.dir == "EGRESS" ? each.value.peer_type : null

  dynamic "tcp_options" {
    for_each = each.value.proto == "6" && each.value.ports != null ? [each.value.ports] : []

    content {
      destination_port_range {
        min = tcp_options.value[0]
        max = tcp_options.value[1]
      }
    }
  }

  dynamic "icmp_options" {
    for_each = each.value.icmp != null ? [each.value.icmp] : []

    content {
      type = icmp_options.value[0]
      code = icmp_options.value[1]
    }
  }
}
