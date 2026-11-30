# Authentication comes from the standard OCI CLI config file (~/.oci/config)
# using the profile named in var.oci_config_profile. No credentials are stored
# in this module or in its variables.
provider "oci" {
  region              = var.region
  config_file_profile = var.oci_config_profile
}

# IAM writes (dynamic group, policy) must go to the tenancy home region.
# Only used when var.create_instance_principal_policy = true.
provider "oci" {
  alias               = "home"
  region              = coalesce(var.home_region, var.region)
  config_file_profile = var.oci_config_profile
}
