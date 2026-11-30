terraform {
  required_version = ">= 1.5.0"

  required_providers {
    oci = {
      source = "oracle/oci"
      # Validated against 7.32.0. Record the exact version used for a run with
      # `terraform version -json` (the repo .gitignore excludes the lock file).
      version = "~> 7.32"
    }
  }
}
