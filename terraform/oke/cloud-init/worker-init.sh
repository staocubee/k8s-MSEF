#!/bin/bash
# Worker node start-up script (node pool metadata key user_data).
#
# OKE worker images run CRI-O with two unqualified search registries
# (container-registry.oracle.com, docker.io). CRI-O then refuses image names
# without a registry ("short name mode is enforcing ... ambiguous list") unless
# a built-in alias exists. The experiment manifests use Docker Hub short names
# (nginx:1.27.4, curlimages/curl, staocube/...), which containerd-based
# clusters resolve to docker.io. Make these nodes do the same, before the
# kubelet starts.
cat > /etc/containers/registries.conf.d/999-msef-docker-hub.conf <<'CONF'
unqualified-search-registries = ["docker.io"]
CONF
systemctl is-active --quiet crio && systemctl reload crio || true

# Default Kubernetes Engine logic. Do not modify.
curl --fail -H "Authorization: Bearer Oracle" -L0 http://169.254.169.254/opc/v2/instance/metadata/oke_init_script | base64 --decode >/var/run/oke-init.sh
bash /var/run/oke-init.sh
