#!/bin/sh
# Linux amd64. Download pinned clients to build/ only if absent.
set -eu
mkdir -p build/kube-tools
(
    cd build/kube-tools
    if [ ! -f kubectl ]; then
        curl -fsSL --retry 3 https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl -o kubectl.tmp
        mv kubectl.tmp kubectl
    fi
    if [ ! -f kubeconform-linux-amd64.tar.gz ]; then
        curl -fsSL --retry 3 https://github.com/yannh/kubeconform/releases/download/v0.7.0/kubeconform-linux-amd64.tar.gz -o kubeconform.tmp
        mv kubeconform.tmp kubeconform-linux-amd64.tar.gz
    fi
    sha256sum -c <<'HASHES'
a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989  kubectl
c31518ddd122663b3f3aa874cfe8178cb0988de944f29c74a0b9260920d115d3  kubeconform-linux-amd64.tar.gz
HASHES
    chmod +x kubectl
    tar -xzf kubeconform-linux-amd64.tar.gz kubeconform
)
build/kube-tools/kubectl kustomize deploy/kubernetes/ > build/kubernetes.yaml
build/kube-tools/kubeconform -strict -summary -kubernetes-version 1.35.0 build/kubernetes.yaml
