#!/usr/bin/env bash
set -euo pipefail

# Provision k3s/k3d cluster + OpenFaaS gateway + FogGuard Helm chart
CLUSTER_NAME="${CLUSTER_NAME:-fogguard-dev}"
NAMESPACE="${NAMESPACE:-fogguard}"
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"

if command -v k3d >/dev/null 2>&1; then
  k3d cluster list | grep -q "${CLUSTER_NAME}" || \
    k3d cluster create "${CLUSTER_NAME}" --servers 1 --agents 2 --wait
elif ! kubectl cluster-info >/dev/null 2>&1; then
  echo "Neither k3d cluster nor active kubeconfig found." >&2
  exit 1
fi

kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "${NAMESPACE}" pod-security.kubernetes.io/enforce=restricted --overwrite
kubectl create namespace openfaas-fn --dry-run=client -o yaml | kubectl apply -f -

if command -v arkade >/dev/null 2>&1; then
  arkade install openfaas --wait
fi

helm upgrade --install fogguard "${ROOT_DIR}/deploy/helm/fogguard" \
  --namespace "${NAMESPACE}" \
  --set enforcement.activeMode=false \
  --wait

if command -v faas-cli >/dev/null 2>&1 && [[ -f "${ROOT_DIR}/deploy/k3s/openfaas-stack.yaml" ]]; then
  faas-cli deploy -f "${ROOT_DIR}/deploy/k3s/openfaas-stack.yaml" || true
fi

echo "FogGuard k3s deployment complete (default observe mode)."
