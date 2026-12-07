#!/usr/bin/env bash
set -euo pipefail

# Smoke test & pod/edge failover verification in k3s
NAMESPACE="${NAMESPACE:-fogguard}"
PF_LOG="$(mktemp)"
PF_PID=""
cleanup() {
  if [[ -n "${PF_PID}" ]]; then
    kill "${PF_PID}" >/dev/null 2>&1 || true
  fi
  rm -f "${PF_LOG}"
}
trap cleanup EXIT

kubectl -n "${NAMESPACE}" rollout status deployment/fogguard-api --timeout=120s
kubectl -n "${NAMESPACE}" rollout status deployment/fogguard-enforcer --timeout=120s
kubectl -n "${NAMESPACE}" port-forward svc/fogguard-api 18000:8000 >"${PF_LOG}" 2>&1 &
PF_PID=$!

for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:18000/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

curl -fsS http://127.0.0.1:18000/healthz
curl -fsS http://127.0.0.1:18000/ready
curl -fsS -X POST http://127.0.0.1:18000/api/v1/flows/replay \
  -H 'Content-Type: application/json' -d '{"count":5,"osmotic_mode":"auto"}'

# Pod failover verification: delete API pod and confirm automatic replacement recovers cleanly
kubectl -n "${NAMESPACE}" delete pod -l app.kubernetes.io/component=control-plane --wait=true
kubectl -n "${NAMESPACE}" rollout status deployment/fogguard-api --timeout=120s
echo "k3s smoke and failover check passed cleanly."
