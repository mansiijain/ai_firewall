output "namespace" {
  description = "Provisioned FogGuard namespace"
  value       = kubernetes_namespace.fogguard.metadata[0].name
}

output "helm_release_status" {
  description = "Deployed Helm release status"
  value       = helm_release.fogguard.status
}
