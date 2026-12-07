terraform {
  required_version = ">= 1.6.0"

  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.33"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.16"
    }
  }
}

provider "kubernetes" {
  config_path = var.kubeconfig_path
}

provider "helm" {
  kubernetes {
    config_path = var.kubeconfig_path
  }
}

resource "kubernetes_namespace" "fogguard" {
  metadata {
    name = var.namespace
    labels = {
      "app.kubernetes.io/part-of" = "fogguard"
      # Active IPS mode uses hostNetwork + CAP_NET_ADMIN (requires privileged PSS);
      # safe observe default enforces Kubernetes Restricted PSS.
      "pod-security.kubernetes.io/enforce" = var.enforcement_active_mode ? "privileged" : "restricted"
      "pod-security.kubernetes.io/audit"   = "restricted"
      "pod-security.kubernetes.io/warn"    = "restricted"
    }
  }
}

resource "helm_release" "fogguard" {
  name       = var.release_name
  namespace  = kubernetes_namespace.fogguard.metadata[0].name
  chart      = "${path.module}/../helm/fogguard"
  wait       = true
  timeout    = 300

  set {
    name  = "enforcement.activeMode"
    value = tostring(var.enforcement_active_mode)
  }

  set {
    name  = "osmotic.mode"
    value = var.osmotic_mode
  }
}
