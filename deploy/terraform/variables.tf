variable "kubeconfig_path" {
  description = "Path to kubeconfig for target k3s/Kubernetes cluster"
  type        = string
  default     = "~/.kube/config"
}

variable "namespace" {
  description = "Kubernetes namespace for FogGuard workloads"
  type        = string
  default     = "fogguard"
}

variable "release_name" {
  description = "Helm release name"
  type        = string
  default     = "fogguard"
}

variable "enforcement_active_mode" {
  description = "Explicit opt-in for active firewall enforcement (false keeps observe-only restricted security)"
  type        = bool
  default     = false
}

variable "osmotic_mode" {
  description = "Osmotic inference variant selector (auto, full, lite)"
  type        = string
  default     = "auto"

  validation {
    condition     = contains(["auto", "full", "lite"], var.osmotic_mode)
    error_message = "osmotic_mode must be one of: auto, full, lite."
  }
}
