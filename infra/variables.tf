variable "image" {
  description = "The image to run: the notes service, tagged with a full commit SHA"
  type        = string
  default     = "ghcr.io/inf345/cp2-practice:37aeb5186d8f6f9c7f55c67ab8789d7d0ce9275d"
}

variable "internal_port" {
  description = "The port the service listens on inside the container - the contract's PORT"
  type        = number
  default     = 8080
}

variable "host_port" {
  description = "The port on the machine that runs Docker: http://localhost:<host_port>/healthz"
  type        = number
  default     = 8080
}

variable "restart_policy" {
  description = "What Docker does when the service exits: no, on-failure, always or unless-stopped"
  type        = string
  default     = "no"
}
