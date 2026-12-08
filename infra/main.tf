# The Docker daemon on this machine. Where it is (a Unix socket, a Windows named pipe,
# DOCKER_HOST) is a fact about the machine, so it is not written here.
provider "docker" {}

resource "docker_image" "app" {
  name         = var.image
  platform     = "linux/amd64" # what CI builds; Apple-silicon Macs emulate it
  keep_locally = true          # destroy removes the container, not the image
}

resource "docker_network" "app" {
  name = "inf345-net"
}

resource "docker_container" "app" {
  name    = "inf345-app"
  image   = docker_image.app.image_id
  restart = var.restart_policy
  env     = ["PORT=${var.internal_port}"]

  ports {
    internal = var.internal_port
    external = var.host_port
  }

  networks_advanced {
    name = docker_network.app.name
  }
}
