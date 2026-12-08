# PROTOTYPE (pair of VMs): the minimal default agent image, used when the operator names none.
# A shell, coreutils, CA certificates and git; nothing else. Box adds its own read-only layer.
#   podman build -t localhost/box-default:poc agent-vm/default-image
FROM docker.io/library/debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash coreutils ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
