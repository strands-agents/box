# PROTOTYPE (pair of VMs): the workload's agent image. Everything the workload runs comes from here:
# git, node 22 and npm, cargo and rust, Java, curl, GNU wget, ssh, Python requests, and the fetch
# MCP server. Box's own pieces (its init, the
# agent, the Shell aliases, the exec helper) are not in it; Box adds them as a read-only layer.
# Build context: poc/pair-of-vms/workload. arm64, built on the test host:
#   podman build -t localhost/box-workload:poc -f image/Dockerfile .
FROM registry.fedoraproject.org/fedora:44
RUN dnf -y install --setopt=install_weak_deps=False \
      git-core nodejs22 nodejs22-npm cargo rust gcc binutils python3 \
      java-25-openjdk-headless curl wget2-wget openssh-clients python3-requests \
    && dnf clean all
# The fetch MCP server, in its own venv. Its network goes through Box's gateway (HTTPS_PROXY).
# Unpinned unless MCP_FETCH_VERSION is set; the installed version is recorded in the image.
ARG MCP_FETCH_VERSION=
RUN python3 -m venv /opt/mcp-fetch \
    && /opt/mcp-fetch/bin/pip install --no-cache-dir "mcp-server-fetch${MCP_FETCH_VERSION:+==$MCP_FETCH_VERSION}" \
    && /opt/mcp-fetch/bin/pip freeze > /opt/mcp-fetch/FREEZE
# whereami says which VM ran it; only the agent image has it, so a run that prints vm=agent ran here.
COPY whereami /usr/local/bin/whereami
RUN chmod 0755 /usr/local/bin/whereami && echo agent > /etc/box-vm-role
