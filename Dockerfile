FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    python3 \
    iproute2 \
    procps \
    net-tools \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m botuser
USER botuser
WORKDIR /home/botuser
CMD ["/bin/bash", "-c", "echo 'Isolated environment ready.' && sleep infinity"]
