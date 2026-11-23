FROM debian:trixie-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends suricata tcpdump python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/claims-sensor
COPY replay.py baseline.rules tuned.rules ./
ENTRYPOINT ["python3", "/opt/claims-sensor/replay.py"]
CMD ["/evidence/traffic.pcap", "/evidence/replay"]
