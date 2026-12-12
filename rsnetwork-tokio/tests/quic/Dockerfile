# The rsnetwork image of the QUIC interop runner (N315). `run.sh` builds `quic_runner` as a static
# binary and puts it beside this file and `run_endpoint.sh` in the build directory, both executable:
# the legacy builder of Docker has no `COPY --chmod`.
FROM martenseemann/quic-network-simulator-endpoint:latest

COPY quic_runner run_endpoint.sh /

ENTRYPOINT [ "/run_endpoint.sh" ]
