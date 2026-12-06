# One image for all roles: node agent, cluster controller, Security Manager.
#   node agent:   mdcsec agent run --config /etc/mdcsec/config.yaml   (needs root + host /proc, see deploy/k8s)
#   controller:   mdcsec controller run --config /etc/mdcsec/config.yaml
#   manager:      mdcsec manager serve --config /etc/mdcsec/config.yaml --grpc-port 9444
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels '.[server,grpc]'

FROM python:3.12-slim
LABEL org.opencontainers.image.title="mdc-security-agent" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="0.2.0"
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels \
    && useradd --uid 10001 --create-home --home-dir /var/lib/mdcsec mdcsec
WORKDIR /var/lib/mdcsec
USER 10001
ENTRYPOINT ["mdcsec"]
CMD ["--help"]
