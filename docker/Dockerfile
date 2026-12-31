# Imagen de tor-osint (CLI + interfaz web). Se ejecuta sin privilegios.
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /dist .

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TOR_OSINT_CONTAINER=1

# Dependencias con versión y hash fijados (docker/requirements.lock).
COPY docker/requirements.lock /tmp/requirements.lock
COPY --from=build /dist /tmp/dist
RUN pip install --no-cache-dir --no-compile --require-hashes -r /tmp/requirements.lock \
    && pip install --no-cache-dir --no-compile --no-deps /tmp/dist/*.whl \
    && rm -rf /tmp/dist /tmp/requirements.lock \
    && useradd --create-home --uid 10001 osint \
    && mkdir -p /work/data /work/results \
    && chown -R osint:osint /work

USER osint
WORKDIR /work
EXPOSE 8765

ENTRYPOINT ["tor-osint"]
CMD ["--help"]
