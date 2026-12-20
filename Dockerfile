# ReleaseGuard update server.
#
#   docker build -t releaseguard .
#   docker run -p 8000:8000 \
#     -v "$PWD/root.pem:/config/root.pem:ro" \
#     -v releaseguard-data:/data \
#     -e SCS_PASSPHRASE=... \
#     releaseguard
#
# The Root CA *certificate* is mounted read-only. The Root CA private key never goes
# near the server: it stays offline. SCS_PASSPHRASE unlocks the server's own audit
# signing key, which is created in /data on first start.

FROM python:3.12-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir --upgrade pip build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 releaseguard \
    && mkdir -p /data /config && chown releaseguard /data
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl
USER releaseguard
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["scs", "server", "run", "--host", "0.0.0.0", "--port", "8000", \
     "--root", "/config/root.pem", "--data-dir", "/data"]
