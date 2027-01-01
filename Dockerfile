FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY requirements-dev.txt /tmp/requirements-dev.txt
RUN apt-get update && apt-get install -y --no-install-recommends make git \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m pip install --disable-pip-version-check --no-cache-dir --no-deps \
       --only-binary=:all: --require-hashes -r /tmp/requirements-dev.txt
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1 RUFF_NO_CACHE=true
CMD ["make", "qa"]
