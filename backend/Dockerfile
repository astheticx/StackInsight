FROM python:3.12-slim-bookworm

ARG TARGETARCH

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    HOME=/home/stackinsight

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

RUN set -eux; \
    osv_version=2.7.1; \
    case "${TARGETARCH}" in \
      amd64) osv_sha256=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 ;; \
      arm64) osv_sha256=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81 ;; \
      *) echo "Unsupported OSV-Scanner architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl --fail --silent --show-error --location \
      "https://github.com/google/osv-scanner/releases/download/v${osv_version}/osv-scanner_linux_${TARGETARCH}" \
      --output /tmp/osv-scanner; \
    echo "${osv_sha256}  /tmp/osv-scanner" | sha256sum --check --status; \
    install --mode=0755 /tmp/osv-scanner /usr/local/bin/osv-scanner; \
    rm /tmp/osv-scanner; \
    osv-scanner --version | grep -Fq "2.7.1"

RUN groupadd --system stackinsight \
    && useradd --system --gid stackinsight --create-home --home-dir /home/stackinsight stackinsight

COPY app ./app

USER stackinsight

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.getenv('PORT', '8000') + '/api/health', timeout=3)"

CMD ["sh", "-c", "exec uvicorn app.main:app --host \"${HOST:-0.0.0.0}\" --port \"${PORT:-8000}\""]
