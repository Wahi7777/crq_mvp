FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=7860 \
    PIP_NO_CACHE_DIR=off \
    PIP_DISABLE_PIP_VERSION_CHECK=on \
    PIP_DEFAULT_TIMEOUT=100 \
    GOPATH=/root/go \
    PATH="/root/go/bin:${PATH}"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    git \
    golang-go \
  && rm -rf /var/lib/apt/lists/*

# Install Go-based passive reconnaissance tools
RUN go install -v github.com/owasp-amass/amass/v4/...@latest \
  && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest \
  && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest || true

# Best-effort build-time verification (non-fatal)
RUN which amass && amass -version || true
RUN which httpx && httpx -version || true

COPY pyproject.toml README.md ./
COPY app ./app

RUN pip install --upgrade pip \
  && pip install "uvicorn[standard]" "fastapi" \
  && pip install -e .

EXPOSE ${PORT}

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"]

