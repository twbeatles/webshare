# WebShare Pro: Go core (multi-stage) + Python runtime.
# The Go binary lands at /app/webshare-core, where find_binary() resolves it
# via the working directory (PROJECT_AUDIT ISSUE-001).

FROM golang:1.27 AS gobuild

WORKDIR /src

COPY go-core/go.mod go-core/go.sum ./
RUN go mod download

COPY go-core/ ./

RUN CGO_ENABLED=0 go build -trimpath -o /out/webshare-core ./cmd/webshare-core


FROM python:3.15-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ffmpeg \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY . /app

COPY --from=gobuild /out/webshare-core /app/webshare-core
RUN chmod +x /app/webshare-core

VOLUME ["/data"]

EXPOSE 5000

CMD ["python", "docker_entrypoint.py"]
