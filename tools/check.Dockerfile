FROM golang:1.26.12-bookworm AS go-tools
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 && \
    go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2

FROM python:3.12.13-slim-bookworm AS tools
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH="/usr/local/go/bin:${PATH}" PLANTUML_JAR=/opt/plantuml.jar
RUN apt-get update && apt-get install -y --no-install-recommends \
    default-jre-headless graphviz fonts-dejavu-core make ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN python -c "import urllib.request; urllib.request.urlretrieve('https://repo.maven.apache.org/maven2/net/sourceforge/plantuml/plantuml/1.2026.10/plantuml-1.2026.10.jar', '/opt/plantuml.jar')" && \
    echo "71972b58fe9208a78bbed614c806042b8404ca5f24022581d986bd9a1cc9463e  /opt/plantuml.jar" | sha256sum -c -
WORKDIR /work
COPY tools/requirements.lock tools/
COPY agent/requirements.txt agent/
COPY analyzer/requirements*.txt analyzer/
RUN pip install --no-cache-dir -r tools/requirements.lock -r agent/requirements.txt -r analyzer/requirements-dev.txt && pip check
COPY --from=go-tools /usr/local/go /usr/local/go
COPY --from=go-tools /go/bin/ /usr/local/bin/

FROM node:24.24.0-bookworm-slim AS web
WORKDIR /work/web
COPY web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
COPY contracts/examples/episode.json /work/contracts/examples/
RUN npm run build

FROM tools AS verify
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN --network=none make verify

FROM scratch AS artifacts
COPY --from=verify /work/build/ /
COPY --from=web /work/web/dist /web
