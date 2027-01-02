ARG ML_RUNTIME=ml-deps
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
RUN pip install --no-cache-dir -r tools/requirements.lock && pip check
COPY --from=go-tools /usr/local/go /usr/local/go
COPY --from=go-tools /go/bin/ /usr/local/bin/

FROM node:24.24.0-bookworm-slim AS web-build
WORKDIR /work/web
COPY web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM tools AS verify
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY tools/training-requirements.txt tools/model-requirements.txt tools/
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir --only-binary=:all: -r tools/model-requirements.txt && pip check
COPY . .
# Keep temporary object files and the disposable Go cache off the host disk.
RUN --network=none --mount=type=tmpfs,target=/spool-test,size=65536 \
    --mount=type=tmpfs,target=/root/.cache/go-build \
    GOTMPDIR=/root/.cache/go-build TEST_SPOOL_TMPFS=/spool-test make verify

FROM verify AS cross
ENV GOOS=windows GOARCH=amd64 CGO_ENABLED=0
RUN --network=none go build -mod=readonly -trimpath -ldflags="-s -w" -o build/ml-nids-agent.exe ./cmd/agent && \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o build/ml-nids-analyzer.exe ./cmd/analyzer

FROM scratch AS windows-binaries
COPY --from=cross /work/build/*.exe /
COPY --from=cross /work/build/python/nids/v1/predict_pb2.py /python/nids/v1/

# Deployment targets consume only the outputs of this build.
FROM python:3.13.1-slim-bookworm AS ml-deps
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
COPY tools/model-requirements.txt tools/training-requirements.txt tools/requirements.lock /tmp/
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/* && \
    grep -Eh '^(numpy|scipy|joblib|scikit-learn|lightgbm|grpcio|protobuf)==' /tmp/*requirements* > /tmp/serve.txt && \
    pip install --no-cache-dir --only-binary=:all: -r /tmp/serve.txt && pip check

# An explicitly selected local ML-NIDS runtime must match the pinned environment.
FROM ${ML_RUNTIME} AS ml
WORKDIR /app
RUN --network=none --mount=type=bind,source=tools,target=/pins python - <<'PY'
from importlib.metadata import version
from pathlib import Path
import sys
if sys.version_info[:3] != (3, 13, 1):
    raise SystemExit("different Python runtime")
pins = {}
for name in ("model-requirements.txt", "training-requirements.txt", "requirements.lock"):
    source = Path("/pins", name)
    if not Path("/tmp", name).is_file() or source.read_bytes() != Path("/tmp", name).read_bytes():
        raise SystemExit("different dependency list: " + name)
    pins.update(line.split("==") for line in source.read_text().splitlines() if "==" in line)
for package in ("numpy", "scipy", "joblib", "scikit-learn", "lightgbm", "grpcio", "protobuf"):
    if version(package) != pins[package]:
        raise SystemExit("different installed version: " + package)
PY
COPY --from=verify /work/build/python/nids/ nids/
COPY ml/features.py ml/
COPY ml/service/ ml/service/
USER 10001:10001
ENTRYPOINT ["python", "-m", "ml.service"]
CMD ["--models", "/models/model.zip"]

FROM postgres:17.12-alpine AS migrate
COPY migrations/ /migrations/
COPY deploy/migrate.sh /migrate.sh
USER 10001:10001
ENTRYPOINT ["/bin/sh", "/migrate.sh"]

FROM nginx:1.28.2-alpine AS web
COPY deploy/nginx.conf /etc/nginx/nginx.conf
COPY --from=web-build /work/web/dist/ /ui/
USER 10001:10001
ENTRYPOINT ["nginx", "-g", "daemon off;"]

FROM scratch AS agent
COPY --from=verify /work/build/ml-nids-agent /agent
USER 10001:10001
ENTRYPOINT ["/agent"]

FROM scratch AS analyzer
COPY --from=verify /work/build/ml-nids-analyzer /analyzer
COPY --from=web-build /work/web/dist/ /build/web/
USER 10001:10001
WORKDIR /queue
ENTRYPOINT ["/analyzer"]
CMD ["-listen", ":8443", "-web", "/build/web"]

FROM scratch AS artifacts
COPY --from=verify /work/build/ /
COPY --from=web-build /work/web/dist /web
