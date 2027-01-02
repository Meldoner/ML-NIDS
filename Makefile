.PHONY: check generate verify
PLANTUML_JAR ?= /opt/plantuml.jar

# No local Go, protoc or npm required. Export only disposable build products.
check:
	docker build -f tools/check.Dockerfile --output type=local,dest=build .

generate:
	mkdir -p build/go build/python
	python -m grpc_tools.protoc -Icontracts/proto \
		--python_out=build/python --grpc_python_out=build/python \
		--go_out=paths=source_relative:build/go \
		--go-grpc_out=paths=source_relative:build/go contracts/proto/nids/v1/predict.proto

verify: generate
	go test -mod=readonly ./...
	CGO_ENABLED=0 go test -mod=readonly -c -trimpath -o build/rules.test ./cmd/analyzer
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o build/ml-nids-agent ./cmd/agent
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o build/ml-nids-analyzer ./cmd/analyzer
	PYTHONPATH=build/python python -m pytest -q tests
	python scripts/check_links.py
	mkdir -p build/diagrams
	java -Djava.awt.headless=true -jar "$(PLANTUML_JAR)" -failfast2 -tsvg -o "$(CURDIR)/build/diagrams" docs/diagrams/*.puml docs/diagram.puml docs/class.puml

.PHONY: check-dashboard
check-dashboard: check
	python -m scripts.verify_dashboard

.PHONY: check-storage
check-storage: check
	python -m scripts.verify_storage

.PHONY: check-access
check-access: check
	python -m scripts.verify_access

.PHONY: check-workspace
check-workspace: check
	python -m scripts.verify_workspace

.PHONY: check-monitoring
check-monitoring: check
	python -m scripts.verify_monitoring

# Use cached inputs unless the caller explicitly requests missing captures.
fetch_flag = $(if $(filter 1,$(FETCH)),--fetch)

.PHONY: check-replay check-training check-coursework
check-replay: check
	python -m scripts.captures $(fetch_flag)
	python -m scripts.verify_agent > build/go-agent.json
	python -m scripts.verify_analyzer > build/scan.json

check-training: check
	PYTHONPATH=build/python python -m ml.training.prepare $(fetch_flag)
	diff -u docs/experiments/training.json build/training/report.json

check-coursework: build/models-early.zip check
	PYTHONPATH=build/python OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 GOMAXPROCS=2 \
		python -m scripts.compare_coursework $(fetch_flag)
	sha256sum build/coursework-23/summary.json

.PHONY: windows-training windows-transfer windows-slow windows-early windows-compare
windows-compare:
	python3 -m scripts.pack_compare

windows-early:
	python3 -m scripts.pack_training --early

windows-slow:
	python3 -m scripts.pack_training --slow

windows-transfer:
	python3 -m scripts.pack_training --transfer

windows-training:
	docker build -f tools/check.Dockerfile --target windows-binaries --output type=local,dest=build/win-amd64 .
	python3 -m scripts.pack_training

.PHONY: images check-compose check-kubernetes
NIDS_VERSION ?= 0.16.7
images: check
	@set -e; for target in ml analyzer web migrate agent; do \
		docker build -f tools/check.Dockerfile $(if $(ML_RUNTIME),--build-arg ML_RUNTIME) --target $$target -t ml-nids/$$target:$(NIDS_VERSION) .; \
	done

check-compose: images
	NIDS_VERSION=$(NIDS_VERSION) python -m scripts.verify_compose

check-kubernetes:
	./scripts/check_kubernetes.sh
