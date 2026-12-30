.PHONY: check generate verify
PLANTUML_JAR ?= /opt/plantuml.jar

# No local Go, protoc or npm required. Export only disposable build products.
check:
	docker build -f tools/check.Dockerfile --output type=local,dest=build .

generate:
	mkdir -p build/go build/python
	python -m grpc_tools.protoc -Iproto \
		--python_out=build/python --grpc_python_out=build/python \
		--go_out=paths=source_relative:build/go \
		--go-grpc_out=paths=source_relative:build/go proto/nids/v1/predict.proto

verify: generate
	go test -mod=readonly ./...
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o build/ml-nids-agent ./agent-go
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o build/ml-nids-analyzer ./analyzer-go
	PYTHONPATH=build/python python -m pytest -q analyzer/tests tests contracts
	python scripts/check_links.py
	mkdir -p build/diagrams
	java -Djava.awt.headless=true -jar "$(PLANTUML_JAR)" -failfast2 -tsvg -o "$(CURDIR)/build/diagrams" docs/*.puml docs/diagrams/*.puml
