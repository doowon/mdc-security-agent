PYTHON ?= python3
IMAGE  ?= mdcsec:0.2.0

.PHONY: install dev lint test cov proto policies demo image clean

install:
	$(PYTHON) -m pip install .

dev:
	$(PYTHON) -m pip install -e '.[dev]'

lint:
	ruff check src tests

test:
	$(PYTHON) -m pytest

cov:
	$(PYTHON) -m pytest --cov=mdcsec --cov-report=term-missing

# Regenerate the gRPC stubs after editing src/mdcsec/proto/agent.proto
proto:
	$(PYTHON) -m grpc_tools.protoc -I src --python_out=src --grpc_python_out=src src/mdcsec/proto/agent.proto

# Regenerate the reference policies shipped in policies/
policies:
	mdcsec policy render --out policies --namespace ai-workloads

# End-to-end demo on synthetic images (no network needed)
demo:
	mkdir -p out
	mdcsec demo out/leaky.tar
	mdcsec demo out/clean.tar --clean
	mdcsec dataset seed --db out/vulndb.sqlite
	-mdcsec scan out/leaky.tar --db out/vulndb.sqlite --no-trivy --no-git-secrets
	mdcsec gate keygen --name mdc-a --out out/keys
	mdcsec gate precheck --image out/clean.tar --service llm-infer --mdc mdc-a --target mdc-b \
		--key out/keys/mdc-a.key.pem --no-trivy --out out/attestation.json
	mdcsec gate verify --image out/clean.tar --attestation out/attestation.json --trust out/keys \
		--mdc mdc-b --no-trivy

image:
	docker build -f deploy/docker/Dockerfile -t $(IMAGE) .

clean:
	rm -rf out build dist .pytest_cache .ruff_cache .coverage htmlcov src/*.egg-info
