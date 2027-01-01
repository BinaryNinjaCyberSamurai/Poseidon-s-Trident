# Shortcuts for common jobs. Run "make" to list them.

.DEFAULT_GOAL := help
PYTHON ?= python3
VENV := .venv
BIN := $(VENV)/$(if $(filter Windows_NT,$(OS)),Scripts,bin)
COMPOSE := docker compose

.PHONY: help start run run-web run-server install-dev format format-check lint \
	security-scan test test-cov check docs docker-build docker-up docker-down docker-logs \
	docker-shell docker-clean frontend-install frontend-start frontend-build \
	frontend-test demo terraform-init terraform-validate terraform-plan \
	terraform-apply terraform-destroy lambda-package clean

help:
	@awk 'BEGIN {FS = ":.*## "} /^##@/ {printf "\n%s\n", substr($$0, 5)} \
		/^[a-z-]+:.*## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

##@ Use Trident
start: ## Prepare everything and start the web dashboard
	$(PYTHON) start.py

run: ## Prepare everything and start the desktop app
	$(PYTHON) start.py --desktop

run-web: ## Start the web dashboard without preparing anything
	$(BIN)/python app.py

run-server: ## Start the web dashboard with HTTPS
	$(BIN)/python server.py

##@ Work on the code
install-dev: ## Install everything that the tests and checks need
	$(PYTHON) -m venv $(VENV)
	$(BIN)/python -m pip install --disable-pip-version-check -r requirements-dev.txt

format: ## Format the Python code
	$(BIN)/python -m black .

format-check: ## Check the format without changing anything
	$(BIN)/python -m black --check .

lint: ## Look for mistakes in the Python code
	$(BIN)/python -m flake8

security-scan: ## Look for known problems in the packages that Trident uses
	$(BIN)/python -m pip_audit --no-deps --disable-pip -r requirements.txt \
		-r requirements-aws.txt -r requirements-databases.txt
	npm --prefix frontend audit

test: ## Run the Python tests
	$(BIN)/python -m pytest

test-cov: ## Run the Python tests and show what they don't cover
	$(BIN)/python -m pytest --cov --cov-report=term-missing

check: format-check lint test frontend-test ## Run every check except the security scan

docs: ## Update docs/api.md from the code
	$(BIN)/python tools/api_docs.py

##@ Docker
docker-build: ## Build the image
	$(COMPOSE) build

docker-up: ## Start Trident in the background and show the link to open
	$(COMPOSE) up --detach --wait
	@$(COMPOSE) logs --no-log-prefix webserver | grep -A 3 "is running" | tail -n 4

docker-down: ## Stop Trident and keep its data
	$(COMPOSE) down

docker-logs: ## Follow the log
	$(COMPOSE) logs --follow

docker-shell: ## Open a shell in the running container
	$(COMPOSE) exec webserver sh

docker-clean: ## Stop Trident and delete its data
	$(COMPOSE) down --volumes

##@ Dashboard
frontend-install: ## Install what the dashboard needs
	npm --prefix frontend ci

frontend-start: ## Show changes right away. Needs "make run-web" in another window
	npm --prefix frontend run dev

frontend-build: ## Build the dashboard that the server uses
	npm --prefix frontend run build

frontend-test: ## Check the types and run the dashboard's tests
	npm --prefix frontend run check
	npm --prefix frontend test

demo: ## Record the sample day again and build the online demo
	$(BIN)/python tools/record_demo.py
	npm --prefix frontend run build:demo

##@ AWS
terraform-init: ## Download what Terraform needs
	terraform init

terraform-validate: ## Check the Terraform files
	terraform fmt -check
	terraform validate

terraform-plan: ## Show what Terraform would change
	terraform plan

terraform-apply: ## Create the AWS resources. This costs money
	terraform apply

terraform-destroy: ## Delete the AWS resources, including the data on them
	terraform destroy

lambda-package: ## Build lambda.zip, which checks API Gateway requests
	rm -rf build/lambda lambda.zip
	$(PYTHON) -m pip install --quiet --target build/lambda --platform manylinux2014_x86_64 \
		--python-version 3.13 --only-binary :all: "$$(grep -i '^pyyaml==' requirements.txt)"
	cp lambda_function.py ids.py ids_config.yaml build/lambda/
	$(PYTHON) -c "import shutil; shutil.make_archive('lambda', 'zip', 'build/lambda')"

##@ Clean up
clean: ## Delete caches and build results, never your data
	rm -rf build lambda.zip .pytest_cache .coverage htmlcov frontend/build frontend/build-demo
	find . -name __pycache__ -not -path "./$(VENV)/*" -not -path "./frontend/*" -prune -exec rm -rf {} +
