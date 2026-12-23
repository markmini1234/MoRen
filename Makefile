.PHONY: setup build test e2e benchmark dev start backup doctor toolchain toolchain-check

setup:
	./scripts/setup.sh

build:
	cd frontend && npm run build

test:
	cd backend && uv run pytest -q
	cd frontend && npm run build

e2e:
	cd frontend && npm run e2e

benchmark:
	cd backend && uv run python -m app.benchmark

backup:
	./scripts/backup.sh

doctor:
	./scripts/doctor.sh

toolchain:
	./scripts/install-toolchain.sh --all

toolchain-check:
	./scripts/doctor.sh

dev:
	./scripts/dev.sh

start:
	./start.sh
