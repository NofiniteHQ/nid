.PHONY: test build lint

# Runs tests across the entire polyglot ecosystem simultaneously
test:
	@echo "🧪 Running Go SDK Tests..."
	cd go && go test -v ./...
	@echo "🧪 Running JS Monorepo Tests via Nx..."
	cd js && pnpm nx run-many -t test

# Compiles all production release targets
build:
	@echo "🛠️ Building Go targets..."
	cd go && go build ./...
	@echo "🛠️ Building JS targets via Nx..."
	cd js && pnpm nx run-many -t build

# Lints both codebases based on their language specifications
lint:
	@echo "🧹 Linting Go code..."
	cd go && go vet ./...
	@echo "🧹 Linting JS code via Nx..."
	cd js && pnpm nx run-many -t lint
