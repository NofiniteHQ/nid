.PHONY: test build lint clean

test:
	cd go && GOWORK=off go test -race -count=1 ./...
	cd js && pnpm test

build:
	cd go && GOWORK=off go build ./...
	cd js && pnpm run typecheck && pnpm run build

lint:
	cd go && GOWORK=off go vet ./...
	cd js && pnpm run typecheck

clean:
	rm -rf dist js/dist
