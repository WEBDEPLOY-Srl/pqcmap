# Contributing

Contributions are welcome. Open an issue or pull request on GitHub with a focused change and a clear description of its effect.

Before adding a check, read the [check guide index](docs/checks/README.md) and [tool contributor guide](docs/adding-a-tool.md). New checks require typed catalog rows, an emitting test for every reason, a complete check guide, an index row, updated goldens, and the relevant acceptance commands.

The core module uses the Go standard library only. Keep checks deterministic, preserve the closed reason sets, and add or update the corresponding operator documentation when catalog behavior changes. Never add real host names, private addresses, credentials, or scan results to the repository.

Before submitting, run:

```sh
GOTOOLCHAIN=local gofmt -w $(rg --files -g '*.go')
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -count=1 -race ./...
```

Use conventional commit subjects such as `fix: classify explicit TLS alerts`.
