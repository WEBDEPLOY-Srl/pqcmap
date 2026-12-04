# Contributing

Contributions are welcome. Open an issue or pull request on GitHub with a focused change and a clear description of its effect.

The core module uses the Go standard library only. Keep checks deterministic, preserve the closed reason sets, and add or update the corresponding operator documentation when catalog behavior changes. Never add real host names, private addresses, credentials, or scan results to the repository.

Before submitting, run:

```sh
GOTOOLCHAIN=local gofmt -w $(rg --files -g '*.go')
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -count=1 -race ./...
```

Use conventional commit subjects such as `fix: classify explicit TLS alerts`.
