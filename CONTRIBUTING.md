# Contributing

Open issues and pull requests on [GitHub](https://github.com/WEBDEPLOY-Srl/pqcmap), against `main`. The canonical source is maintained privately; maintainers port accepted changes to the canonical repository and close the pull request once the mirrored commit appears on `main`.

Before adding a check, read the [check guide index](docs/checks/README.md) and [tool contributor guide](docs/adding-a-tool.md). New checks require typed catalog rows, an emitting test for every reason, a complete check guide, an index row, updated goldens, and the relevant acceptance commands.

The core module uses the Go standard library only. Keep checks deterministic, preserve the closed reason sets, and add or update the corresponding operator documentation when catalog behavior changes. Never add real host names, private addresses, credentials, or scan results to the repository.

Use named types, typed constants, and validating parsers for closed value sets. Policy tests enforce enum and source rules; run `go test ./internal/policy -count=1` when changing these rules.

Before submitting, run:

```sh
GOTOOLCHAIN=local gofmt -w $(rg --files -g '*.go')
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test -count=1 -race ./...
```

Use conventional commit subjects such as `fix: classify explicit TLS alerts`.
