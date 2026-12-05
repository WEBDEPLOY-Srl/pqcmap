# Report formats

The `pqgrade-report/v1` schema is frozen at the 0.2.0 tag. After that tag, any field addition, enum extension, or removal requires `pqgrade-report/v2` and a new schema file. The `render` command accepts every report version it knows.

`cli.version` and `cli.commit` hold the build metadata. Override them with `-ldflags "-X github.com/WEBDEPLOY-Srl/pqgrade/cli.version=0.2.0 -X github.com/WEBDEPLOY-Srl/pqgrade/cli.commit=<commit>"` when building the embedding binary.

Local observations are closed until W2b audit shapes land; integrator extends before the 0.2.0 freeze. W1 must always emit `ehloExtensions` or `capabilities` arrays, including empty arrays.
