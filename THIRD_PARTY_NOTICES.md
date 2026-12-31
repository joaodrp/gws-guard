# Third-Party Notices

`gws-guard` is licensed under the MIT License (see `LICENSE`). Prebuilt release
binaries statically incorporate the Go standard library and the following
open-source Go modules (pinned in `go.mod` and `go.sum`):

| Module | License |
| --- | --- |
| Go standard library (`golang.org/x/*`: `net`, `oauth2`, `sync`, `sys`, `term`, `text`, `time`) | BSD-3-Clause |
| `github.com/BurntSushi/toml` | MIT |
| `github.com/modelcontextprotocol/go-sdk` | MIT / Apache-2.0 |
| `github.com/spf13/cobra`, `github.com/spf13/pflag`, `github.com/inconshreveable/mousetrap` | Apache-2.0 / BSD-3-Clause |
| `github.com/zalando/go-keyring`, `github.com/danieljoos/wincred`, `github.com/godbus/dbus/v5` | MIT / BSD-2-Clause |
| `github.com/google/jsonschema-go`, `github.com/yosida95/uritemplate/v3`, `github.com/segmentio/asm`, `github.com/segmentio/encoding` | MIT / BSD-3-Clause |
| `cloud.google.com/go/compute/metadata` | Apache-2.0 |

Full license texts for every pinned dependency are available in each upstream
module repository and in the Go module cache for the exact versions recorded in
`go.mod`.
