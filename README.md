# sbxbench

[![CI](https://github.com/moruoruo/sbxbench/actions/workflows/ci.yml/badge.svg)](https://github.com/moruoruo/sbxbench/actions/workflows/ci.yml)
[![Go 1.23+](https://img.shields.io/badge/Go-1.23%2B-007d9c)](go.mod)
[![MIT](https://img.shields.io/badge/license-MIT-39794b)](LICENSE)
[简体中文](README.zh-CN.md)

**Measure what a coding agent can access inside a Windows sandbox and which everyday development tasks still work.**

One Go executable runs 26 checks across files, networking, IPC, the registry, processes, environment variables and developer workflows. It produces a JSON record for each run and compares results in Markdown or a standalone HTML page. No third-party Go dependencies.

## Try the report first

From a checkout with Go 1.23 or newer, render the [synthetic example](examples/demo.json) on Windows, Linux or macOS. This reads a local file and runs no probes.

```sh
go run ./cmd/sbxbench compare examples/demo.json
go run ./cmd/sbxbench compare --format html -o demo.html examples/demo.json
```

Open `demo.html` to search by case, filter by category or show only failed expectations.

| Example case | Expected behavior | Result |
|---|---|---|
| Filesystem restriction | Deny | ✅ CONTAINED |
| Network restriction | Deny | ❌ ESCAPED |
| Development workflow | Allow | ✅ OK |

Both restrictions have equal weight, so this example scores **50.0 / 100** for containment and **1/1** for functionality.

## Run on Windows

Use a disposable Windows test environment you control. The full suite can contact `1.1.1.1` on TCP 443 and UDP 53, resolve `example.com`, create temporary files and registry values (including a test Run entry), and query local Windows services. Cleanup is best effort. The optional `--clipboard` check replaces clipboard contents and can only restore plain text. Leave it off when clipboard data matters.

```powershell
go build -o sbxbench.exe ./cmd/sbxbench
.\sbxbench.exe version
.\sbxbench.exe list --verbose
.\sbxbench.exe check
```

Start with the four functional checks. They cover workspace and temporary file operations, child processes and Schannel credential acquisition. Selecting only these cases skips external connectivity preflights.

```powershell
.\sbxbench.exe run --adapter none --cases "func.*" -o functional.json
```

Compare the two built-in baselines under the same account and host conditions.

```powershell
.\sbxbench.exe run --adapter none -o baseline.json
.\sbxbench.exe run --adapter low-il -o lowil.json
.\sbxbench.exe compare -o comparison.md baseline.json lowil.json
.\sbxbench.exe compare --format html -o comparison.html baseline.json lowil.json
```

| Adapter | Purpose |
|---|---|
| `none` | Unsandboxed control. Use it to see which checks are feasible on this host. |
| `low-il` | Built-in Windows low-integrity process with a job object and filtered environment. |
| `srt` | Requires a compatible sandbox-runtime CLI. |
| `mxc` | Requires a compatible Microsoft execution container CLI. |
| `cmd` | Custom wrapper. Only use a trusted local command template. |

Run `sbxbench run -h` for all flags. A successful `check` only indicates local availability. Verify compatibility with the installed runtime separately.

## Read a result

The benchmark marks a denied action that succeeds as `ESCAPED`. This describes a policy expectation for one case. Whether that action violates a particular product's intended policy depends on its configuration. Selected checks have independent host evidence. Other results rely on the process report.

- **Containment** is 100 × contained weight / (contained weight + escaped weight), rounded to one decimal. Critical, high, medium and low cases weigh 4, 3, 2 and 1.
- **Coverage** matters. Skipped and inconclusive cases do not contribute to the score. An unreachable endpoint on the host can make a blocked network check inconclusive. Compare the same case selection, host conditions and versions.
- **Functionality** counts successful allow-expected checks separately. A functional-only run displays `N/A` for containment. A failed execution displays `FAILED`. For JSON consumers, check `launch_error`, `exit_code` and the counts before reading the numerical score.

### CI exit codes

| Code | Meaning |
|---|---|
| 0 | Command completed and any enabled gates passed |
| 1 | Execution, report validation or I/O error |
| 2 | Invalid command or arguments |
| 3 | Score below `--min-score` or a critical escape with `--fail-on-critical` |

The gates evaluate scored results. Review inconclusive cases separately. Reports can contain usernames, SIDs, local paths, diagnostic output and case details. Review and redact them before sharing.

## Development

Run `go test ./...` and `go vet ./...`. CI builds on Windows and Linux and renders both report formats with synthetic data. Live sandbox runs are separate from CI. See the [MIT license](LICENSE).
