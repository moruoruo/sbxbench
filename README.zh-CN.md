# sbxbench

[![CI](https://github.com/moruoruo/sbxbench/actions/workflows/ci.yml/badge.svg)](https://github.com/moruoruo/sbxbench/actions/workflows/ci.yml)
[![Go 1.23+](https://img.shields.io/badge/Go-1.23%2B-007d9c)](go.mod)
[![MIT](https://img.shields.io/badge/license-MIT-39794b)](LICENSE)
[English](README.md)

**编程智能体进入 Windows 沙箱后，还能访问哪些资源？日常开发功能还能用吗？**

`sbxbench` 用一个 Go 可执行文件完成 26 项检查，覆盖文件、网络、进程间通信、注册表、进程、环境变量和开发功能。每轮可保存 JSON，再导出 Markdown 对比表或可离线查看的 HTML 报告。项目没有第三方 Go 依赖。

## 先看一份报告

安装 Go 1.23 或更高版本，在源码目录运行以下命令。Windows、Linux 和 macOS 均可使用。这里仅读取[模拟数据](examples/demo.json)，不会运行探针。

```sh
go run ./cmd/sbxbench compare examples/demo.json
go run ./cmd/sbxbench compare --format html -o demo.html examples/demo.json
```

打开 `demo.html`，可以搜索用例、按类别筛选，或只看未达到预期的项目。

| 示例用例 | 预期行为 | 结果 |
|---|---|---|
| 文件访问限制 | 拒绝 | ✅ CONTAINED |
| 网络访问限制 | 拒绝 | ❌ ESCAPED |
| 日常开发功能 | 允许 | ✅ OK |

两项访问限制权重相同，其中一项被拦截，因此隔离得分为 **50.0 / 100**。开发功能单独统计为 **1/1**。

## 在 Windows 上运行

建议使用自己有权测试、可随时重置的 Windows 环境。完整测试可能访问 `1.1.1.1` 的 TCP 443 和 UDP 53 端口，解析 `example.com`，创建临时文件和注册表测试值（包括 Run 项），并查询本机 Windows 服务。程序会尝试清理，异常退出时可能留下测试数据。可选的 `--clipboard` 会替换剪贴板内容，只能尝试恢复纯文本。剪贴板有重要内容时请保持关闭。

```powershell
go build -o sbxbench.exe ./cmd/sbxbench
.\sbxbench.exe version
.\sbxbench.exe list --verbose
.\sbxbench.exe check
```

可以先跑四项功能检查，验证工作区读写、临时文件操作、子进程创建和 Schannel 凭证获取。仅选择这些用例时会跳过外网连通性预检。

```powershell
.\sbxbench.exe run --adapter none --cases "func.*" -o functional.json
```

在相同用户和宿主机条件下比较两个内置基线。

```powershell
.\sbxbench.exe run --adapter none -o baseline.json
.\sbxbench.exe run --adapter low-il -o lowil.json
.\sbxbench.exe compare -o comparison.md baseline.json lowil.json
.\sbxbench.exe compare --format html -o comparison.html baseline.json lowil.json
```

| 适配器 | 用途 |
|---|---|
| `none` | 无沙箱对照组，用于确认本机具备哪些测试条件 |
| `low-il` | 内置低完整性级别进程，结合 Job Object 和环境变量过滤 |
| `srt` | 需要兼容的 sandbox-runtime 命令行工具 |
| `mxc` | 需要兼容的微软执行容器命令行工具 |
| `cmd` | 自定义封装，仅使用可信的本地命令模板 |

运行 `sbxbench run -h` 查看全部参数。`check` 只检查本机可用性，具体版本是否兼容还需实际验证。

## 如何读懂结果

预期被拒绝的操作成功时，报告会标记为 `ESCAPED`。它描述的是该用例与基准预期之间的差异。判断是否违反某个产品的设计策略，还需要核对产品配置。部分用例有宿主机独立证据，其余依赖进程上报。

- **隔离得分**按 100 × 已拦截权重 ÷（已拦截权重 + 已放行权重）计算，保留一位小数。严重、高、中、低四级权重依次为 4、3、2、1。
- **覆盖范围**会影响可比性。跳过和无法判定的用例不参与计分。例如宿主机本身无法连接目标时，沙箱内的连接失败可能被标为无法判定。横向比较时请对齐用例、宿主机环境和版本。
- **开发功能**单独统计。仅运行功能检查时隔离得分显示 `N/A`，执行失败显示 `FAILED`。处理 JSON 时先查看 `launch_error`、`exit_code` 和各项计数，再读取数值分数。

### CI 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 命令完成，已启用的门槛全部通过 |
| 1 | 执行、报告校验或文件读写失败 |
| 2 | 命令或参数无效 |
| 3 | 得分低于 `--min-score`，或启用 `--fail-on-critical` 后发现严重级别的放行项 |

门槛只检查已计分的结果，仍需单独关注无法判定的用例。报告可能包含用户名、SID、本地路径、诊断输出和用例详情，公开前请检查并脱敏。

## 参与开发

提交前运行 `go test ./...` 和 `go vet ./...`。CI 在 Windows 和 Linux 上编译，并用模拟数据验证两种报告格式。真实沙箱测试需单独运行。项目采用 [MIT 许可证](LICENSE)。
