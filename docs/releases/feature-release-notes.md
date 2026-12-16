# 功能发布记录

## 2026-04

| 日期 | 功能域 | 用户价值 | 变更摘要 |
| --- | --- | --- | --- |
| 2026-04-08 | 模板仓库 | 提供了一套可直接用于新项目启动的 Agent-first 基础模板。 | 补齐了 AGENTS 入口、execution plan、history、release note、CI/CD 和供应链安全骨架。 |
| 2026-04-21 | sandbox runtime | 提供首个可运行的 Go/Cobra sandbox-local CLI 与 SDK 骨架。 | 新增 macOS Seatbelt、Linux bubblewrap 最小后端，Windows capability 诊断，policy 示例、单元测试和 Apache-2.0 许可。 |
| 2026-04-21 | sandbox runtime | 支持 macOS/Linux 的网络 allowlist，并产出真实跨平台 CLI 归档。 | 新增 host-managed HTTP/HTTPS proxy、Linux UDS bridge + seccomp wrapper，并把 release 打包切换为 darwin/linux/windows arm64/amd64 二进制。 |
| 2026-04-21 | sandbox runtime | Windows 后端从 noop smoke 推进到真实本机策略实现，并暴露当时的启动兼容性风险。 | 新增 Windows local-user 后端，支持 ACL 文件读写策略、Job Object 进程树清理、offline/open 网络模式；UTM Windows arm64 复验发现备用凭据启动部分系统程序会返回 `0xC0000142`，该问题已在 2026-04-22 的后续迭代中解决。 |
| 2026-04-22 | sandbox runtime | Windows 后端避开 UTM/SSH service 下备用凭据直启 `0xC0000142`，恢复真实 E2E。 | Windows runner 改为持久 disabled `sandboxlocal` identity + 一次性 Scheduled Task；验证 ACL read/write deny、offline/open 网络和 cleanup，无新增 `sbx*` 临时用户。 |
| 2026-04-22 | sandbox runtime | 三端 SDK 调用链路具备可重复 E2E，Windows setup/allowlist 进入闭环。 | 新增 SDK `Setup`、CLI `setup windows`、helper binary resolution、Windows host-proxy + per-user firewall allowlist、`tests/e2e` 和 `scripts/e2e-sdk.{sh,ps1}`；macOS/Linux/Windows 均验证文件隔离、offline、allowlist 允许/拒绝和直连绕过阻断。 |

## 2026-06

| 日期 | 功能域 | 用户价值 | 变更摘要 |
| --- | --- | --- | --- |
| 2026-06-23 | sandbox runtime SDK | Go 使用方可以直接 import SDK，并用自己的应用二进制承接 sandbox helper 模式。 | 新增 `sandbox.MaybeRunHelper` / `RunHelper`、统一 `__sandbox-local-helper` 内部协议、保留 CLI hidden helper commands，并新增可复制的 `examples/quickstart` 独立 Go module。 |

## 2026-09

| 日期 | 功能域 | 用户价值 | 变更摘要 |
| --- | --- | --- | --- |
| 2026-09-18 | Windows sandbox | Windows 的 workspace 写权限成为严格 allow-list，并且取消或失败后仍执行完整 cleanup。 | 每次 `Run` 使用随机 capability SID 与 capability + runner + logon + Everyone restricting SIDs 的 `WRITE_RESTRICTED` token，并排除内置 Users 组；修正 write deny mask 避免阻断只读访问；cleanup 改用 detached context；capability 检查保留底层错误。 |

## 2026-10

| 日期 | 功能域 | 用户价值 | 变更摘要 |
| --- | --- | --- | --- |
| 2026-10-28 | Windows sandbox | 普通用户无需管理员初始化即可执行受限命令。 | 新增 AppContainer、restricted-token deny、局部 ACL 和进程树回收；支持 offline/open，拒绝 allowlist，保留交互式会话及文件可读性要求；提权 local-user 后端继续使用原流程。 |

## 2026-11

| 日期 | 功能域 | 用户价值 | 变更摘要 |
| --- | --- | --- | --- |
| 2026-11-23 | Windows sandbox | 同一工作目录中的受限长命令不再阻塞短命令，输出可以在执行中读取。 | 每次执行使用独立账户和 capability SID；缩短 ACL 临界区并按调用回滚；免 profile broker 使用独立桌面、隔离环境与 Job Object，保留文件和网络限制及进程树清理。 |
| 2026-11-24 | Windows sandbox | 启用密码复杂度策略时，临时执行账户可以正常创建。 | 生成口令避开账户显示名片段，保留随机强度；增加原生账户创建和确定性密码规则回归。 |
| 2026-11-17 | macOS sandbox | Seatbelt 策略不再落盘为临时文件。 | 通过 `/usr/bin/sandbox-exec -p` 内联传递完整策略，保留文件访问限制；策略受 macOS 进程参数大小上限约束。 |
| 2026-11-03 | Windows sandbox | 只读工作目录中的命令恢复执行，输入输出和取消过程保持完整。 | 将任务通信移出业务目录，使用受保护的原生 broker 传递字节流并回收进程树；补充特殊字符、权限、退出码、并发和生命周期回归。 |
| 2026-11-02 | Windows sandbox | 管理员后端的成功命令不再因 Go 调度切换线程而在 cleanup 时返回 mutex 所有权错误。 | 将原命名 mutex 的获取和释放绑定到同一所有者线程，保留互斥及文件、账户和网络隔离策略，补充 Windows 原生回归测试。 |
| 2026-11-03 | Windows sandbox | 提权后端中的 Node/npm 可以解析私有目录下的运行时路径。 | 临时开放父目录属性与遍历，禁止旁支数据访问；单对象 DACL 更新避免递归扫描，清理恢复原始继承标志。 |
| 2026-11-03 | Windows sandbox | 超时、取消后不再因文件句柄延迟关闭而残留空通信目录。 | 对可恢复的目录删除冲突做最多两秒重试，遵循调用方取消，保留永久错误；增加离线生命周期回归。 |

## 2026-12

| 日期 | 功能域 | 用户价值 | 变更摘要 |
| --- | --- | --- | --- |
| 2026-12-16 | Windows sandbox | 缩短管理员模式下离线和网络白名单任务的启动与清理时间。 | 优先通过 Windows 防火墙原生接口管理临时账户的出站规则，失败时回退到 PowerShell。 |
| 2026-12-16 | Windows sandbox | 缩短使用大型只读运行时目录时的命令启动和清理时间。 | SDK 调用方可用 `ReadOnlyRuntime` 标记目录。仅当原策略对该目录允许读取、禁止写入且无其他规则时，两个 Windows 后端才合并 ACL 写入。 |
| 2026-12-14 | Windows sandbox | 删除单独授权的文件后，命令能正确返回成功。同名重建的文件保留自己的权限。 | 管理员后端按本地 NTFS 卷和文件 ID 回收临时权限，文件移动后仍能定位原对象，真实的清理错误继续上报。 |
