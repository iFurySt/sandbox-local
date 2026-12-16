## [2026-12-16 18:30] 减少 Windows 临时账户防火墙规则的创建和清理耗时

提权后端在 offline 和 allowlist 模式下优先通过 Windows Firewall COM 接口操作本次临时账户的出站阻断规则，避免每次调用启动两个 PowerShell 进程。原生操作失败时回退到 PowerShell，创建均失败则不启动命令。清理时允许规则已不存在，其他错误向上返回。

回归覆盖回退、取消、创建失败、重复删除和实际网络阻断。AppContainer、代理和文件权限策略保持不变。
