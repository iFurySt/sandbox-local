## [2026-12-14 21:09] | Task: 修复 Windows 单文件删除后的权限清理

用户反馈单文件删除已生效，执行器却返回找不到文件。管理员后端原本按路径回收权限，文件移动后会遗漏原对象，也可能改写同名新文件。

Codex 在 `internal/backend/windows/backend.go` 中按本地 NTFS 卷和文件 ID 回收单文件及父目录元数据权限，复用 `ancestor_windows.go` 的单对象更新逻辑。清理失败仍上报并保留失败项供重试。同步更新 `docs/ARCHITECTURE.md`，在 `internal/backend/windows/invocation_acl_windows_test.go` 覆盖删除、移动、同名替换、重建、父目录改名、写入和清理重试。

2026-12-15 补充：Windows CI 暴露了空 DACL 目录授权失败和普通文件继承属性变化。无继承标记的目录授权继续按路径处理，文件及祖先元数据仍按对象身份清理。通过文件 ID 打开的句柄直接读取内核对象保存的 DACL，避免从缺失的父路径重建继承关系。用户目录复现了文件继承变化，修复后常规目录和用户目录回归各通过 10 轮；空 DACL 的原始拒绝仅在 CI 出现。
