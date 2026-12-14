## [2026-12-14 21:09] | Task: 修复 Windows 单文件删除后的权限清理

用户反馈单文件删除已生效，执行器却返回找不到文件。管理员后端原本按路径回收权限，文件移动后会遗漏原对象，也可能改写同名新文件。

Codex 在 `internal/backend/windows/backend.go` 中按本地 NTFS 卷和文件 ID 回收单文件及父目录元数据权限，复用 `ancestor_windows.go` 的单对象更新逻辑。清理失败仍上报并保留失败项供重试。同步更新 `docs/ARCHITECTURE.md`，在 `internal/backend/windows/invocation_acl_windows_test.go` 覆盖删除、移动、同名替换、重建、父目录改名、写入和清理重试。
