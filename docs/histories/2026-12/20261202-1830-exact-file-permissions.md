## [2026-12-02 18:30] | Task: exact file permissions

### Changes

- Added SDK `FileMask`, `ReadMasks`, and `WriteMasks` so an otherwise protected directory can expose only explicitly named, existing canonical regular files.
- Implemented the policy on macOS Seatbelt using `vnode-type REGULAR-FILE`. Read exceptions remain exact files; write exceptions permit only `file-write-data`, not create, rename, remove, or metadata changes.
- Added exact, directory-only ancestor metadata access for approved files, preserving path traversal without granting directory content reads.
- Kept hard `ReadDeny` and `WriteDeny` dominant and composed nested masks as an intersection.
- Added `CapabilityReport.ExactFilePermissions`; macOS probes the native filter once per process, while unsupported backends and the noop/best-effort fallback reject a request using file masks.
- Write-mask exceptions now also receive exact `file-read-metadata` on the approved regular file and its ancestors through the mask root. This supports write-only tools that preflight with `lstat`, without allowing file contents or directory enumeration; hard `ReadDeny` still suppresses that metadata access.

### Verification

- `go test ./...` passed in a detached External acceptance workspace.
- macOS Seatbelt regressions cover allowed and sibling/child-denied reads, content-only writes, write-only metadata preflight, hard deny priority, nested masks, symlink and directory replacement after profile preparation, and the public SDK path.

元数据预检现在只为最终允许的文件生成规则，同时核对嵌套读掩码和显式禁写路径。已存在的子目录也可作为单次范围授权，目录本身与其后代受到同一掩码、硬拒绝和对象类型约束。
