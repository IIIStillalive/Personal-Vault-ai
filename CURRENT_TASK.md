# CURRENT_TASK — M4：端到端测试与独立代码审查

> 分支：`feat/m4-tests-review`（基于 `master` 合并提交 `04b07fe`）
> 对应 [TASK.md](TASK.md) 中的 `M4` 大阶段，严格遵守 [SPEC.md](SPEC.md) 第 6 节验收标准与 [AGENTS.md](AGENTS.md) 规范。

## 小阶段拆解

### M4.1 编写并实测端到端集成测试 `tests/e2e_smoke.sh`
- **目标文件路径**：
  - `tests/e2e_smoke.sh`（新建，LF 换行）
- **变更范围**：
  - 在具备 `/dev/fuse` 与 `gocryptfs` 的环境中运行（如 WSL2），**默认在 `/tmp` 原生 ext4 目录**创建测试保险箱与挂载点，并通过 `trap cleanup EXIT` 确保无论成败均释放占用进程、卸载挂载点并清理临时目录。
  - 可通过环境变量 `FVAULT_BIN` 指定二进制路径（默认 `<repo_root>/build/fvault`）。
  - 完整覆盖 `SPEC.md` §6.2 验收场景：
    1. **创建与加密**：`fvault init` 成功生成 `cipher/gocryptfs.conf` 与 `vault.meta`，权限为 `0700`/`0600`；`status` 为 `LOCKED`。
    2. **错口令拦截**：`fvault open` 输入错误口令被拒绝（退出码 `3`），挂载点为空，`status` 仍为 `LOCKED`。
    3. **正常使用**：`fvault open` 输入正确口令成功挂载，`status` 为 `UNLOCKED`；重复 `open` 幂等返回 `0`；新建、编辑、复制、删除含中文名和敏感关键字的文本文件与随机二进制文件，记录 `sha256sum`。
    4. **占用保护验证**：启动后台子进程持有挂载点内打开文件（或 `cd` 进挂载点 `sleep`），执行 `fvault lock`，断言返回非零码（`4` / `MountBusy`）且输出占用进程提示而非静默失败；结束占用进程后继续。
    5. **一键锁定与防读取验证**：执行 `fvault lock` 成功卸载，`status` 为 `LOCKED`，挂载点为空，在 `cipher/` 下执行 `grep -rn` 与 `strings` 验证磁盘上不存在明文敏感关键字；重复 `lock` 幂等返回 `0`。
    6. **二次解锁完整性**：重新 `fvault open`，校验此前保存的文件 `sha256sum` 完全一致。
    7. **再次锁定清理**：完成校验后再次 `fvault lock` 并清理临时目录。
- **验证命令（WSL2）**：
  ```bash
  cmake -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build -j
  ctest --test-dir build --output-on-failure
  bash tests/e2e_smoke.sh
  ```

### M4.2 独立代码审查与人工审批
- **目标文件**：`.review/latest.md`
- **变更范围**：独立审查 `tests/e2e_smoke.sh`（真实行号），确认无残留资源/伪断言/硬编码口令外泄至参数或磁盘文件（测试口令仅通过 `printf '%s\n' ... | fvault ...` 管道传入），通过后由开发者批准收官 M4 并进入 M5（`README.md`）。
