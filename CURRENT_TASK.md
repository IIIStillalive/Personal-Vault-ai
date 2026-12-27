# CURRENT_TASK — M5：项目文档

> 分支：`feat/m5-docs`（基于 `master` 合并提交 `9de5afd`）
> 对应 [TASK.md](TASK.md) 中的 `M5` 大阶段。

## 小阶段拆解

### M5.1 编写 `README.md`
- **目标文件路径**：
  - `README.md`（新建）
- **变更范围**：
  - **功能简介**：离线 Linux 文件保险箱 `fvault`（C++17 + `gocryptfs`，全程 rootless）。
  - **环境依赖与安装**：Ubuntu/Debian/WSL2 安装命令（`gocryptfs`、`fuse3`、`psmisc`、`cmake`、`g++`），注明 WSL2 下建议将保险箱数据与挂载点放在原生 ext4 目录（如 `~/` 或 `/tmp/`）以保证权限与 I/O 语义正确。
  - **编译与测试命令**：精确对齐 `CMakeLists.txt`、`ctest`（`test_m1_modules`、`test_vault_manager`）与 `bash tests/e2e_smoke.sh`。
  - **CLI 使用示例与退出码表**：`init` / `open` / `lock` / `status`（含 `--mount`）与实际退出码（`0`/`1`/`2`/`3`/`4`，核对 `src/main.cpp`）。
  - **架构与安全设计简述**：目录结构（含 `include/fvault/sys_utils.hpp`）、`VaultManager` + `IVaultBackend` 解耦、核心安全机制（无回显、`SecureString` + `mlock` + `explicit_bzero`、`prctl(PR_SET_DUMPABLE, 0)`、`fork`/`execvp`/`pipe` 禁 Shell、`vault.meta` 原子写入与 `O_EXCL|O_NOFOLLOW`、`/proc/self/mounts` 状态机、占用进程检测）以及 AI 辅助开发与独立审查流程简述（契合复试展示需求）。
- **验证命令**：核查文中所有命令、路径、文件名、退出码与仓库真实代码 100% 一致；严禁虚构功能或未实现特性。

### M5.2 独立文档审查与人工审批
- **目标文件**：`.review/latest.md`
- **变更范围**：核对 `README.md` 与 `SPEC.md`、`src/main.cpp`、`CMakeLists.txt`、`tests/` 的一致性，通过后由开发者批准收官 M5 并合并回 `master`。
