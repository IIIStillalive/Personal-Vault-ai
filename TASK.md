# FileVault (`fvault`) 开发任务清单（TASK）

> 本文件仅用于项目研发任务拆解与进度追踪，所有实现需严格遵守 `SPEC.md` 中的接口契约与安全红线。

## M0：环境准备与项目脚手架

- [x] 安装并验证系统依赖
  ```bash
  sudo apt update && sudo apt install -y gocryptfs fuse3 psmisc cmake g++
  gocryptfs -version && fusermount3 -V
  ```
- [x] 验证 `gocryptfs` 非交互式传口令行为（`-init` 与挂载时通过 `stdin` 管道传入的退出码和参数）
- [x] 初始化目录结构与 `CMakeLists.txt`（C++17、`-Wall -Wextra -Werror`、启用 CTest）
- [x] 提交初始 commit，建立基线

## M1：底层安全与系统模块

- [x] **实现 `secure_memory` 模块**（`include/fvault/secure_memory.hpp`、`src/secure_memory.cpp`）
  - 实现 `SecureString`：禁用拷贝、支持移动、尽力 `mlock()`、析构与释放前调用 `explicit_bzero()` 清零。
  - 实现 `disable_core_dump()`：调用 `prctl(PR_SET_DUMPABLE, 0)`。
  - 实现 `read_password_no_echo()`：用 RAII 封装 `termios` 关闭 `ECHO`，确保正常退出、异常或 `SIGINT` 时恢复终端状态。
- [x] **实现 `process_runner` 模块**（`include/fvault/process_runner.hpp`、`src/process_runner.cpp`）
  - 基于 `fork()` + `execvp()` + `pipe()` 执行外部命令，严禁 `system()`/`popen()`。
  - 支持通过 `stdin` 管道传入 `SecureString` 后立即关闭写端。
  - 捕获 `stdout`/`stderr` 与退出码，父进程调用 `waitpid()` 回收，子进程 `execvp` 失败调用 `_exit(127)`。
- [x] **实现 `mount_inspector` 模块**（`include/fvault/mount_inspector.hpp`、`src/mount_inspector.cpp`）
  - 解析 `/proc/self/mounts`，准确判断目标挂载点是否已挂载 `fuse.gocryptfs`。
  - 实现挂载点目录非空检测。
  - 封装 `fuser -m <mount_dir>` 查询挂载点占用进程信息。

## M2：加密后端与状态机

- [ ] **定义 `IVaultBackend` 接口与错误码**（`include/fvault/vault_backend.hpp`）
- [ ] **实现 `GocryptfsBackend`**（`include/fvault/gocryptfs_backend.hpp`、`src/gocryptfs_backend.cpp`）
  - `init`：创建 `cipher/`（权限 `0700`）并调用 `gocryptfs -init -q`，通过管道传口令。
  - `mount`：调用 `gocryptfs -q <cipher_dir> <mount_dir>`，将退出码 `12` 映射为 `VaultError::InvalidPassword`。
  - `unmount`：执行 `sync()` 后调用 `fusermount3 -u`（不存在时回退 `fusermount -u`），处理 `EBUSY` 占用错误。
- [ ] **实现 `VaultManager` 与 `vault.meta` 读写**（`include/fvault/vault_manager.hpp`、`src/vault_manager.cpp`）
  - 实现 `vault.meta`（`key=value`）解析与持久化，处理文件缺失或损坏情况。
  - 串联状态机：`UNINITIALIZED` / `LOCKED` / `UNLOCKED` / `DIRTY`。
  - 串联 `init` / `open` / `lock` / `status` 业务流程与前置安全校验。

## M3：CLI 入口与交互

- [ ] **实现 `src/main.cpp`**
  - 入口第一时间调用 `disable_core_dump()`。
  - 解析子命令 `init` / `open` / `lock` / `status` 及可选参数 `--mount <mount_dir>`、`--help`。
  - 对接无回显口令输入（`init` 含二次确认），根据 `VaultError` 输出清晰错误提示与合理退出码。

## M4：测试与独立代码审查

- [ ] **单元测试**（`tests/test_vault_manager.cpp`）
  - 基于 `MockBackend` 覆盖：`NotInitialized` 拦截、口令错误、重复 `open`/`lock` 幂等、挂载点非空拦截、`MountBusy` 透传、`vault.meta` 容错解析。
  - 运行 `ctest --output-on-failure` 全部通过。
- [ ] **端到端集成测试**（`tests/e2e_smoke.sh`）
  - 自动验证：创建 → 错口令拒绝 → 对口令挂载 → 读写含中文与敏感关键字的文件 → 一键锁定 → 挂载点为空且 `cipher/` 下 `grep`/`strings` 无明文 → 再次挂载校验 `sha256sum` 一致。
  - 验证占用保护：挂载点被进程占用时执行 `fvault lock`，正确提示占用进程而非静默失败。
- [ ] **独立上下文 Code Review**
  - 新开独立上下文，仅传入 `SPEC.md` 与 `git diff`，按 `[阻断]` / `[警告]` / `[建议]` 输出审查结果至 `.review/latest.md`。
  - 人工核对并修复所有 `[阻断]` 项及合理 `[警告]` 项，复跑全部测试。

## M5：项目文档

- [ ] 编写 `README.md`（功能简介、环境依赖、编译与测试命令、CLI 使用示例、架构简述）
