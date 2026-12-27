# CURRENT_TASK — M2：加密后端与状态机

> 分支：`feat/m2-backend`（基于 `master` 合并提交 `251d241`）
> 对应 [TASK.md](TASK.md) 中的 `M2` 大阶段，严格遵守 [SPEC.md](SPEC.md) 的接口契约与 [AGENTS.md](AGENTS.md) 安全红线。

## 安全与架构红线

1. `IVaultBackend` 接口签名严格对齐 `SPEC.md` 第 5.2 节，不得擅自更改。
2. `VaultManager` 只能依赖 `IVaultBackend` 抽象接口，不得直接耦合 `gocryptfs` 细节。
3. 严禁 `std::system()` / `popen()` / `/bin/sh -c`；所有外部命令通过 `fvault::run_process()` 参数数组调用。
4. 口令仅通过 `SecureString` + `stdin` 管道传递，严禁出现在参数、日志、错误消息或临时文件中。
5. 优先复用 `include/fvault/sys_utils.hpp`（`UniqueFd`、`format_errno_message`），不重复造轮子。

---

## 小阶段拆解

### M2.1 定义 `IVaultBackend` 接口与错误码
- **目标文件路径**：
  - `include/fvault/vault_backend.hpp`（新建）
- **变更范围**：
  - 严格按 `SPEC.md` 第 5.2 节定义：`enum class VaultError`、`struct BackendResult`、`class IVaultBackend`。
  - 提供轻量的 `inline const char* to_string(VaultError)` 或 `error_message` 辅助（可选，不影响接口签名）。

### M2.2 实现 `GocryptfsBackend`
- **目标文件路径**：
  - `include/fvault/gocryptfs_backend.hpp`（新建）
  - `src/gocryptfs_backend.cpp`（新建）
  - `CMakeLists.txt`（将 `src/gocryptfs_backend.cpp` 加入 `fvault_core`）
- **变更范围**：
  - `name()` 返回 `"gocryptfs"`。
  - `init(cipher_dir, password)`：
    - 检查 `find_executable("gocryptfs")`（缺失返回 `BackendNotFound`）；
    - 创建 `cipher_dir`（若不存在）并设置权限 `0700`（失败返回 `IoError`）；
    - 调用 `run_process({gocryptfs, "-init", "-q", "--", cipher_dir.string()}, &password)`；
    - 仅以退出码判定成败（WSL2 无 rsyslog 时 stderr 会有无害 `SwitchToSyslog` 提示，不误判）。
  - `mount(cipher_dir, mount_dir, password)`：
    - 检查 `find_executable("gocryptfs")`；
    - 调用 `run_process({gocryptfs, "-q", "--", cipher_dir.string(), mount_dir.string()}, &password)`；
    - 退出码 `12` 映射为 `VaultError::InvalidPassword`（固定安全文案“口令错误，拒绝访问”）；
    - 其他非零退出码返回 `IoError`/`UnknownError` 安全摘要（绝不包含口令）。
  - `unmount(mount_dir)`：
    - 调用 `::sync()` 促使脏页落盘；
    - 查找 `fusermount3`（缺失则回退 `fusermount`，均缺失返回 `BackendNotFound`）；
    - 调用 `run_process({fusermount_bin, "-u", "--", mount_dir.string()})`；
    - 若失败，调用 `find_busy_processes(mount_dir)`：若检测到占用进程（或错误文本含 `busy`/`Device or resource busy`），返回 `VaultError::MountBusy` 并附带占用进程信息。
  - **额外验证**：编写/扩展最小测试（如 `tests/test_m2_gocryptfs_backend.cpp` 或复用真实 `gocryptfs` smoke）验证错口令返回 `InvalidPassword`、对口令挂载/卸载（注意在 WSL2 原生 `/tmp` 执行，测后清理）。
- **验证命令（WSL2）**：
  ```bash
  cmake -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build -j
  ctest --test-dir build --output-on-failure
  ```

### M2.3 实现 `VaultManager` 与 `vault.meta` 读写
- **目标文件路径**：
  - `include/fvault/vault_manager.hpp`（新建）
  - `src/vault_manager.cpp`（新建）
  - `CMakeLists.txt`（加入 `src/vault_manager.cpp`）
  - `tests/test_vault_manager.cpp`（新建，基于 `MockBackend` 单元测试）
- **变更范围**：
  - 定义 `enum class VaultState { Uninitialized, Locked, Unlocked, Dirty }` 与 `struct VaultStatus` / `struct VaultMeta`。
  - 实现 `vault.meta`（`version=1`, `backend=...`, `default_mount=...`）解析与原子写入（临时文件 + `fsync` + `rename`）。
  - 串联 `status()`、`init()`、`open()`、`lock()` 业务编排与前置安全校验（严格依赖 `IVaultBackend` 抽象接口）。
  - `tests/test_vault_manager.cpp` 覆盖 `SPEC.md` 第 6.1 节全部单测场景。
- **验证命令（WSL2）**：同上。

### M2.4 M2 独立审查与人工审批
- **目标文件**：`.review/latest.md`
- **变更范围**：独立审查全部 M2 改动，通过后由开发者批准收官 M2。
