# CURRENT_TASK — M3：CLI 入口与交互

> 分支：`feat/m3-cli`（基于 `master` 合并提交 `8d84759`）
> 对应 [TASK.md](TASK.md) 中的 `M3` 大阶段，严格遵守 [SPEC.md](SPEC.md) 第 4 节 CLI 契约与 [AGENTS.md](AGENTS.md) 安全红线。

## 安全红线提醒（`[阻断]` 级）

1. `main()` 入口**第一时间**调用 `fvault::disable_core_dump()`（失败时安全提示并继续或退出，不得静默忽略）。
2. 口令仅通过 `read_password_no_echo()` 读入 `SecureString`（`init` 含二次确认，用 `equals_const_time()` 比对），严禁接受命令行 `--password` 参数、环境变量传密或打印口令。
3. 严禁 `std::system()` / `popen()` / `/bin/sh -c`。

---

## 小阶段拆解

### M3.1 实现 `src/main.cpp` 并注册 `fvault` 可执行目标
- **目标文件路径**：
  - `src/main.cpp`（新建）
  - `CMakeLists.txt`（添加 `add_executable(fvault src/main.cpp)` 并链接 `fvault_core`）
- **变更范围**：
  - 入口第一时间调用 `disable_core_dump()`。
  - 解析命令行参数：`fvault <command> <vault_dir> [--mount <mount_dir>]` 及 `--help` / `-h`：
    - `init <vault_dir> [--mount <mount_dir>]`：输入口令（非空；若长度 `< 6` 给出安全建议提示但允许或按 SPEC 提示）→ 二次确认 → `equals_const_time()` 校验 → 调用 `VaultManager::init()` → 打印加密块位置、默认挂载点与下一步 `fvault open` 命令。
    - `open <vault_dir> [--mount <mount_dir>]`：检查状态（若已 `UNLOCKED` 幂等提示当前挂载路径并返回 `0`，无需重复输口令；若 `UNINITIALIZED` / `DIRTY` 直接报错不要求输口令）→ 输入口令 → 调用 `VaultManager::open()` → 成功打印挂载路径与使用提示，错口令/其他错误输出安全摘要并返回非零码。
    - `lock <vault_dir> [--mount <mount_dir>]`：调用 `VaultManager::lock()` → 输出已锁定或占用进程提示。
    - `status <vault_dir> [--mount <mount_dir>]`：调用 `VaultManager::status()` → 输出结构化状态信息（状态、后端、密文目录、挂载点、可选异常详情）。
  - 清晰区分退出码（`0` 成功；非零失败，如参数错误、状态错误、口令错误、占用等）。
  - 对 `open` / `lock` / `status` / `init` 的 `--mount` 参数缺失值或未知选项返回参数错误与用法说明。
- **验证命令（WSL2）**：
  ```bash
  cmake -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build -j
  ctest --test-dir build --output-on-failure
  ./build/fvault --help
  ```
  并在 WSL2 `/tmp` 下做一次 `fvault` CLI 快速烟雾验证（`init` → `status` → 错口令 `open` → 对口令 `open` → `status` → `lock` → `status`，测后清理）。

### M3.2 独立审查与人工审批
- **目标文件**：`.review/latest.md`
- **变更范围**：只读审查 `src/main.cpp` 与 `CMakeLists.txt` 变更（标注源文件真实行号），通过后由开发者批准收官 M3 并进入 M4。
