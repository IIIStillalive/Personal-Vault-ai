# CURRENT_TASK — M0：环境准备与项目脚手架

> 对应 [TASK.md](TASK.md) 中的 `M0` 大阶段。每项任务完成后须经独立审查（输出至 `.review/latest.md`）并由开发者确认后再进入下一步或提交。

## 前置门禁

- **当前分支**：`master`（尚无提交；按 `AGENTS.md` 纪律，AI 不会未经确认执行 `git commit`）
- **环境现状**（WSL2 Ubuntu 24.04.1 LTS）：
  - 已就绪：`gocryptfs 2.4.0`、`fusermount3 3.14.0`、`fusermount`、`fuser`、`cmake 3.28.3`、`g++ 13.3.0`、`make 4.3`

---

## 小阶段拆解

### M0.1 安装并验证系统依赖 [DONE]
- **目标文件**：无（系统环境）
- **变更范围**：已在 WSL2 安装 `gocryptfs 2.4.0-1ubuntu0.24.04.3`，复核版本：
  - `gocryptfs 2.4.0; go-fuse 2.4.2; 2025-06-24 go1.22.2 linux/amd64`
  - `fusermount3 version: 3.14.0`
- **验证命令**：
  ```bash
  gocryptfs -version && fusermount3 -V
  ```

### M0.2 验证 `gocryptfs` 非交互式传口令行为 [DONE]
- **目标文件**：无（`/tmp` 临时目录，测后已自动清理）
- **实测结果**（普通用户 `lss`，UID 1000，rootless）：
  - `gocryptfs -init -q <cipher_dir>`（管道单行传口令）：退出码 **`0`**，生成 `gocryptfs.conf`（`0400`）与 `gocryptfs.diriv`（`0444`）。
  - `gocryptfs -q <cipher_dir> <mount_dir>`（错误口令）：退出码 **`12`**，输出 `Password incorrect.`。
  - `gocryptfs -q <cipher_dir> <mount_dir>`（正确口令）：退出码 **`0`**；`/proc/self/mounts` 可见 `fuse.gocryptfs` 记录（注：WSL2 无 rsyslog 时 stderr 会出现无害的 `SwitchToSyslog` 提示，判断成败应以退出码为准）。
  - 写入明文 → `fusermount3 -u`（退出码 `0`）→ 挂载点为空且 `grep -rn` 在 `cipher/` 下无明文。

### M0.3 初始化项目目录结构与 `CMakeLists.txt` [DONE]
- **目标文件路径**：
  - `CMakeLists.txt`（新建）
  - `.gitignore`（新建）
  - `.gitattributes`（新建，统一源码/脚本为 LF）
  - `include/fvault/.gitkeep`、`src/.gitkeep`、`tests/.gitkeep`（新建）
- **变更范围**：
  - 配置 C++17 标准、`-Wall -Wextra -Werror` 严格编译选项；
  - 启用 `include(CTest)` 与 `enable_testing()`；
  - 配置构建输出（`build/`）与审查产物（`.review/`）忽略规则。
- **验证结果**：
  ```bash
  cmake -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build -j
  ctest --test-dir build --output-on-failure
  ```
  配置、构建、测试命令均退出码 `0`（尚无测试目标，预期输出 `No tests were found!!!`）。

### M0.4 独立审查与基线提交（人工门禁）
- **目标文件**：`.review/latest.md`（审查输出）
- **变更范围**：对 M0.3 产物进行独立审查，开发者确认后由开发者决定执行首个基线 `git commit` 并切出 `feat/m1-secure-sys` 分支进入 M1。
