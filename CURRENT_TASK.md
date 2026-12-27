# CURRENT_TASK — M1：底层安全与系统模块

> 分支：`feat/m1-secure-sys`（基于 `master` 基线提交 `e6c15b8`）
> 对应 [TASK.md](TASK.md) 中的 `M1` 大阶段，严格遵守 [SPEC.md](SPEC.md) 与 [AGENTS.md](AGENTS.md) 安全红线。

## 安全红线提醒（`[阻断]` 级）

1. 严禁 `std::system()`、`popen()` 或 `/bin/sh -c`；外部命令仅通过 `fork()` + `execvp()` + `pipe()` 参数数组调用。
2. 口令绝不能出现在命令行参数、环境变量、日志、错误提示或磁盘临时文件中，仅通过匿名管道写入子进程 `stdin` 后立即 `close()`。
3. 口令存放在 `SecureString`（禁用拷贝、支持移动、尽力 `mlock()`），析构/释放前必须调用 `explicit_bzero()`。
4. 入口/模块支持 `prctl(PR_SET_DUMPABLE, 0)`；读取口令必须关闭终端 `ECHO` 并在正常退出、异常、`SIGINT` 下可靠恢复。
5. `fork()` 后父进程必须 `waitpid()` 回收防止僵尸进程；子进程 `execvp()` 失败必须调用 `_exit(127)`。
6. 所有系统调用（`pipe`/`fork`/`read`/`write`/`waitpid`/`open`/`dup2`/`tcgetattr`/`tcsetattr` 等）必须检查返回值并处理 `EINTR`。

---

## 小阶段拆解

### M1.1 实现 `secure_memory` 模块
- **目标文件路径**：
  - `include/fvault/secure_memory.hpp`
  - `src/secure_memory.cpp`
- **变更范围**：
  - `SecureString`：禁用拷贝构造/赋值，支持移动构造/赋值；构造/扩容/写入时尽力 `mlock()`（失败降级不崩溃）；释放/析构前 `explicit_bzero()` + `munlock()`；提供 `append`/`clear`/`c_str`/`data`/`size`/`empty`/`reserve` 等安全接口（避免对外暴露可拷贝的 `std::string`）。
  - `disable_core_dump()`：调用 `prctl(PR_SET_DUMPABLE, 0)` 并返回结果。
  - `read_password_no_echo(const std::string& prompt, SecureString& out)`：RAII 封装 `termios` 关闭 `ECHO`（及 `SIGINT` 恢复机制），安全读取一行口令写入 `out`（支持非 TTY 标准输入测试回退）。
- **测试文件与验证命令**：
  - `tests/test_m1_modules.cpp`（或 `tests/test_secure_memory.cpp`）：验证 `SecureString` 移动/清零/长度、无回显接口非 TTY 输入。
  - WSL2 验证：
    ```bash
    cmake -B build -DCMAKE_BUILD_TYPE=Debug
    cmake --build build -j
    ctest --test-dir build --output-on-failure
    ```

### M1.2 实现 `process_runner` 模块
- **目标文件路径**：
  - `include/fvault/process_runner.hpp`
  - `src/process_runner.cpp`
- **变更范围**：
  - 定义 `ProcessResult { int exit_code; int term_signal; std::string stdout_data; std::string stderr_data; bool started; std::string error_message; }`。
  - 定义 `run_process(const std::vector<std::string>& args, const SecureString* stdin_secret = nullptr)`：
    - 使用 RAII 封装文件描述符（`UniqueFd`）管理所有管道端。
    - `fork()` + `execvp()` + `pipe()`（stdin/stdout/stderr），严禁 Shell 拼接。
    - 若传入 `stdin_secret`，仅通过 `stdin` 管道写入口令及 `\n`（处理 `EINTR` / `SIGPIPE` / 部分写），写完立即关闭写端。
    - 父进程使用 `poll()`（或非阻塞并发读写）同时抽空 `stdout` 与 `stderr` 防止管道死锁，并 `waitpid()`（处理 `EINTR`）回收子进程。
    - 子进程 `execvp()` 失败调用 `_exit(127)`；设置 `FD_CLOEXEC` 防止无关 fd 泄漏。
  - 提供 `find_executable(const std::string& name)` 辅助检查命令是否存在（`PATH` 查找或 `access(..., X_OK)`）。
- **测试文件与验证命令**：
  - `tests/test_m1_modules.cpp`：验证正常命令执行、stdout/stderr 捕获、stdin 管道传密（`cat` 回读仅在测试内存验证）、不存在命令返回 `127`、参数含空格/特殊字符不被 Shell 解析。
  - WSL2 验证命令同上。

### M1.3 实现 `mount_inspector` 模块
- **目标文件路径**：
  - `include/fvault/mount_inspector.hpp`
  - `src/mount_inspector.cpp`
  - `CMakeLists.txt`（注册静态库 `fvault_core` 及 M1 单元测试目标 `test_m1_modules`）
- **变更范围**：
  - 解析 `/proc/self/mounts`（支持传入测试流/字符串或默认路径以利单测），正确解码 `\040` 等八进制转义，提供：
    - `find_mount_entry(const std::filesystem::path& mount_dir)`（返回是否存在、fstype 如 `fuse.gocryptfs`、source）
    - `is_mounted_as(const std::filesystem::path& mount_dir, const std::string& fstype)`
    - `is_directory_empty(const std::filesystem::path& dir)`
    - `find_busy_processes(const std::filesystem::path& mount_dir)`（通过 `process_runner` 调用 `fuser -m <mount_dir>`，严禁 Shell 拼接）
- **测试文件与验证命令**：
  - `tests/test_m1_modules.cpp`：验证 `/proc/self/mounts` 解析（含空格路径转义 `\040`）、`is_directory_empty`（空目录/非空目录/不存在）、`find_mount_entry`。
  - WSL2 验证：
    ```bash
    cmake -B build -DCMAKE_BUILD_TYPE=Debug
    cmake --build build -j
    ctest --test-dir build --output-on-failure
    ```

### M1.4 独立审查与人工审批
- **目标文件**：`.review/latest.md`（审查输出）
- **变更范围**：对 M1 全部 `git diff` 进行独立审查（按 `[阻断]` / `[警告]` / `[建议]` 分级输出），修复问题并复跑测试后交开发者审核。
