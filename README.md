# FileVault (`fvault`)

面向 Linux 办公环境的离线、非特权（rootless）本地文件保险箱命令行工具，基于 **C++17** 控制层与经过审计的 **gocryptfs**（FUSE3 用户态加密文件系统）构建。

用户只需记住一个口令即可创建专属加密目录；解锁挂载后像普通文件夹一样自由读写文件，离开时一键锁定。锁定后挂载点为空目录，磁盘密文目录 `cipher/` 中不保留明文数据，全流程可在完全断网环境下运行。

## 核心特性

- **全程离线、无需 root**：依赖用户态 FUSE3 与 `gocryptfs`，普通办公用户无需 `sudo` 权限即可创建、解锁与锁定保险箱。
- **成熟加密底座**：数据与文件名加密交由 `gocryptfs`（AES-256-GCM + scrypt）处理，不自研密码学算法。
- **C++17 安全控制层**：实现无回显口令输入、内存锁定与安全擦除、`prctl(PR_SET_DUMPABLE, 0)` 防转储、`fork()` + `execvp()` + `pipe()` 禁 Shell 子进程执行。
- **内核挂载表驱动状态机**：不依赖易过期的 PID 文件，基于磁盘文件完整性与 `/proc/self/mounts` 真实挂载状态判定 `UNINITIALIZED` / `LOCKED` / `UNLOCKED` / `DIRTY`。
- **可测、可扩展架构**：通过 `IVaultBackend` 抽象接口解耦后端实现，单元测试使用 `MockBackend`，无需真实 FUSE 环境即可毫秒级运行。

## 环境依赖与安装

### 系统依赖

- Ubuntu / Debian / WSL2（需具备 `/dev/fuse` 读写权限以运行真实挂载）
- 命令行工具：`gocryptfs`、`fuse3`（提供 `fusermount3`；无 `fusermount3` 时代码会回退到 `fusermount`）、`psmisc`（提供 `fuser`，用于锁定占用进程详情检测）
- 构建工具：`cmake`（`>= 3.16`）、支持 C++17 的 `g++`

```bash
sudo apt update && sudo apt install -y gocryptfs fuse3 psmisc cmake g++
gocryptfs -version && fusermount3 -V
```

### WSL2 使用提示

在 WSL2 环境下，建议将保险箱数据目录与挂载点放在 **原生 ext4 目录**（例如 `~/my_vault` 或 `/tmp/...`），而不是 `/mnt/c/...` 等跨文件系统挂载路径，以保证 `0700`/`0600` 权限语义、原子 `rename` 与 FUSE I/O 行为正常。

## 构建与测试

`CMakeLists.txt` 开启 C++17 与严格编译警告（`-Wall -Wextra -Werror`），启用 CTest 注册了 2 组单元测试（`test_m1_modules`、`test_vault_manager`）。

```bash
# 配置与 Debug 编译
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j

# 运行单元测试（test_m1_modules、test_vault_manager）
ctest --test-dir build --output-on-failure

# 运行端到端冒烟集成测试（需具备 /dev/fuse 与 gocryptfs，支持通过 FVAULT_BIN 指定二进制路径）
bash tests/e2e_smoke.sh
```

`tests/e2e_smoke.sh` 在 `/tmp` 原生 ext4 隔离临时目录中覆盖以下 7 个场景（S1–S7），结束后通过 `trap` 自动清理：

- **S1 创建与加密**：`init` 生成 `cipher/gocryptfs.conf`（`cipher/` 权限 `700`）与 `vault.meta`（权限 `600`），`status` 为 `LOCKED`。
- **S2 错口令拦截**：错误口令 `open` 返回退出码 `3`，输出不回显口令，挂载点保持为空且状态仍为 `LOCKED`。
- **S3 正常挂载与文件操作**：正确口令 `open` 后出现在 `/proc/self/mounts`、`status` 为 `UNLOCKED`；重复 `open` 幂等返回 `0`；读写/复制/删除含中文名与敏感关键字的文本文件及 128 KiB 随机二进制文件并记录 `sha256sum`。
- **S4 占用保护验证**：后台进程 `cd` 驻留挂载点时执行 `lock`，期望返回退出码 `4` 并输出占用进程提示。
- **S5 一键锁定与防读取验证**：解除占用后 `lock` 成功，`status` 为 `LOCKED`，挂载点为空；`cipher/` 下通过 `grep` 与 `strings`（若系统已安装）确认无明文敏感关键字泄漏；重复 `lock` 幂等返回 `0`。
- **S6 二次解锁完整性**：重新 `open` 后校验此前记录的 `sha256sum` 完全一致。
- **S7 再次锁定**：最终 `lock` 后确认卸载完成、`status` 为 `LOCKED` 且挂载点为空。

> 注：`SPEC.md` §6.2 第 7 项断网/离线验证未在 `e2e_smoke.sh` 中自动切换网络环境，需在无网环境或独立网络命名空间中单独确认。

## CLI 使用说明与退出码

### 命令格式

```text
fvault <command> <vault_dir> [--mount <mount_dir>]
fvault --help | -h
```

| 子命令 / 选项 | 说明 |
| :--- | :--- |
| `init` | 初始化并创建一个新的加密保险箱（交互式无回显输入口令并二次确认） |
| `open` | 输入口令解锁并挂载保险箱（已解锁时幂等返回 `0`） |
| `lock` | 同步落盘并卸载锁定保险箱（已锁定时幂等返回 `0`；处于 `DIRTY` 时尝试清理卸载） |
| `status` | 查看保险箱当前状态、加密后端、目录路径与详情 |
| `--mount <dir>` / `--mount=<dir>` | 指定挂载点目录（只能指定一次；默认 `<vault_dir>_open`） |
| `-h`, `--help` | 显示帮助信息 |

出于安全考虑，本工具**禁止**通过命令行或环境变量传递口令；若传入 `--password` 或 `--password=...` 会直接报错并返回退出码 `2`。

### 使用示例

```bash
# 查看帮助
./build/fvault --help

# 创建保险箱（默认挂载点为 ~/my_vault_open）
./build/fvault init ~/my_vault

# 创建保险箱并指定自定义挂载点
./build/fvault init ~/my_vault --mount ~/secure_work

# 解锁挂载
./build/fvault open ~/my_vault

# 查看当前状态
./build/fvault status ~/my_vault

# 一键锁定
./build/fvault lock ~/my_vault

# 针对自定义挂载点查询或锁定
./build/fvault status ~/my_vault --mount ~/secure_work
./build/fvault lock ~/my_vault --mount ~/secure_work
```

### 退出码表

以下退出码与 `src/main.cpp` 中定义及 `exit_code_for_error()` 映射完全一致：

| 退出码 | 常量 | 触发场景 |
| :---: | :--- | :--- |
| `0` | `kExitOk` | 执行成功；`open` 遇 `AlreadyUnlocked`、`lock` 遇 `AlreadyLocked` 幂等返回；`--help` / `-h`；`status` 正常输出 |
| `1` | `kExitError` | 通用业务/系统错误（如读取口令失败、口令为空或两次不一致、未初始化执行 `open`/`lock`、`DIRTY` 阻止 `open`、挂载点非空、后端缺失、I/O 错误或未捕获异常） |
| `2` | `kExitUsage` | 命令行参数错误（缺少或未知子命令、缺少 `<vault_dir>`、未知选项、缺少 `--mount` 参数值、重复或空 `--mount`、传入 `--password`、多余位置参数） |
| `3` | `kExitInvalidPassword` | `VaultError::InvalidPassword`（`gocryptfs` 返回退出码 `12`，口令错误拒绝访问） |
| `4` | `kExitMountBusy` | `VaultError::MountBusy`（卸载时挂载点被进程占用） |

## 磁盘布局与状态机

### 磁盘布局

以保险箱目录 `<vault_dir>` 为例：

```text
<vault_dir>/
├── cipher/          # gocryptfs 密文数据与 gocryptfs.conf（权限 0700）
└── vault.meta       # key=value 纯文本元数据（权限 0600，含 version/backend/default_mount）

<mount_dir>          # 默认 <vault_dir>_open（或由 --mount 指定），解锁时为 FUSE 挂载点，锁定后为空目录（0700）
```

`vault.meta` 内容示例：

```ini
version=1
backend=gocryptfs
default_mount=/home/user/my_vault_open
```

### 生命周期状态机

状态通过文件系统元数据与 `/proc/self/mounts` 实时计算：

| 状态 | 判定条件 | 允许操作 |
| :--- | :--- | :--- |
| `UNINITIALIZED` | `vault.meta` 与 `cipher/gocryptfs.conf` 均不存在（且无残留挂载） | 仅 `init` |
| `LOCKED` | 元数据与密文区完整，且挂载点未出现在 `/proc/self/mounts` | `open`、`status` |
| `UNLOCKED` | 元数据与密文区完整，且挂载点已挂载为 `fuse.gocryptfs` | `lock`、`status` |
| `DIRTY` | 仅缺其一、元数据损坏、挂载点存在失效/异常挂载，或挂载状态查询异常 | `status`（报告异常）、`lock`（尝试清理卸载） |

## 架构与安全设计亮点

### 目录结构

```text
filevault/
├── CMakeLists.txt
├── AGENTS.md
├── SPEC.md
├── TASK.md
├── CURRENT_TASK.md
├── README.md
├── include/fvault/
│   ├── sys_utils.hpp          # UniqueFd RAII 与线程安全 errno 错误格式化
│   ├── secure_memory.hpp      # SecureString、disable_core_dump()、read_password_no_echo()
│   ├── process_runner.hpp     # fork/execvp/pipe 安全子进程执行器与 find_executable()
│   ├── mount_inspector.hpp    # /proc/self/mounts 解析、目录非空检查与占用进程检测
│   ├── vault_backend.hpp      # IVaultBackend 抽象接口与 VaultError 定义
│   ├── gocryptfs_backend.hpp  # GocryptfsBackend（gocryptfs + fusermount3/fusermount）
│   └── vault_manager.hpp      # VaultManager 状态机、业务编排与 vault.meta 读写
├── src/
│   ├── main.cpp               # CLI 入口、参数解析与退出码映射
│   ├── secure_memory.cpp
│   ├── process_runner.cpp
│   ├── mount_inspector.cpp
│   ├── gocryptfs_backend.cpp
│   └── vault_manager.cpp
└── tests/
    ├── test_m1_modules.cpp    # M1 底层安全与系统模块单元测试
    ├── test_vault_manager.cpp # 基于 MockBackend 的 VaultManager 状态机单元测试
    └── e2e_smoke.sh           # 真实 FUSE 环境端到端冒烟测试
```

### 关键工程与安全机制

1. **资源 RAII 与错误格式化（`sys_utils.hpp`）**：提供不可拷贝、可移动的 `UniqueFd` 封装文件描述符（关闭时不盲目重试 `EINTR` 以防多线程 fd 号复用竞争），并提供 `format_errno_message()` 基于 `std::system_category()` 格式化系统错误。
2. **后端解耦（`IVaultBackend` + `VaultManager`）**：`VaultManager` 仅依赖 `IVaultBackend` 抽象接口与可注入的 `MountLookupFn`，不直接耦合 `gocryptfs` 命令细节；当前实现为 `GocryptfsBackend`，单元测试通过 `MockBackend` 隔离验证状态机与错误处理。
3. **敏感内存防护（`SecureString`）**：禁用拷贝、支持移动，尽力调用 `mlock()` 减少换出到 swap 的风险，析构与释放前使用 `explicit_bzero()` 擦除内存，避免编译器优化清除操作；提供 `equals_const_time()` 用于本地口令二次确认（无早期字节级返回）。
4. **防转储与无回显输入**：`main()` 入口第一时间调用 `disable_core_dump()`（`prctl(PR_SET_DUMPABLE, 0)`）；`read_password_no_echo()` 使用 RAII 封装 `termios` 关闭 `ECHO`，并处理异常与 `SIGINT` 以恢复终端状态。
5. **禁 Shell 子进程执行（`process_runner`）**：所有外部命令（`gocryptfs`、`fusermount3`/`fusermount`、`fuser`）通过 `fork()` + `execvp()` + `pipe()` 参数数组直接调用，严禁 `system()`/`popen()` 或 `/bin/sh -c`；口令仅写入子进程匿名 `stdin` 管道后立即关闭写端，父进程调用 `waitpid()` 回收，子进程 `execvp()` 失败调用 `_exit(127)`。
6. **`vault.meta` 安全读写与原子落盘**：读取时使用 `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` 并校验普通文件与大小上限；写入时先以 `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`、`0600` 权限创建同目录唯一临时文件，依次完成写入、`fsync()`、关闭、`rename()` 原子替换以及父目录 `fsync()`。
7. **挂载表解析与结构化占用检测（`mount_inspector`）**：解析 `/proc/self/mounts` 时解码八进制转义（如 `\040`、`\011`、`\012`、`\134`），对挂载路径进行词法规范化（`lexically_normal()` 并去除尾斜杠），多条叠挂记录取最后一条以符合 Linux 内核挂载表语义；锁定遇到占用时调用 `fuser -m -v <mount_dir>`（对 `-` 开头相对路径补 `./` 防选项注入，兼容 psmisc `fuser` 23.7）返回结构化的 `BusyProcessResult`（`NoBusy` / `Busy` / `Failed`）及详情摘要。

## AI 辅助研发流程

本项目采用可审计、分阶段隔离的 AI 辅助工程研发流程（便于复试 10–15 分钟讲解）：

1. **规格先行（`SPEC.md`）**：先固化系统目标、In/Out Scope、目录结构、CLI 契约、状态机、`IVaultBackend` 接口与安全红线。
2. **总览拆解（`TASK.md`）**：按 `M0`–`M5` 划分大阶段里程碑（环境脚手架 → 底层安全/系统模块 → 后端与状态机 → CLI → 测试与审查 → 文档）。
3. **分阶段独立分支与清单（`CURRENT_TASK.md`）**：每个大阶段从主干开独立分支（如 `feat/m5-docs`），先将小阶段精确拆解到目标文件、变更范围与验证命令。
4. **独立上下文 Code Review（`.review/latest.md`）**：每完成一个小阶段开发与验证，新开独立审查子对话，仅基于 `SPEC.md`、`CURRENT_TASK.md` 与 `git diff` 输出 `[阻断]` / `[警告]` / `[建议]` 分级报告。
5. **人工门禁与收口**：由开发者审核审查报告并决定返修或准许进入下一阶段；通过验证后再提交并合并回主干。

## 已知边界与后续可扩展方向

- **跨平台/环境边界**：真实挂载与 `tests/e2e_smoke.sh` 依赖 Linux `/dev/fuse`、`gocryptfs` 及 `fusermount3`（或 `fusermount`）；`read_password_no_echo()` 与带 `stdin_secret` 的 `run_process()` 面向单线程 CLI 调用，设计上非线程安全/非可重入。
- **离线验证自动化**：`tests/e2e_smoke.sh` 当前验证 S1–S7；`SPEC.md` §6.2 第 7 项断网验证仍建议在无网环境或独立网络命名空间（如 `unshare -n`）中单独复核。
- **可扩展后端**：基于现有 `IVaultBackend` 接口，后续可按需新增 `CryfsBackend`（隐藏目录结构与文件大小特征）或 `LuksBackend`（单文件块镜像加密）。
- **可选增强项**：后台空闲自动锁定守护进程（`SPEC.md` 中明确列为当前 Out of Scope 可选加分项）。
