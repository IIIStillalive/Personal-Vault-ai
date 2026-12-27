# FileVault (`fvault`) 技术规格说明书（SPEC）

## 1. 项目概述与目标

为 Linux 办公环境实现一款本地离线“文件保险箱”命令行工具 `fvault`（C++17）。用户只需记住一个口令，即可创建专属加密空间，解锁后像普通文件夹一样自由读写文件，离开时一键锁定，锁定后磁盘上仅保留不可读的加密数据，断网环境下完全可用。

### 1.1 核心设计原则

- **安全底座成熟优先**：底层采用经过独立安全审计的 `gocryptfs`（FUSE3 用户态加密文件系统，AES-256-GCM + scrypt），全程**非特权（rootless）**运行，契合企业 Linux 办公机普通员工无 `sudo` 权限的真实场景。
- **C++ 控制层重工程质量**：用 C++17 实现安全子进程调用、内存口令防护、生命周期状态机、挂载点占用检测与异常恢复，避免成为简单的 Shell 包装脚本。
- **面向接口可扩展**：抽象 `IVaultBackend` 接口，当前落地 `GocryptfsBackend`，预留 `CryfsBackend`（隐藏目录结构）与 `LuksBackend`（单文件块镜像）的扩展点。
- **零重型第三方依赖**：除系统已有工具（`gocryptfs`、`fusermount3`、`fuser`）外，C++ 侧仅依赖标准库与 POSIX/Linux 系统调用，保证 4 小时内编译零踩坑。

### 1.2 范围界定（Scope）

| 类别 | 包含项（In Scope） | 明确不做（Out of Scope） |
| :--- | :--- | :--- |
| **核心功能** | `init`（创建）、`open`（解锁挂载）、`lock`（一键锁定）、`status`（状态查询） | 图形界面（GUI）、云端同步、多用户共享 |
| **安全机制** | 无回显口令输入、管道传密、`mlock`+`explicit_bzero`、禁 core dump、口令错误拦截 | 自研加密算法、在线改密、硬件 Key / 生物识别 |
| **健壮性** | `/proc/mounts` 真实挂载状态检测、锁定占用进程提示、挂载点非空保护、异常残留检测 | 守护进程后台空闲自动锁定（作为可选加分项） |

---

## 2. 系统架构与目录结构

```text
filevault/
├── CMakeLists.txt
├── SPEC.md
├── TASK.md
├── README.md
├── include/
│   └── fvault/
│       ├── sys_utils.hpp          # 基础设施公共头（UniqueFd、线程安全错误格式化）
│       ├── secure_memory.hpp      # SecureString、终端无回显、防转储
│       ├── process_runner.hpp     # fork/execve/pipe 安全子进程执行器
│       ├── vault_backend.hpp      # IVaultBackend 抽象接口与错误码定义
│       ├── gocryptfs_backend.hpp  # gocryptfs + fusermount3 实现
│       ├── mount_inspector.hpp    # /proc/self/mounts 解析与占用进程检测
│       └── vault_manager.hpp      # 状态机与核心业务编排
├── src/
│   ├── main.cpp                   # CLI 入口与参数分发
│   ├── secure_memory.cpp
│   ├── process_runner.cpp
│   ├── gocryptfs_backend.cpp
│   ├── mount_inspector.cpp
│   └── vault_manager.cpp
└── tests/
    ├── test_vault_manager.cpp     # 基于 MockBackend 的核心逻辑单元测试
    └── e2e_smoke.sh               # 端到端集成验收脚本
```

---

## 3. 磁盘布局与状态机

### 3.1 磁盘目录布局

以用户指定的保险箱路径 `<vault_dir>`（例如 `~/my_vault`）为例：

- `<vault_dir>/cipher/`：存放 `gocryptfs` 密文数据与 `gocryptfs.conf`，权限固定为 `0700`。
- `<vault_dir>/vault.meta`：极简 `key=value` 纯文本元数据（零第三方 JSON 依赖），内容示例：
  ```ini
  version=1
  backend=gocryptfs
  default_mount=/home/user/my_vault_open
  ```
- `<mount_dir>`（默认 `<vault_dir>_open`，或由 `--mount` 指定）：解锁时作为 FUSE 挂载点，锁定后恢复为空目录（权限 `0700`）。

### 3.2 生命周期状态机

状态判定**不依赖易过期的 PID 文件**，而是以文件系统存在性与 `/proc/self/mounts` 真实内核挂载表为准：

| 状态 | 判定条件 | 允许操作 |
| :--- | :--- | :--- |
| `UNINITIALIZED` | `<vault_dir>/vault.meta` 或 `cipher/gocryptfs.conf` 不存在 | 仅 `init` |
| `LOCKED` | 元数据与密文区完整，且挂载点未出现在 `/proc/self/mounts` | `open`、`status` |
| `UNLOCKED` | 元数据与密文区完整，且挂载点已挂载为 `fuse.gocryptfs` | `lock`、`status` |
| `DIRTY` | 挂载点存在失效/残留挂载，或元数据损坏（如缺 `gocryptfs.conf`） | `status`（报告异常）、`lock`（尝试清理卸载） |

---

## 4. 命令行接口契约（CLI Contract）

统一格式：`fvault <command> <vault_dir> [--mount <mount_dir>]`

### 4.1 `fvault init <vault_dir> [--mount <mount_dir>]`

- **前置检查**：`<vault_dir>` 不存在或为空目录；检查系统 `gocryptfs`、`fusermount3` 可执行文件存在。
- **交互流程**：
  1. 关闭终端回显，提示输入口令（要求非空，建议至少 6 位）。
  2. 二次确认口令，不一致则中止。
  3. 创建 `<vault_dir>/cipher`（`0700`），通过管道将口令喂给 `gocryptfs -init -q <cipher_dir>`。
  4. 写入 `vault.meta`，创建默认挂载点空目录（`0700`）。
- **输出**：明确打印加密块位置、默认挂载点路径及下一步打开命令。

### 4.2 `fvault open <vault_dir> [--mount <mount_dir>]`

- **前置检查**：
  - 状态必须为 `LOCKED`（若已 `UNLOCKED`，直接提示当前挂载路径并返回 0）。
  - 挂载点目录必须为空目录（防止挂载覆盖已有未加密文件）。
- **交互流程**：
  1. 关闭终端回显，提示输入口令。
  2. 通过管道将口令传给 `gocryptfs -q <cipher_dir> <mount_dir>`。
  3. 根据子进程退出码精准反馈：
     - `0`：挂载成功，输出挂载点路径，提示用户可像普通文件夹一样存取文件。
     - `12`（`gocryptfs` 口令错误标准码）：输出“口令错误，拒绝访问”。
     - 其他非零码：输出安全错误摘要（不打印口令）。

### 4.3 `fvault lock <vault_dir> [--mount <mount_dir>]`

- **前置检查**：若状态为 `LOCKED`，提示已锁定并返回 0。
- **执行流程**：
  1. 调用 `sync()` 促使脏页落盘。
  2. 执行 `fusermount3 -u <mount_dir>`（若系统无 `fusermount3` 则回退 `fusermount -u`）。
  3. **占用处理**：若卸载失败（如文件正被编辑器或终端占用，返回 `EBUSY`），调用 `fuser -m <mount_dir>` 获取占用进程信息并友好提示用户关闭后再试，严禁静默失败。
  4. 再次查询 `/proc/self/mounts` 确认卸载彻底完成，输出“保险箱已锁定，明文挂载点已不可读”。

### 4.4 `fvault status <vault_dir> [--mount <mount_dir>]`

- 输出结构化状态信息：当前状态（`LOCKED` / `UNLOCKED` / `UNINITIALIZED` / `DIRTY`）、加密后端、密文目录路径、挂载点路径。

---

## 5. 核心模块设计与安全红线

### 5.1 安全红线（代码审查 `[阻断]` 级规则）

1. **严禁 Shell 拼接执行**：禁止调用 `std::system()`、`popen()` 或 `exec("/bin/sh", "-c", ...)`；所有外部命令必须通过 `fork()` + `execvp()` + `pipe()` 参数数组执行。
2. **严禁口令外泄**：口令绝不能出现在命令行参数、环境变量、日志输出、错误回显或磁盘临时文件中；必须通过匿名管道写入子进程 `stdin`，写完立即 `close()`。
3. **强制内存擦除**：口令必须封装在 `SecureString` 中，支持 `mlock()`（失败时降级但不崩溃），析构和释放前必须调用 `explicit_bzero()` 清零，禁止使用可能被编译器优化掉的 `memset()`。
4. **进程防转储**：`main()` 入口第一时间调用 `prctl(PR_SET_DUMPABLE, 0)`，防止异常崩溃时生成含敏感内存的 core dump。
5. **终端回显恢复（RAII）**：用 RAII 对象封装 `tcgetattr` / `tcsetattr` 关闭 `ECHO`，确保异常退出或收到 `SIGINT` 时终端回显一定恢复正常。
6. **子进程生命周期管理**：`fork` 后父进程必须 `waitpid` 回收子进程防止僵尸进程；子进程 `exec` 失败时必须调用 `_exit(127)` 而非 `exit()`。

### 5.2 `IVaultBackend` 接口定义

```cpp
enum class VaultError {
    Ok = 0,
    InvalidPassword,
    AlreadyLocked,
    AlreadyUnlocked,
    NotInitialized,
    MountPointNotEmpty,
    MountBusy,
    BackendNotFound,
    IoError,
    UnknownError
};

struct BackendResult {
    VaultError code = VaultError::Ok;
    std::string message;
};

class IVaultBackend {
public:
    virtual ~IVaultBackend() = default;
    virtual std::string name() const = 0;
    virtual BackendResult init(const std::filesystem::path& cipher_dir,
                               const SecureString& password) = 0;
    virtual BackendResult mount(const std::filesystem::path& cipher_dir,
                                const std::filesystem::path& mount_dir,
                                const SecureString& password) = 0;
    virtual BackendResult unmount(const std::filesystem::path& mount_dir) = 0;
};
```

---

## 6. 测试与验收标准

### 6.1 单元测试（CTest）

使用 `MockBackend` 覆盖以下逻辑（无需真实 FUSE 挂载，可在任意环境毫秒级运行）：
- 未初始化目录执行 `open` / `lock` 返回 `NotInitialized`。
- `init` → `open`（错口令失败）→ `open`（对口令成功）→ 重复 `open` 幂等 → `lock` → 重复 `lock` 幂等。
- 挂载点非空时 `open` 被安全拦截（`MountPointNotEmpty`）。
- 锁定时后端返回 `MountBusy`，`VaultManager` 正确透传占用提示。
- `vault.meta` 读写与损坏文件容错解析。

### 6.2 端到端验收场景（E2E）

1. **创建与加密**：`fvault init` 成功创建保护区，生成 `cipher/` 与 `vault.meta`。
2. **错口令拦截**：`fvault open` 输入错误口令被拒绝，挂载点为空。
3. **正常使用**：`fvault open` 输入正确口令，在挂载点内新建、编辑、复制、删除含中文名和敏感关键字的文本/二进制文件。
4. **一键锁定与防读取验证**：
   - 执行 `fvault lock` 成功卸载。
   - 查看挂载点确认无任何文件可见。
   - 在 `cipher/` 下执行 `grep -rn "敏感关键字"` 与 `strings` 验证磁盘上不存在明文内容。
5. **占用保护验证**：打开挂载点内文件或 `cd` 进挂载点后执行 `fvault lock`，工具能提示占用进程并拒绝静默失败。
6. **二次解锁完整性**：重新 `fvault open` 输入正确口令，验证此前存入的文件内容哈希（`sha256sum`）完全一致。
7. **断网验证**：确认全程无任何网络请求，离线环境完整跑通。
