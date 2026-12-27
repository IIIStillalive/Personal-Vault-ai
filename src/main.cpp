#include "fvault/gocryptfs_backend.hpp"
#include "fvault/secure_memory.hpp"
#include "fvault/vault_backend.hpp"
#include "fvault/vault_manager.hpp"

#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>

namespace {

constexpr int kExitOk = 0;
constexpr int kExitError = 1;
constexpr int kExitUsage = 2;
constexpr int kExitInvalidPassword = 3;
constexpr int kExitMountBusy = 4;

constexpr size_t kRecommendedMinPasswordLen = 6;

struct CliOptions {
    bool show_help = false;
    std::string command;
    std::filesystem::path vault_dir;
    std::filesystem::path mount_dir;
    bool has_mount_override = false;
};

void print_usage(std::ostream& os) {
    os << "用法：\n"
       << "  fvault <command> <vault_dir> [--mount <mount_dir>]\n"
       << "  fvault --help | -h\n"
       << "\n"
       << "子命令：\n"
       << "  init     初始化并创建一个新的加密保险箱\n"
       << "  open     输入口令解锁并挂载保险箱\n"
       << "  lock     同步落盘并卸载锁定保险箱\n"
       << "  status   查看保险箱当前状态与路径信息\n"
       << "\n"
       << "选项：\n"
       << "  --mount <dir>   指定挂载点目录（默认 <vault_dir>_open）\n"
       << "  -h, --help      显示此帮助信息\n"
       << "\n"
       << "说明：\n"
       << "  出于安全考虑，本工具不接受命令行或环境变量传递口令，\n"
       << "  仅在交互提示中关闭回显读取。\n";
}

bool is_valid_command(std::string_view cmd) noexcept {
    return cmd == "init" || cmd == "open" || cmd == "lock" || cmd == "status";
}

int exit_code_for_error(fvault::VaultError code) noexcept {
    switch (code) {
        case fvault::VaultError::Ok:
        case fvault::VaultError::AlreadyLocked:
        case fvault::VaultError::AlreadyUnlocked:
            return kExitOk;
        case fvault::VaultError::InvalidPassword:
            return kExitInvalidPassword;
        case fvault::VaultError::MountBusy:
            return kExitMountBusy;
        default:
            return kExitError;
    }
}

bool parse_args(int argc, char* argv[], CliOptions& opts, std::string& error_out) {
    if (argc < 2) {
        error_out = "缺少子命令。";
        return false;
    }

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            opts.show_help = true;
            return true;
        }

        if (arg == "--mount") {
            if (opts.has_mount_override) {
                error_out = "参数重复：--mount 只能指定一次。";
                return false;
            }
            if (i + 1 >= argc) {
                error_out = "参数错误：--mount 缺少挂载目录路径。";
                return false;
            }
            const std::string_view val = argv[++i];
            if (val.empty()) {
                error_out = "参数错误：--mount 挂载目录路径不能为空。";
                return false;
            }
            opts.mount_dir = val;
            opts.has_mount_override = true;
            continue;
        }

        constexpr std::string_view kMountPrefix = "--mount=";
        if (arg.rfind(kMountPrefix, 0) == 0) {
            if (opts.has_mount_override) {
                error_out = "参数重复：--mount 只能指定一次。";
                return false;
            }
            const std::string_view val = arg.substr(kMountPrefix.size());
            if (val.empty()) {
                error_out = "参数错误：--mount= 挂载目录路径不能为空。";
                return false;
            }
            opts.mount_dir = val;
            opts.has_mount_override = true;
            continue;
        }

        if (arg == "--password" || arg.rfind("--password=", 0) == 0) {
            error_out = "出于安全考虑，禁止通过命令行传递口令，请在交互提示中输入。";
            return false;
        }

        if (!arg.empty() && arg[0] == '-') {
            error_out = "未知参数: " + std::string(arg);
            return false;
        }

        if (opts.command.empty()) {
            opts.command = std::string(arg);
        } else if (opts.vault_dir.empty()) {
            if (arg.empty()) {
                error_out = "参数错误：<vault_dir> 不能为空。";
                return false;
            }
            opts.vault_dir = arg;
        } else {
            error_out = "多余的位置参数: " + std::string(arg);
            return false;
        }
    }

    if (opts.command.empty()) {
        error_out = "缺少子命令。";
        return false;
    }
    if (!is_valid_command(opts.command)) {
        error_out = "未知子命令: " + opts.command;
        return false;
    }
    if (opts.vault_dir.empty()) {
        error_out = "缺少必填参数 <vault_dir>。";
        return false;
    }
    return true;
}

void print_status(std::ostream& os, const fvault::VaultStatus& st) {
    os << "状态: " << fvault::to_string(st.state) << '\n';
    os << "加密后端: " << (st.backend.empty() ? "unknown" : st.backend) << '\n';
    os << "保险箱目录: " << st.vault_dir.string() << '\n';
    os << "密文目录: " << st.cipher_dir.string() << '\n';
    os << "挂载点: " << st.mount_dir.string() << '\n';
    if (!st.detail.empty()) {
        os << "详情: " << st.detail << '\n';
    }
}

int handle_init(fvault::VaultManager& manager, const CliOptions& opts) {
    fvault::SecureString pass1;
    std::string err;
    if (!fvault::read_password_no_echo("请输入保险箱口令: ", pass1, &err)) {
        std::cerr << "错误：读取口令失败：" << err << '\n';
        return kExitError;
    }
    if (pass1.empty()) {
        pass1.clear();
        std::cerr << "错误：口令不能为空。\n";
        return kExitError;
    }
    if (pass1.size() < kRecommendedMinPasswordLen) {
        std::cerr << "提示：建议口令长度至少 " << kRecommendedMinPasswordLen << " 位。\n";
    }

    fvault::SecureString pass2;
    if (!fvault::read_password_no_echo("请再次输入口令确认: ", pass2, &err)) {
        pass1.clear();
        pass2.clear();
        std::cerr << "错误：读取确认口令失败：" << err << '\n';
        return kExitError;
    }
    if (!pass1.equals_const_time(pass2)) {
        pass1.clear();
        pass2.clear();
        std::cerr << "错误：两次输入的口令不一致，已取消创建。\n";
        return kExitError;
    }
    pass2.clear();

    const fvault::VaultResult res = manager.init(opts.vault_dir, pass1, opts.mount_dir);
    pass1.clear();

    if (res.code != fvault::VaultError::Ok) {
        std::cerr << "错误：" << (res.message.empty() ? "初始化保险箱失败" : res.message) << '\n';
        return exit_code_for_error(res.code);
    }

    std::cout << "保险箱初始化成功。\n"
              << "加密数据目录: " << res.status.cipher_dir.string() << '\n'
              << "默认挂载点: " << res.status.mount_dir.string() << '\n'
              << "下一步可执行以下命令解锁保险箱：\n"
              << "  fvault open " << opts.vault_dir.string();
    if (opts.has_mount_override) {
        std::cout << " --mount " << opts.mount_dir.string();
    }
    std::cout << '\n';
    return kExitOk;
}

int handle_open(fvault::VaultManager& manager, const CliOptions& opts) {
    const fvault::VaultStatus st = manager.status(opts.vault_dir, opts.mount_dir);
    if (st.state == fvault::VaultState::Unlocked) {
        std::cout << "保险箱已处于解锁状态，当前挂载点: " << st.mount_dir.string() << '\n';
        return kExitOk;
    }
    if (st.state == fvault::VaultState::Uninitialized) {
        std::cerr << "错误：保险箱尚未初始化，请先执行 fvault init "
                  << opts.vault_dir.string() << '\n';
        if (!st.detail.empty()) {
            std::cerr << "详情: " << st.detail << '\n';
        }
        return kExitError;
    }
    if (st.state == fvault::VaultState::Dirty) {
        std::cerr << "错误：保险箱处于异常状态（DIRTY），无法直接解锁。\n";
        if (!st.detail.empty()) {
            std::cerr << "详情: " << st.detail << '\n';
        }
        std::cerr << "提示：请先执行 fvault status 查看详情，或尝试 fvault lock 清理残留挂载。\n";
        return kExitError;
    }

    fvault::SecureString pass;
    std::string err;
    if (!fvault::read_password_no_echo("请输入保险箱口令: ", pass, &err)) {
        std::cerr << "错误：读取口令失败：" << err << '\n';
        return kExitError;
    }
    if (pass.empty()) {
        pass.clear();
        std::cerr << "错误：口令不能为空。\n";
        return kExitError;
    }

    const fvault::VaultResult res = manager.open(opts.vault_dir, pass, opts.mount_dir);
    pass.clear();

    if (res.code == fvault::VaultError::Ok ||
        res.code == fvault::VaultError::AlreadyUnlocked) {
        std::cout << "保险箱已解锁，挂载点: " << res.status.mount_dir.string() << '\n'
                  << "现在可像普通文件夹一样存取文件；离开前请执行 fvault lock 锁定。\n";
        return kExitOk;
    }

    if (res.code == fvault::VaultError::InvalidPassword) {
        std::cerr << "错误：" << (res.message.empty() ? "口令错误，拒绝访问" : res.message)
                  << '\n';
        return kExitInvalidPassword;
    }

    std::cerr << "错误：" << (res.message.empty() ? "解锁保险箱失败" : res.message) << '\n';
    return exit_code_for_error(res.code);
}

int handle_lock(fvault::VaultManager& manager, const CliOptions& opts) {
    const fvault::VaultResult res = manager.lock(opts.vault_dir, opts.mount_dir);
    if (res.code == fvault::VaultError::Ok) {
        std::cout << "保险箱已锁定，明文挂载点已不可读。\n";
        return kExitOk;
    }
    if (res.code == fvault::VaultError::AlreadyLocked) {
        std::cout << "保险箱已处于锁定状态，明文挂载点已不可读。\n";
        return kExitOk;
    }

    std::cerr << "错误：" << (res.message.empty() ? "锁定保险箱失败" : res.message) << '\n';
    return exit_code_for_error(res.code);
}

int handle_status(fvault::VaultManager& manager, const CliOptions& opts) {
    const fvault::VaultStatus st = manager.status(opts.vault_dir, opts.mount_dir);
    print_status(std::cout, st);
    return kExitOk;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (!fvault::disable_core_dump()) {
        std::cerr << "警告：无法禁用 core dump（PR_SET_DUMPABLE=0 失败），请留意系统转储策略。\n";
    }

    try {
        CliOptions opts;
        std::string parse_err;
        if (!parse_args(argc, argv, opts, parse_err)) {
            std::cerr << "错误：" << parse_err << "\n\n";
            print_usage(std::cerr);
            return kExitUsage;
        }

        if (opts.show_help) {
            print_usage(std::cout);
            return kExitOk;
        }

        fvault::VaultManager manager(std::make_unique<fvault::GocryptfsBackend>());

        if (opts.command == "init") {
            return handle_init(manager, opts);
        }
        if (opts.command == "open") {
            return handle_open(manager, opts);
        }
        if (opts.command == "lock") {
            return handle_lock(manager, opts);
        }
        if (opts.command == "status") {
            return handle_status(manager, opts);
        }

        std::cerr << "错误：未知子命令: " << opts.command << "\n\n";
        print_usage(std::cerr);
        return kExitUsage;
    } catch (const std::exception& ex) {
        std::cerr << "错误：" << ex.what() << '\n';
        return kExitError;
    } catch (...) {
        std::cerr << "错误：发生未知内部异常。\n";
        return kExitError;
    }
}
