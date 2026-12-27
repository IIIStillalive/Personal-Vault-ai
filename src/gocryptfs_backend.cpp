#include "fvault/gocryptfs_backend.hpp"

#include "fvault/mount_inspector.hpp"
#include "fvault/process_runner.hpp"
#include "fvault/sys_utils.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cctype>
#include <cstddef>
#include <cerrno>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>

namespace fvault {
namespace {

constexpr int kGocryptfsPasswordIncorrectExitCode = 12;
constexpr size_t kMaxErrorSummaryLength = 512;

std::string to_lower_ascii(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char ch : input) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

bool contains_case_insensitive(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) {
        return true;
    }
    return to_lower_ascii(haystack).find(to_lower_ascii(needle)) != std::string::npos;
}

std::string trim_copy(std::string_view input) {
    size_t start = 0;
    while (start < input.size() &&
           std::isspace(static_cast<unsigned char>(input[start])) != 0) {
        ++start;
    }
    size_t end = input.size();
    while (end > start &&
           std::isspace(static_cast<unsigned char>(input[end - 1])) != 0) {
        --end;
    }
    return std::string(input.substr(start, end - start));
}

void redact_secret_in_place(std::string& text, const SecureString* secret) {
    if (secret == nullptr || secret->empty()) {
        return;
    }
    const std::string_view needle(secret->data(), secret->size());
    static constexpr std::string_view kReplacement = "[REDACTED]";
    size_t pos = 0;
    while ((pos = text.find(needle, pos)) != std::string::npos) {
        text.replace(pos, needle.size(), kReplacement);
        pos += kReplacement.size();
    }
}

std::string sanitize_stderr_summary(const std::string& stderr_data,
                                    const SecureString* secret) {
    std::istringstream stream(stderr_data);
    std::string line;
    std::string summary;

    while (std::getline(stream, line)) {
        if (line.find("SwitchToSyslog") != std::string::npos) {
            continue;
        }
        const std::string trimmed = trim_copy(line);
        if (trimmed.empty()) {
            continue;
        }
        if (!summary.empty()) {
            summary += "; ";
        }
        summary += trimmed;
        if (summary.size() >= kMaxErrorSummaryLength) {
            break;
        }
    }

    redact_secret_in_place(summary, secret);

    if (summary.size() > kMaxErrorSummaryLength) {
        summary.resize(kMaxErrorSummaryLength);
        summary += "...";
    }
    return summary;
}

std::string format_process_failure(const char* action,
                                   const ProcessResult& proc,
                                   const SecureString* secret) {
    std::string msg = action;
    if (!proc.started) {
        msg += " 启动失败: ";
        msg += proc.error_message.empty() ? "无法创建子进程" : proc.error_message;
        redact_secret_in_place(msg, secret);
        return msg;
    }
    if (proc.term_signal != 0) {
        msg += " 被信号终止 (signal=" + std::to_string(proc.term_signal) + ")";
        return msg;
    }
    msg += " 失败 (exit_code=" + std::to_string(proc.exit_code) + ")";
    const std::string detail = sanitize_stderr_summary(proc.stderr_data, secret);
    if (!detail.empty()) {
        msg += ": " + detail;
    }
    return msg;
}

}  // namespace

std::string GocryptfsBackend::name() const {
    return "gocryptfs";
}

BackendResult GocryptfsBackend::init(const std::filesystem::path& cipher_dir,
                                     const SecureString& password) {
    if (password.empty()) {
        return {VaultError::InvalidPassword, "口令不能为空"};
    }

    const std::optional<std::filesystem::path> gocryptfs_bin = find_executable("gocryptfs");
    if (!gocryptfs_bin.has_value()) {
        return {VaultError::BackendNotFound, "未找到 gocryptfs 可执行文件"};
    }

    std::error_code ec;
    std::filesystem::create_directories(cipher_dir, ec);
    if (ec) {
        return {VaultError::IoError, std::string("创建密文目录失败: ") + ec.message()};
    }

    if (::chmod(cipher_dir.c_str(), 0700) != 0) {
        const int err = errno;
        return {VaultError::IoError,
                format_errno_message("设置密文目录权限(0700)失败: ", err)};
    }

    const ProcessResult proc = run_process(
        {gocryptfs_bin->string(), "-init", "-q", "--", cipher_dir.string()},
        &password);

    // WSL2 environments without rsyslog emit a harmless SwitchToSyslog warning
    // on stderr; rely solely on exit status rather than stderr emptiness.
    if (proc.started && proc.term_signal == 0 && proc.exit_code == 0) {
        return {VaultError::Ok, {}};
    }

    return {VaultError::IoError,
            format_process_failure("gocryptfs 初始化", proc, &password)};
}

BackendResult GocryptfsBackend::mount(const std::filesystem::path& cipher_dir,
                                      const std::filesystem::path& mount_dir,
                                      const SecureString& password) {
    if (password.empty()) {
        return {VaultError::InvalidPassword, "口令不能为空"};
    }

    const std::optional<std::filesystem::path> gocryptfs_bin = find_executable("gocryptfs");
    if (!gocryptfs_bin.has_value()) {
        return {VaultError::BackendNotFound, "未找到 gocryptfs 可执行文件"};
    }

    const ProcessResult proc = run_process(
        {gocryptfs_bin->string(), "-q", "--", cipher_dir.string(), mount_dir.string()},
        &password);

    if (proc.started && proc.term_signal == 0 && proc.exit_code == 0) {
        return {VaultError::Ok, {}};
    }
    if (proc.started && proc.term_signal == 0 &&
        proc.exit_code == kGocryptfsPasswordIncorrectExitCode) {
        return {VaultError::InvalidPassword, "口令错误，拒绝访问"};
    }

    return {VaultError::IoError,
            format_process_failure("gocryptfs 挂载", proc, &password)};
}

BackendResult GocryptfsBackend::unmount(const std::filesystem::path& mount_dir) {
    std::optional<std::filesystem::path> fusermount_bin = find_executable("fusermount3");
    if (!fusermount_bin.has_value()) {
        fusermount_bin = find_executable("fusermount");
    }
    if (!fusermount_bin.has_value()) {
        return {VaultError::BackendNotFound, "未找到 fusermount3 或 fusermount 可执行文件"};
    }

    ::sync();

    const ProcessResult proc = run_process(
        {fusermount_bin->string(), "-u", "--", mount_dir.string()});

    if (proc.started && proc.term_signal == 0 && proc.exit_code == 0) {
        return {VaultError::Ok, {}};
    }

    const BusyProcessResult busy = inspect_busy_processes(mount_dir);
    const bool stderr_busy = contains_case_insensitive(proc.stderr_data, "busy");
    const bool has_busy_procs = (busy.status == BusyCheckStatus::Busy);

    if (stderr_busy || has_busy_procs) {
        std::string msg = "挂载点正被占用，无法卸载";
        if (busy.status == BusyCheckStatus::Failed && !busy.detail.empty()) {
            msg += "（未能获取占用进程信息: " + busy.detail + "）";
        } else if (!busy.detail.empty()) {
            msg += ":\n" + busy.detail;
        }
        return {VaultError::MountBusy, msg};
    }

    std::string msg = format_process_failure("fusermount 卸载", proc, nullptr);
    if (busy.status == BusyCheckStatus::Failed && !busy.detail.empty()) {
        msg += " (" + busy.detail + ")";
    }
    return {VaultError::IoError, msg};
}

}  // namespace fvault
