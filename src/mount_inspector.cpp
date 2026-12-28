#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "fvault/mount_inspector.hpp"
#include "fvault/process_runner.hpp"
#include "fvault/sys_utils.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace fvault {

namespace {

constexpr const char* kProcSelfMountsPath = "/proc/self/mounts";
constexpr size_t kReadChunkBytes = 4096;

void set_error(std::string* error_out, const std::string& message) {
    if (error_out != nullptr) {
        *error_out = message;
    }
}

bool is_octal_digit(char ch) noexcept {
    return ch >= '0' && ch <= '7';
}

std::string decode_octal_escapes(const std::string& raw) {
    std::string decoded;
    decoded.reserve(raw.size());

    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 3 < raw.size() &&
            is_octal_digit(raw[i + 1]) &&
            is_octal_digit(raw[i + 2]) &&
            is_octal_digit(raw[i + 3])) {
            const int value = ((raw[i + 1] - '0') << 6) |
                              ((raw[i + 2] - '0') << 3) |
                              (raw[i + 3] - '0');
            if (value <= 255) {
                decoded.push_back(static_cast<char>(value));
                i += 3;
                continue;
            }
        }
        decoded.push_back(raw[i]);
    }

    return decoded;
}

std::string strip_trailing_slashes(std::string path_str) {
    while (path_str.size() > 1 && path_str.back() == '/') {
        path_str.pop_back();
    }
    return path_str;
}

std::string normalize_mount_path(const std::filesystem::path& path) {
    if (path.empty()) {
        return {};
    }
    return strip_trailing_slashes(path.lexically_normal().string());
}

std::vector<std::string> split_fields(const std::string& line) {
    std::vector<std::string> fields;
    size_t pos = 0;
    const size_t len = line.size();

    while (pos < len) {
        while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) {
            ++pos;
        }
        if (pos >= len) {
            break;
        }
        const size_t start = pos;
        while (pos < len && line[pos] != ' ' && line[pos] != '\t') {
            ++pos;
        }
        fields.emplace_back(line, start, pos - start);
    }

    return fields;
}

std::string trim_copy(const std::string& input) {
    const size_t start = input.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        return {};
    }
    const size_t end = input.find_last_not_of(" \t\r\n");
    return input.substr(start, end - start + 1);
}

bool read_file_all(const char* path, std::string& content_out, std::string* error_out) {
    content_out.clear();

    int raw_fd = -1;
    do {
        raw_fd = ::open(path, O_RDONLY | O_CLOEXEC);
    } while (raw_fd < 0 && errno == EINTR);

    if (raw_fd < 0) {
        const int saved_errno = errno;
        set_error(error_out,
                  format_errno_message((std::string("Failed to open ") + path + ": ").c_str(),
                                       saved_errno));
        return false;
    }

    UniqueFd fd(raw_fd);
    char buffer[kReadChunkBytes];
    while (true) {
        const ssize_t n = ::read(fd.get(), buffer, sizeof(buffer));
        if (n < 0) {
            const int saved_errno = errno;
            if (saved_errno == EINTR) {
                continue;
            }
            set_error(error_out,
                      format_errno_message((std::string("Failed to read ") + path + ": ").c_str(),
                                           saved_errno));
            content_out.clear();
            return false;
        }
        if (n == 0) {
            break;
        }
        content_out.append(buffer, static_cast<size_t>(n));
    }

    return true;
}

}  // namespace

std::vector<MountEntry> parse_mounts_text(const std::string& content) {
    std::vector<MountEntry> entries;
    std::istringstream stream(content);
    std::string line;

    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }

        const std::vector<std::string> fields = split_fields(line);
        if (fields.size() < 4) {
            continue;
        }

        MountEntry entry;
        entry.source = decode_octal_escapes(fields[0]);
        entry.mount_point = decode_octal_escapes(fields[1]);
        entry.fs_type = decode_octal_escapes(fields[2]);
        entry.options = decode_octal_escapes(fields[3]);
        entries.push_back(std::move(entry));
    }

    return entries;
}

std::optional<MountEntry> find_mount_entry_in_text(
    const std::string& content,
    const std::filesystem::path& mount_dir) {
    if (mount_dir.empty()) {
        return std::nullopt;
    }

    std::filesystem::path resolved_target = mount_dir;
    if (resolved_target.is_relative()) {
        std::error_code ec;
        const std::filesystem::path abs_target = std::filesystem::absolute(resolved_target, ec);
        if (!ec && !abs_target.empty()) {
            resolved_target = abs_target;
        }
    }

    const std::string target = normalize_mount_path(resolved_target);
    if (target.empty()) {
        return std::nullopt;
    }

    std::optional<MountEntry> match;
    const std::vector<MountEntry> entries = parse_mounts_text(content);
    for (const MountEntry& entry : entries) {
        if (normalize_mount_path(entry.mount_point) == target) {
            match = entry;
        }
    }

    return match;
}

std::optional<MountEntry> find_mount_entry(
    const std::filesystem::path& mount_dir,
    std::string* error_out) {
    if (error_out != nullptr) {
        error_out->clear();
    }

    std::string content;
    if (!read_file_all(kProcSelfMountsPath, content, error_out)) {
        return std::nullopt;
    }

    return find_mount_entry_in_text(content, mount_dir);
}

bool is_mounted_as(const std::filesystem::path& mount_dir,
                   const std::string& fstype,
                   std::string* error_out) {
    if (error_out != nullptr) {
        error_out->clear();
    }
    const std::optional<MountEntry> entry = find_mount_entry(mount_dir, error_out);
    return entry.has_value() && entry->fs_type == fstype;
}

DirEmptyState check_directory_empty(const std::filesystem::path& dir,
                                    std::string* error_out) {
    if (error_out != nullptr) {
        error_out->clear();
    }

    if (dir.empty()) {
        set_error(error_out, "Directory path is empty");
        return DirEmptyState::NotFound;
    }

    std::error_code ec;
    const std::filesystem::file_status st = std::filesystem::status(dir, ec);
    if (ec) {
        if (ec == std::errc::no_such_file_or_directory) {
            return DirEmptyState::NotFound;
        }
        if (ec == std::errc::not_a_directory) {
            return DirEmptyState::NotDirectory;
        }
        set_error(error_out, "Failed to stat directory: " + ec.message());
        return DirEmptyState::Error;
    }

    if (!std::filesystem::exists(st)) {
        return DirEmptyState::NotFound;
    }
    if (!std::filesystem::is_directory(st)) {
        return DirEmptyState::NotDirectory;
    }

    std::filesystem::directory_iterator it(dir, ec);
    if (ec) {
        set_error(error_out, "Failed to iterate directory: " + ec.message());
        return DirEmptyState::Error;
    }

    if (it == std::filesystem::directory_iterator()) {
        return DirEmptyState::Empty;
    }
    return DirEmptyState::NotEmpty;
}

bool is_directory_empty(const std::filesystem::path& dir,
                        std::string* error_out) {
    if (error_out != nullptr) {
        error_out->clear();
    }
    return check_directory_empty(dir, error_out) == DirEmptyState::Empty;
}

BusyProcessResult inspect_busy_processes(const std::filesystem::path& mount_dir) {
    const std::optional<std::filesystem::path> fuser_path = find_executable("fuser");
    if (!fuser_path.has_value()) {
        return {BusyCheckStatus::Failed,
                "Unable to inspect busy processes: fuser is not installed."};
    }

    // psmisc fuser (e.g. Ubuntu 24.04's 23.7) rejects "--" with "No process specification given".
    // Prefix "./" if a relative path begins with '-' to prevent option injection.
    std::string target_arg = mount_dir.string();
    if (!target_arg.empty() && target_arg[0] == '-') {
        target_arg = "./" + target_arg;
    }

    const ProcessResult result =
        run_process({fuser_path->string(), "-m", "-v", target_arg});
    if (!result.started) {
        return {BusyCheckStatus::Failed,
                "Failed to execute fuser: " + result.error_message};
    }
    if (result.term_signal != 0) {
        return {BusyCheckStatus::Failed,
                "fuser terminated by signal " + std::to_string(result.term_signal) + "."};
    }

    const std::string out = trim_copy(result.stdout_data);
    const std::string err = trim_copy(result.stderr_data);

    if (result.exit_code == 1 && out.empty() && err.empty()) {
        return {BusyCheckStatus::NoBusy, {}};
    }

    std::string summary;
    if (!out.empty() && !err.empty()) {
        summary = out + "\n" + err;
    } else if (!out.empty()) {
        summary = out;
    } else if (!err.empty()) {
        summary = err;
    }

    if (result.exit_code == 0) {
        return {BusyCheckStatus::Busy,
                summary.empty() ? "Mount point is busy (fuser returned 0)." : summary};
    }

    if (!summary.empty()) {
        return {BusyCheckStatus::Failed,
                "fuser exited with code " + std::to_string(result.exit_code) + ": " + summary};
    }
    return {BusyCheckStatus::Failed,
            "fuser exited with code " + std::to_string(result.exit_code) + "."};
}

std::string find_busy_processes(const std::filesystem::path& mount_dir) {
    return inspect_busy_processes(mount_dir).detail;
}

}  // namespace fvault
