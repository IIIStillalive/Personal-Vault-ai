#include "fvault/vault_manager.hpp"

#include "fvault/sys_utils.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace fvault {
namespace {

constexpr int kVaultMetaVersion = 1;
constexpr const char* kVaultMetaFileName = "vault.meta";
constexpr const char* kCipherDirName = "cipher";
// Default backend config marker per SPEC.md §3.1/§3.2. Keeping only the marker
// filename avoids coupling VaultManager to GocryptfsBackend headers or CLI details.
constexpr const char* kBackendConfigFileName = "gocryptfs.conf";
constexpr size_t kMaxMetaFileBytes = 64 * 1024;

std::atomic<unsigned long long> g_temp_file_seq{0};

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

bool contains_line_break(std::string_view input) noexcept {
    return input.find('\n') != std::string_view::npos ||
           input.find('\r') != std::string_view::npos;
}

void set_error(std::string* error_out, std::string message) {
    if (error_out != nullptr) {
        *error_out = std::move(message);
    }
}

std::filesystem::path normalize_dir_path(const std::filesystem::path& path) {
    std::filesystem::path norm = path.lexically_normal();
    while (!norm.empty() && norm != norm.root_path() && norm.filename().empty()) {
        norm = norm.parent_path();
    }
    return norm;
}

std::filesystem::path default_mount_path(const std::filesystem::path& vault_dir) {
    const std::filesystem::path norm = normalize_dir_path(vault_dir);
    return std::filesystem::path(norm.string() + "_open");
}

bool write_all_fd(int fd, const char* data, size_t size, int& err_out) noexcept {
    size_t written = 0;
    while (written < size) {
        const ssize_t n = ::write(fd, data + written, size - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            err_out = errno;
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

bool fsync_retry(int fd, int& err_out) noexcept {
    for (;;) {
        if (::fsync(fd) == 0) {
            return true;
        }
        if (errno == EINTR) {
            continue;
        }
        err_out = errno;
        return false;
    }
}

bool ensure_directory_0700(const std::filesystem::path& dir, std::string* error_out) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        set_error(error_out, std::string("创建目录失败: ") + ec.message());
        return false;
    }
    if (::chmod(dir.c_str(), 0700) != 0) {
        const int err = errno;
        set_error(error_out, format_errno_message("设置目录权限(0700)失败: ", err));
        return false;
    }
    return true;
}

bool parse_strict_int(std::string_view text, int& out) noexcept {
    if (text.empty()) {
        return false;
    }
    int value = 0;
    const char* begin = text.data();
    const char* end = text.data() + text.size();
    const std::from_chars_result rc = std::from_chars(begin, end, value);
    if (rc.ec != std::errc() || rc.ptr != end) {
        return false;
    }
    out = value;
    return true;
}

}  // namespace

const char* to_string(VaultState state) noexcept {
    switch (state) {
        case VaultState::Uninitialized:
            return "UNINITIALIZED";
        case VaultState::Locked:
            return "LOCKED";
        case VaultState::Unlocked:
            return "UNLOCKED";
        case VaultState::Dirty:
            return "DIRTY";
    }
    return "DIRTY";
}

bool parse_vault_meta(const std::string& content,
                      VaultMeta& out,
                      std::string* error_out) {
    VaultMeta parsed;
    bool has_version = false;
    bool has_backend = false;
    bool has_default_mount = false;

    std::istringstream stream(content);
    std::string raw_line;
    size_t line_no = 0;

    while (std::getline(stream, raw_line)) {
        ++line_no;
        if (!raw_line.empty() && raw_line.back() == '\r') {
            raw_line.pop_back();
        }
        const std::string line = trim_copy(raw_line);
        if (line.empty() || line[0] == '#') {
            continue;
        }

        const size_t eq_pos = line.find('=');
        if (eq_pos == std::string::npos) {
            set_error(error_out,
                      "vault.meta 第 " + std::to_string(line_no) + " 行缺少 '='");
            return false;
        }

        const std::string key = trim_copy(std::string_view(line).substr(0, eq_pos));
        const std::string value = trim_copy(std::string_view(line).substr(eq_pos + 1));

        if (key.empty()) {
            set_error(error_out,
                      "vault.meta 第 " + std::to_string(line_no) + " 行键为空");
            return false;
        }

        if (key == "version") {
            if (has_version) {
                set_error(error_out, "vault.meta 包含重复字段: version");
                return false;
            }
            int ver = 0;
            if (!parse_strict_int(value, ver) || ver != kVaultMetaVersion) {
                set_error(error_out,
                          "vault.meta 不支持的 version 值: '" + value + "'");
                return false;
            }
            parsed.version = ver;
            has_version = true;
        } else if (key == "backend") {
            if (has_backend) {
                set_error(error_out, "vault.meta 包含重复字段: backend");
                return false;
            }
            if (value.empty()) {
                set_error(error_out, "vault.meta 中 backend 不能为空");
                return false;
            }
            parsed.backend = value;
            has_backend = true;
        } else if (key == "default_mount") {
            if (has_default_mount) {
                set_error(error_out, "vault.meta 包含重复字段: default_mount");
                return false;
            }
            if (value.empty()) {
                set_error(error_out, "vault.meta 中 default_mount 不能为空");
                return false;
            }
            parsed.default_mount = std::filesystem::path(value);
            has_default_mount = true;
        } else {
            set_error(error_out,
                      "vault.meta 包含未知字段: '" + key + "'");
            return false;
        }
    }

    if (!has_version) {
        set_error(error_out, "vault.meta 缺少必填字段: version");
        return false;
    }
    if (!has_backend) {
        set_error(error_out, "vault.meta 缺少必填字段: backend");
        return false;
    }
    if (!has_default_mount) {
        set_error(error_out, "vault.meta 缺少必填字段: default_mount");
        return false;
    }

    out = std::move(parsed);
    return true;
}

bool read_vault_meta(const std::filesystem::path& meta_path,
                     VaultMeta& out,
                     std::string* error_out) {
    const int raw_fd = ::open(meta_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (raw_fd < 0) {
        const int err = errno;
        set_error(error_out, format_errno_message("打开 vault.meta 失败: ", err));
        return false;
    }
    UniqueFd fd(raw_fd);

    struct stat st {};
    if (::fstat(fd.get(), &st) != 0) {
        const int err = errno;
        set_error(error_out, format_errno_message("读取 vault.meta 属性失败: ", err));
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        set_error(error_out, "vault.meta 不是普通文件");
        return false;
    }
    if (st.st_size > static_cast<off_t>(kMaxMetaFileBytes)) {
        set_error(error_out, "vault.meta 文件过大，疑似损坏");
        return false;
    }

    std::string content;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd.get(), buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            const int err = errno;
            set_error(error_out, format_errno_message("读取 vault.meta 失败: ", err));
            return false;
        }
        if (n == 0) {
            break;
        }
        if (content.size() + static_cast<size_t>(n) > kMaxMetaFileBytes) {
            set_error(error_out, "vault.meta 文件过大，疑似损坏");
            return false;
        }
        content.append(buf, static_cast<size_t>(n));
    }

    return parse_vault_meta(content, out, error_out);
}

bool write_vault_meta(const std::filesystem::path& meta_path,
                      const VaultMeta& meta,
                      std::string* error_out) {
    if (meta.version != kVaultMetaVersion) {
        set_error(error_out, "不支持的 vault.meta version");
        return false;
    }
    if (meta.backend.empty() || contains_line_break(meta.backend)) {
        set_error(error_out, "vault.meta 中 backend 字段非法");
        return false;
    }
    const std::string mount_str = meta.default_mount.string();
    if (mount_str.empty() || contains_line_break(mount_str)) {
        set_error(error_out, "vault.meta 中 default_mount 字段非法");
        return false;
    }

    const std::string content =
        "version=" + std::to_string(meta.version) + "\n"
        "backend=" + meta.backend + "\n"
        "default_mount=" + mount_str + "\n";

    const unsigned long long seq = g_temp_file_seq.fetch_add(1, std::memory_order_relaxed);
    const std::filesystem::path tmp_path(
        meta_path.string() + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq));

    const int raw_fd = ::open(tmp_path.c_str(),
                              O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                              0600);
    if (raw_fd < 0) {
        const int err = errno;
        set_error(error_out, format_errno_message("创建 vault.meta 临时文件失败: ", err));
        return false;
    }
    UniqueFd fd(raw_fd);

    int sys_err = 0;
    if (!write_all_fd(fd.get(), content.data(), content.size(), sys_err)) {
        fd.reset();
        (void)::unlink(tmp_path.c_str());
        set_error(error_out, format_errno_message("写入 vault.meta 临时文件失败: ", sys_err));
        return false;
    }

    if (!fsync_retry(fd.get(), sys_err)) {
        fd.reset();
        (void)::unlink(tmp_path.c_str());
        set_error(error_out, format_errno_message("fsync vault.meta 临时文件失败: ", sys_err));
        return false;
    }

    const int fd_to_close = fd.release();
    if (::close(fd_to_close) != 0) {
        const int err = errno;
        (void)::unlink(tmp_path.c_str());
        set_error(error_out, format_errno_message("关闭 vault.meta 临时文件失败: ", err));
        return false;
    }

    if (::rename(tmp_path.c_str(), meta_path.c_str()) != 0) {
        const int err = errno;
        (void)::unlink(tmp_path.c_str());
        set_error(error_out, format_errno_message("原子替换 vault.meta 失败: ", err));
        return false;
    }

    const std::filesystem::path parent_dir = meta_path.parent_path();
    const char* dir_cstr = parent_dir.empty() ? "." : parent_dir.c_str();
    const int dir_fd = ::open(dir_cstr, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd >= 0) {
        UniqueFd scoped_dir(dir_fd);
        (void)::fsync(scoped_dir.get());
    }

    return true;
}

VaultManager::VaultManager(std::unique_ptr<IVaultBackend> backend,
                           MountLookupFn mount_lookup)
    : backend_(std::move(backend)),
      mount_lookup_(std::move(mount_lookup)) {
    if (!mount_lookup_) {
        mount_lookup_ = [](const std::filesystem::path& mount_dir,
                           std::string* error_out) {
            return find_mount_entry(mount_dir, error_out);
        };
    }
}

VaultStatus VaultManager::status(const std::filesystem::path& vault_dir,
                                 const std::filesystem::path& mount_dir_override) const {
    VaultStatus st;
    st.vault_dir = normalize_dir_path(vault_dir);
    st.cipher_dir = st.vault_dir / kCipherDirName;
    if (backend_ != nullptr) {
        st.backend = backend_->name();
    }

    const std::filesystem::path meta_path = st.vault_dir / kVaultMetaFileName;
    const std::filesystem::path config_path = st.cipher_dir / kBackendConfigFileName;

    std::error_code ec;
    const bool meta_exists = std::filesystem::exists(meta_path, ec);
    if (ec) {
        st.state = VaultState::Dirty;
        st.mount_dir = mount_dir_override.empty()
                           ? default_mount_path(st.vault_dir)
                           : normalize_dir_path(mount_dir_override);
        st.detail = std::string("检查 vault.meta 失败: ") + ec.message();
        return st;
    }

    ec.clear();
    const bool config_exists = std::filesystem::exists(config_path, ec);
    if (ec) {
        st.state = VaultState::Dirty;
        st.mount_dir = mount_dir_override.empty()
                           ? default_mount_path(st.vault_dir)
                           : normalize_dir_path(mount_dir_override);
        st.detail = std::string("检查密文配置文件失败: ") + ec.message();
        return st;
    }

    VaultMeta meta;
    bool meta_valid = false;
    std::string meta_error;
    if (meta_exists) {
        meta_valid = read_vault_meta(meta_path, meta, &meta_error);
        if (meta_valid) {
            st.backend = meta.backend;
        }
    }

    if (!mount_dir_override.empty()) {
        st.mount_dir = normalize_dir_path(mount_dir_override);
    } else if (meta_valid) {
        st.mount_dir = meta.default_mount;
    } else {
        st.mount_dir = default_mount_path(st.vault_dir);
    }

    std::string mount_error;
    const std::optional<MountEntry> mount_entry =
        mount_lookup_(st.mount_dir, &mount_error);
    if (!mount_error.empty()) {
        st.state = VaultState::Dirty;
        st.detail = "查询挂载表失败: " + mount_error;
        return st;
    }

    if (!meta_exists && !config_exists) {
        if (mount_entry.has_value()) {
            st.state = VaultState::Dirty;
            st.detail = "元数据与密文配置缺失，但挂载点存在残留挂载: " + mount_entry->fs_type;
            return st;
        }
        st.state = VaultState::Uninitialized;
        st.detail = "保险箱未初始化";
        return st;
    }

    if (meta_exists && !meta_valid) {
        st.state = VaultState::Dirty;
        st.detail = "vault.meta 损坏: " + meta_error;
        if (mount_entry.has_value()) {
            st.detail += "（挂载点仍存在挂载: " + mount_entry->fs_type + "）";
        }
        return st;
    }

    if (!meta_exists) {
        st.state = VaultState::Dirty;
        st.detail = "缺少 vault.meta，但密文配置存在";
        if (mount_entry.has_value()) {
            st.detail += "（挂载点仍存在挂载: " + mount_entry->fs_type + "）";
        }
        return st;
    }

    if (!config_exists) {
        st.state = VaultState::Dirty;
        st.detail = std::string("缺少密文配置文件: ") + config_path.string();
        if (mount_entry.has_value()) {
            st.detail += "（挂载点仍存在挂载: " + mount_entry->fs_type + "）";
        }
        return st;
    }

    if (!mount_entry.has_value()) {
        st.state = VaultState::Locked;
        st.detail = "保险箱已锁定";
        return st;
    }

    const std::string expected_fstype = "fuse." + meta.backend;
    if (mount_entry->fs_type == expected_fstype) {
        st.state = VaultState::Unlocked;
        st.detail = "保险箱已解锁";
        return st;
    }

    st.state = VaultState::Dirty;
    st.detail = "挂载点文件系统类型异常，期望 " + expected_fstype +
                "，实际 " + mount_entry->fs_type;
    return st;
}

VaultResult VaultManager::init(const std::filesystem::path& vault_dir,
                               const SecureString& password,
                               const std::filesystem::path& mount_dir_override) {
    if (backend_ == nullptr) {
        return {VaultError::BackendNotFound, "未配置加密后端", status(vault_dir, mount_dir_override)};
    }
    if (password.empty()) {
        return {VaultError::InvalidPassword, "口令不能为空", status(vault_dir, mount_dir_override)};
    }

    const std::filesystem::path norm_vault = normalize_dir_path(vault_dir);
    std::string dir_error;
    const DirEmptyState vault_dir_state = check_directory_empty(norm_vault, &dir_error);
    switch (vault_dir_state) {
        case DirEmptyState::NotFound:
        case DirEmptyState::Empty:
            break;
        case DirEmptyState::NotEmpty:
            return {VaultError::IoError, "保险箱目录非空，拒绝初始化",
                    status(vault_dir, mount_dir_override)};
        case DirEmptyState::NotDirectory:
            return {VaultError::IoError, "保险箱路径不是目录",
                    status(vault_dir, mount_dir_override)};
        case DirEmptyState::Error:
            return {VaultError::IoError, "检查保险箱目录失败: " + dir_error,
                    status(vault_dir, mount_dir_override)};
    }

    const std::filesystem::path cipher_dir = norm_vault / kCipherDirName;
    const std::filesystem::path meta_path = norm_vault / kVaultMetaFileName;
    const std::filesystem::path resolved_mount =
        mount_dir_override.empty()
            ? default_mount_path(norm_vault)
            : normalize_dir_path(mount_dir_override);

    const BackendResult be_res = backend_->init(cipher_dir, password);
    if (be_res.code != VaultError::Ok) {
        return {be_res.code, be_res.message, status(vault_dir, mount_dir_override)};
    }

    const VaultMeta meta{kVaultMetaVersion, backend_->name(), resolved_mount};
    std::string meta_error;
    if (!write_vault_meta(meta_path, meta, &meta_error)) {
        return {VaultError::IoError, meta_error, status(vault_dir, mount_dir_override)};
    }

    std::string mount_dir_error;
    if (!ensure_directory_0700(resolved_mount, &mount_dir_error)) {
        return {VaultError::IoError, mount_dir_error, status(vault_dir, mount_dir_override)};
    }

    const VaultStatus after = status(vault_dir, mount_dir_override);
    return {VaultError::Ok, "保险箱初始化成功", after};
}

VaultResult VaultManager::open(const std::filesystem::path& vault_dir,
                               const SecureString& password,
                               const std::filesystem::path& mount_dir_override) {
    if (backend_ == nullptr) {
        return {VaultError::BackendNotFound, "未配置加密后端", status(vault_dir, mount_dir_override)};
    }

    const VaultStatus st = status(vault_dir, mount_dir_override);
    switch (st.state) {
        case VaultState::Uninitialized:
            return {VaultError::NotInitialized, "保险箱尚未初始化，请先执行 init", st};
        case VaultState::Unlocked:
            return {VaultError::Ok,
                    "保险箱已处于解锁状态，挂载点: " + st.mount_dir.string(), st};
        case VaultState::Dirty:
            return {VaultError::UnknownError,
                    "保险箱状态异常(DIRTY): " + st.detail, st};
        case VaultState::Locked:
            break;
    }

    if (backend_ != nullptr && !st.backend.empty() && st.backend != backend_->name()) {
        return {VaultError::BackendNotFound,
                "保险箱后端不匹配: 元数据记录为 '" + st.backend +
                    "'，当前后端为 '" + backend_->name() + "'",
                st};
    }

    if (password.empty()) {
        return {VaultError::InvalidPassword, "口令不能为空", st};
    }

    std::string dir_error;
    const DirEmptyState mount_state = check_directory_empty(st.mount_dir, &dir_error);
    switch (mount_state) {
        case DirEmptyState::NotFound:
            if (!ensure_directory_0700(st.mount_dir, &dir_error)) {
                return {VaultError::IoError, dir_error, st};
            }
            break;
        case DirEmptyState::Empty:
            break;
        case DirEmptyState::NotEmpty:
            return {VaultError::MountPointNotEmpty,
                    "挂载点目录非空，拒绝挂载以防止覆盖已有文件", st};
        case DirEmptyState::NotDirectory:
            return {VaultError::MountPointNotEmpty,
                    "挂载点路径不是目录", st};
        case DirEmptyState::Error:
            return {VaultError::IoError,
                    "检查挂载点目录失败: " + dir_error, st};
    }

    const BackendResult be_res = backend_->mount(st.cipher_dir, st.mount_dir, password);
    if (be_res.code != VaultError::Ok) {
        return {be_res.code, be_res.message, status(vault_dir, mount_dir_override)};
    }

    const VaultStatus after = status(vault_dir, mount_dir_override);
    return {VaultError::Ok,
            "保险箱已解锁，挂载点: " + after.mount_dir.string(), after};
}

VaultResult VaultManager::lock(const std::filesystem::path& vault_dir,
                               const std::filesystem::path& mount_dir_override) {
    if (backend_ == nullptr) {
        return {VaultError::BackendNotFound, "未配置加密后端", status(vault_dir, mount_dir_override)};
    }

    const VaultStatus st = status(vault_dir, mount_dir_override);
    switch (st.state) {
        case VaultState::Uninitialized:
            return {VaultError::NotInitialized, "保险箱尚未初始化", st};
        case VaultState::Locked:
            return {VaultError::Ok, "保险箱已处于锁定状态", st};
        case VaultState::Unlocked:
            break;
        case VaultState::Dirty: {
            std::string pre_mount_error;
            const std::optional<MountEntry> active_entry =
                mount_lookup_(st.mount_dir, &pre_mount_error);
            if (pre_mount_error.empty() && !active_entry.has_value()) {
                return {VaultError::UnknownError,
                        "保险箱状态异常(DIRTY)，无活跃挂载可卸载，仅元数据/密文区异常: " +
                            st.detail,
                        st};
            }
            break;
        }
    }

    const BackendResult be_res = backend_->unmount(st.mount_dir);
    if (be_res.code != VaultError::Ok) {
        return {be_res.code, be_res.message, status(vault_dir, mount_dir_override)};
    }

    std::string mount_error;
    const std::optional<MountEntry> after_entry =
        mount_lookup_(st.mount_dir, &mount_error);
    if (!mount_error.empty()) {
        return {VaultError::IoError,
                "卸载后查询挂载表失败: " + mount_error,
                status(vault_dir, mount_dir_override)};
    }
    if (after_entry.has_value()) {
        return {VaultError::MountBusy,
                "卸载命令已返回成功，但挂载点仍存在于挂载表中: " + st.mount_dir.string(),
                status(vault_dir, mount_dir_override)};
    }

    const VaultStatus after = status(vault_dir, mount_dir_override);
    return {VaultError::Ok, "保险箱已锁定，明文挂载点已不可读", after};
}

}  // namespace fvault
