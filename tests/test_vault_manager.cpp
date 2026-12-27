#include "fvault/vault_manager.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool condition, const char* expr, int line) {
    if (!condition) {
        std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
        ++g_failures;
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)

fvault::SecureString make_secret(const std::string& text) {
    fvault::SecureString secret;
    secret.append(text.data(), text.size());
    return secret;
}

class TempDir {
public:
    TempDir() {
        std::string pattern = "/tmp/fvault_vm_test_XXXXXX";
        std::vector<char> buf(pattern.begin(), pattern.end());
        buf.push_back('\0');
        char* created = ::mkdtemp(buf.data());
        if (created != nullptr) {
            path_ = created;
        }
    }

    ~TempDir() {
        if (!path_.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path_, ec);
        }
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    bool valid() const noexcept { return !path_.empty(); }
    const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
};

struct MockState {
    int init_calls = 0;
    int mount_calls = 0;
    int unmount_calls = 0;

    std::string backend_name = "mockfs";
    std::string expected_password = "correct-password";
    std::string config_marker = "gocryptfs.conf";

    std::optional<fvault::VaultError> next_init_error;
    std::optional<fvault::VaultError> next_mount_error;
    std::string next_mount_message;
    std::optional<fvault::VaultError> next_unmount_error;
    std::string next_unmount_message;

    bool leave_mount_after_unmount = false;
    std::string lookup_error;
    std::map<std::string, fvault::MountEntry> mounts;
};

class MockBackend final : public fvault::IVaultBackend {
public:
    explicit MockBackend(std::shared_ptr<MockState> state)
        : state_(std::move(state)) {}

    std::string name() const override {
        return state_->backend_name;
    }

    fvault::BackendResult init(const std::filesystem::path& cipher_dir,
                               const fvault::SecureString& password) override {
        ++state_->init_calls;
        if (state_->next_init_error.has_value()) {
            const fvault::VaultError err = *state_->next_init_error;
            state_->next_init_error.reset();
            return {err, "mock init error"};
        }
        if (password.empty()) {
            return {fvault::VaultError::InvalidPassword, "empty password"};
        }
        std::error_code ec;
        std::filesystem::create_directories(cipher_dir, ec);
        if (ec) {
            return {fvault::VaultError::IoError, ec.message()};
        }
        std::ofstream ofs(cipher_dir / state_->config_marker);
        ofs << "mock-config\n";
        return {fvault::VaultError::Ok, {}};
    }

    fvault::BackendResult mount(const std::filesystem::path& cipher_dir,
                                const std::filesystem::path& mount_dir,
                                const fvault::SecureString& password) override {
        ++state_->mount_calls;
        if (state_->next_mount_error.has_value()) {
            const fvault::VaultError err = *state_->next_mount_error;
            const std::string msg = state_->next_mount_message;
            state_->next_mount_error.reset();
            state_->next_mount_message.clear();
            return {err, msg};
        }
        if (std::string(password.data(), password.size()) != state_->expected_password) {
            return {fvault::VaultError::InvalidPassword, "口令错误，拒绝访问"};
        }
        fvault::MountEntry entry;
        entry.source = cipher_dir.string();
        entry.mount_point = mount_dir.lexically_normal().string();
        entry.fs_type = "fuse." + state_->backend_name;
        entry.options = "rw,nosuid,nodev";
        state_->mounts[entry.mount_point] = entry;
        return {fvault::VaultError::Ok, {}};
    }

    fvault::BackendResult unmount(const std::filesystem::path& mount_dir) override {
        ++state_->unmount_calls;
        if (state_->next_unmount_error.has_value()) {
            const fvault::VaultError err = *state_->next_unmount_error;
            const std::string msg = state_->next_unmount_message;
            state_->next_unmount_error.reset();
            state_->next_unmount_message.clear();
            return {err, msg};
        }
        if (!state_->leave_mount_after_unmount) {
            state_->mounts.erase(mount_dir.lexically_normal().string());
        }
        return {fvault::VaultError::Ok, {}};
    }

private:
    std::shared_ptr<MockState> state_;
};

fvault::MountLookupFn make_mock_lookup(const std::shared_ptr<MockState>& state) {
    return [state](const std::filesystem::path& mount_dir,
                   std::string* error_out) -> std::optional<fvault::MountEntry> {
        if (!state->lookup_error.empty()) {
            if (error_out != nullptr) {
                *error_out = state->lookup_error;
            }
            return std::nullopt;
        }
        const auto it = state->mounts.find(mount_dir.lexically_normal().string());
        if (it == state->mounts.end()) {
            return std::nullopt;
        }
        return it->second;
    };
}

void write_raw_file(const std::filesystem::path& path, const std::string& content) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    ofs << content;
}

void test_uninitialized_operations() {
    TempDir tmp;
    CHECK(tmp.valid());
    const std::filesystem::path vault_dir = tmp.path() / "vault";

    auto state = std::make_shared<MockState>();
    fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));

    const fvault::VaultStatus st = mgr.status(vault_dir);
    CHECK(st.state == fvault::VaultState::Uninitialized);
    CHECK(st.mount_dir == std::filesystem::path(vault_dir.string() + "_open"));

    const fvault::SecureString pw = make_secret("correct-password");
    const fvault::VaultResult open_res = mgr.open(vault_dir, pw);
    CHECK(open_res.code == fvault::VaultError::NotInitialized);
    CHECK(state->mount_calls == 0);

    const fvault::VaultResult lock_res = mgr.lock(vault_dir);
    CHECK(lock_res.code == fvault::VaultError::NotInitialized);
    CHECK(state->unmount_calls == 0);
}

void test_full_lifecycle_and_idempotency() {
    TempDir tmp;
    CHECK(tmp.valid());
    const std::filesystem::path vault_dir = tmp.path() / "my_vault";
    const std::filesystem::path expected_mount = std::filesystem::path(vault_dir.string() + "_open");

    auto state = std::make_shared<MockState>();
    fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));

    const fvault::SecureString right_pw = make_secret("correct-password");
    const fvault::SecureString wrong_pw = make_secret("wrong-password");

    // Init
    const fvault::VaultResult init_res = mgr.init(vault_dir, right_pw);
    CHECK(init_res.code == fvault::VaultError::Ok);
    CHECK(init_res.status.state == fvault::VaultState::Locked);
    CHECK(init_res.status.mount_dir == expected_mount);
    CHECK(std::filesystem::exists(vault_dir / "vault.meta"));
    CHECK(std::filesystem::exists(expected_mount));
    CHECK(state->init_calls == 1);

    // Check vault.meta permissions are 0600
    struct stat meta_st {};
    CHECK(::stat((vault_dir / "vault.meta").c_str(), &meta_st) == 0);
    CHECK((meta_st.st_mode & 0777) == 0600);

    // Open with wrong password
    const fvault::VaultResult bad_open = mgr.open(vault_dir, wrong_pw);
    CHECK(bad_open.code == fvault::VaultError::InvalidPassword);
    CHECK(bad_open.status.state == fvault::VaultState::Locked);

    // Open with right password
    const fvault::VaultResult good_open = mgr.open(vault_dir, right_pw);
    CHECK(good_open.code == fvault::VaultError::Ok);
    CHECK(good_open.status.state == fvault::VaultState::Unlocked);
    CHECK(mgr.status(vault_dir).state == fvault::VaultState::Unlocked);

    // Repeated open is idempotent (returns Ok, does not call mount again)
    const int mount_calls_before = state->mount_calls;
    const fvault::VaultResult repeat_open = mgr.open(vault_dir, right_pw);
    CHECK(repeat_open.code == fvault::VaultError::Ok);
    CHECK(repeat_open.status.state == fvault::VaultState::Unlocked);
    CHECK(state->mount_calls == mount_calls_before);

    // Lock
    const fvault::VaultResult lock_res = mgr.lock(vault_dir);
    CHECK(lock_res.code == fvault::VaultError::Ok);
    CHECK(lock_res.status.state == fvault::VaultState::Locked);
    CHECK(state->unmount_calls == 1);

    // Repeated lock is idempotent (returns Ok, does not call unmount again)
    const fvault::VaultResult repeat_lock = mgr.lock(vault_dir);
    CHECK(repeat_lock.code == fvault::VaultError::Ok);
    CHECK(repeat_lock.status.state == fvault::VaultState::Locked);
    CHECK(state->unmount_calls == 1);
}

void test_mount_point_not_empty_blocks_open() {
    TempDir tmp;
    CHECK(tmp.valid());
    const std::filesystem::path vault_dir = tmp.path() / "vault";
    const std::filesystem::path mount_dir = tmp.path() / "custom_mount";

    auto state = std::make_shared<MockState>();
    fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));

    const fvault::SecureString pw = make_secret("correct-password");
    CHECK(mgr.init(vault_dir, pw, mount_dir).code == fvault::VaultError::Ok);

    // Place a plaintext file in mount_dir
    write_raw_file(mount_dir / "existing.txt", "do not hide me");

    const fvault::VaultResult open_res = mgr.open(vault_dir, pw);
    CHECK(open_res.code == fvault::VaultError::MountPointNotEmpty);
    CHECK(state->mount_calls == 0);
    CHECK(mgr.status(vault_dir).state == fvault::VaultState::Locked);
}

void test_lock_mount_busy_passthrough() {
    TempDir tmp;
    CHECK(tmp.valid());
    const std::filesystem::path vault_dir = tmp.path() / "vault";

    auto state = std::make_shared<MockState>();
    fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));

    const fvault::SecureString pw = make_secret("correct-password");
    CHECK(mgr.init(vault_dir, pw).code == fvault::VaultError::Ok);
    CHECK(mgr.open(vault_dir, pw).code == fvault::VaultError::Ok);

    state->next_unmount_error = fvault::VaultError::MountBusy;
    state->next_unmount_message = "挂载点正被占用:\n1234 bash";

    const fvault::VaultResult lock_res = mgr.lock(vault_dir);
    CHECK(lock_res.code == fvault::VaultError::MountBusy);
    CHECK(lock_res.message.find("1234 bash") != std::string::npos);
    CHECK(lock_res.status.state == fvault::VaultState::Unlocked);
}

void test_lock_detects_stale_mount_after_unmount_ok() {
    TempDir tmp;
    CHECK(tmp.valid());
    const std::filesystem::path vault_dir = tmp.path() / "vault";

    auto state = std::make_shared<MockState>();
    fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));

    const fvault::SecureString pw = make_secret("correct-password");
    CHECK(mgr.init(vault_dir, pw).code == fvault::VaultError::Ok);
    CHECK(mgr.open(vault_dir, pw).code == fvault::VaultError::Ok);

    state->leave_mount_after_unmount = true;
    const fvault::VaultResult lock_res = mgr.lock(vault_dir);
    CHECK(lock_res.code == fvault::VaultError::MountBusy);
    CHECK(lock_res.status.state == fvault::VaultState::Unlocked);
}

void test_vault_meta_parse_and_rw() {
    TempDir tmp;
    CHECK(tmp.valid());
    const std::filesystem::path meta_path = tmp.path() / "vault.meta";

    fvault::VaultMeta original;
    original.version = 1;
    original.backend = "gocryptfs";
    original.default_mount = "/home/user/my_vault_open";

    std::string err;
    CHECK(fvault::write_vault_meta(meta_path, original, &err));

    fvault::VaultMeta loaded;
    CHECK(fvault::read_vault_meta(meta_path, loaded, &err));
    CHECK(loaded.version == 1);
    CHECK(loaded.backend == "gocryptfs");
    CHECK(loaded.default_mount == original.default_mount);

    // Comments and whitespace
    fvault::VaultMeta parsed;
    const std::string valid_with_comments =
        "# header comment\n"
        "\n"
        "  version = 1 \r\n"
        "backend=gocryptfs\n"
        "default_mount = /tmp/some dir_open\n";
    CHECK(fvault::parse_vault_meta(valid_with_comments, parsed, &err));
    CHECK(parsed.default_mount == "/tmp/some dir_open");

    // Missing field
    CHECK(!fvault::parse_vault_meta("version=1\nbackend=gocryptfs\n", parsed, &err));
    CHECK(!err.empty());

    // Wrong version
    err.clear();
    CHECK(!fvault::parse_vault_meta(
        "version=2\nbackend=gocryptfs\ndefault_mount=/tmp/m\n", parsed, &err));
    CHECK(!err.empty());

    // Garbage version
    err.clear();
    CHECK(!fvault::parse_vault_meta(
        "version=1x\nbackend=gocryptfs\ndefault_mount=/tmp/m\n", parsed, &err));
    CHECK(!err.empty());

    // Missing '='
    err.clear();
    CHECK(!fvault::parse_vault_meta("corrupted line\n", parsed, &err));
    CHECK(!err.empty());

    // Empty backend
    err.clear();
    CHECK(!fvault::parse_vault_meta(
        "version=1\nbackend=   \ndefault_mount=/tmp/m\n", parsed, &err));
    CHECK(!err.empty());

    // Unknown key
    err.clear();
    CHECK(!fvault::parse_vault_meta(
        "version=1\nbackend=gocryptfs\ndefault_mount=/tmp/m\nextra=1\n", parsed, &err));
    CHECK(!err.empty());

    // Duplicate keys
    err.clear();
    CHECK(!fvault::parse_vault_meta(
        "version=1\nversion=1\nbackend=gocryptfs\ndefault_mount=/tmp/m\n", parsed, &err));
    CHECK(!err.empty());

    err.clear();
    CHECK(!fvault::parse_vault_meta(
        "version=1\nbackend=gocryptfs\nbackend=otherfs\ndefault_mount=/tmp/m\n", parsed, &err));
    CHECK(!err.empty());

    err.clear();
    CHECK(!fvault::parse_vault_meta(
        "version=1\nbackend=gocryptfs\ndefault_mount=/tmp/m1\ndefault_mount=/tmp/m2\n",
        parsed, &err));
    CHECK(!err.empty());
}

void test_dirty_states_and_cleanup_lock() {
    TempDir tmp;
    CHECK(tmp.valid());

    // Case 1: Only vault.meta exists (missing cipher/gocryptfs.conf)
    {
        const std::filesystem::path v1 = tmp.path() / "v_missing_conf";
        const std::filesystem::path m1 = tmp.path() / "m1";
        write_raw_file(v1 / "vault.meta",
                       "version=1\nbackend=mockfs\ndefault_mount=" + m1.string() + "\n");
        auto state = std::make_shared<MockState>();
        fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));
        CHECK(mgr.status(v1).state == fvault::VaultState::Dirty);
        CHECK(mgr.open(v1, make_secret("correct-password")).code == fvault::VaultError::UnknownError);
        const fvault::VaultResult lock_res = mgr.lock(v1);
        CHECK(lock_res.code == fvault::VaultError::UnknownError);
        CHECK(state->unmount_calls == 0);
        CHECK(lock_res.message.find("无活跃挂载可卸载") != std::string::npos);
    }

    // Case 2: Only cipher/gocryptfs.conf exists (missing vault.meta)
    {
        const std::filesystem::path v2 = tmp.path() / "v_missing_meta";
        write_raw_file(v2 / "cipher" / "gocryptfs.conf", "stub");
        auto state = std::make_shared<MockState>();
        fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));
        CHECK(mgr.status(v2).state == fvault::VaultState::Dirty);
    }

    // Case 3: Corrupted vault.meta
    {
        const std::filesystem::path v3 = tmp.path() / "v_corrupt_meta";
        write_raw_file(v3 / "vault.meta", "not valid key value");
        write_raw_file(v3 / "cipher" / "gocryptfs.conf", "stub");
        auto state = std::make_shared<MockState>();
        fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));
        CHECK(mgr.status(v3).state == fvault::VaultState::Dirty);
    }

    // Case 4: Wrong fstype mounted at mount_dir -> Dirty, lock attempts unmount cleanup
    {
        const std::filesystem::path v4 = tmp.path() / "v_wrong_fs";
        auto state = std::make_shared<MockState>();
        fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));
        const fvault::SecureString pw = make_secret("correct-password");
        CHECK(mgr.init(v4, pw).code == fvault::VaultError::Ok);

        const std::filesystem::path m4(v4.string() + "_open");
        fvault::MountEntry bad_entry;
        bad_entry.source = "/dev/other";
        bad_entry.mount_point = m4.lexically_normal().string();
        bad_entry.fs_type = "ext4";
        state->mounts[bad_entry.mount_point] = bad_entry;

        CHECK(mgr.status(v4).state == fvault::VaultState::Dirty);
        const fvault::VaultResult cleanup_res = mgr.lock(v4);
        CHECK(cleanup_res.code == fvault::VaultError::Ok);
        CHECK(state->unmount_calls == 1);
        CHECK(mgr.status(v4).state == fvault::VaultState::Locked);
    }
}

void test_open_backend_mismatch() {
    TempDir tmp;
    CHECK(tmp.valid());
    const std::filesystem::path vault_dir = tmp.path() / "vault_mismatch";
    const std::filesystem::path mount_dir = tmp.path() / "mount_mismatch";

    write_raw_file(vault_dir / "vault.meta",
                   "version=1\nbackend=otherfs\ndefault_mount=" + mount_dir.string() + "\n");
    write_raw_file(vault_dir / "cipher" / "gocryptfs.conf", "stub");

    auto state = std::make_shared<MockState>();
    fvault::VaultManager mgr(std::make_unique<MockBackend>(state), make_mock_lookup(state));

    CHECK(mgr.status(vault_dir).state == fvault::VaultState::Locked);
    const fvault::VaultResult res = mgr.open(vault_dir, make_secret("correct-password"));
    CHECK(res.code == fvault::VaultError::BackendNotFound);
    CHECK(state->mount_calls == 0);
}

}  // namespace

int main() {
    test_uninitialized_operations();
    test_full_lifecycle_and_idempotency();
    test_mount_point_not_empty_blocks_open();
    test_lock_mount_busy_passthrough();
    test_lock_detects_stale_mount_after_unmount_ok();
    test_vault_meta_parse_and_rw();
    test_dirty_states_and_cleanup_lock();
    test_open_backend_mismatch();

    if (g_failures != 0) {
        std::cerr << "Total failures: " << g_failures << '\n';
        return 1;
    }
    std::cout << "All test_vault_manager checks passed.\n";
    return 0;
}
