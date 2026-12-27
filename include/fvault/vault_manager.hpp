#ifndef FVAULT_VAULT_MANAGER_HPP
#define FVAULT_VAULT_MANAGER_HPP

#include "fvault/mount_inspector.hpp"
#include "fvault/secure_memory.hpp"
#include "fvault/vault_backend.hpp"

#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace fvault {

enum class VaultState {
    Uninitialized,
    Locked,
    Unlocked,
    Dirty
};

const char* to_string(VaultState state) noexcept;

struct VaultMeta {
    int version = 1;
    std::string backend;
    std::filesystem::path default_mount;
};

struct VaultStatus {
    VaultState state = VaultState::Uninitialized;
    std::string backend;
    std::filesystem::path vault_dir;
    std::filesystem::path cipher_dir;
    std::filesystem::path mount_dir;
    std::string detail;
};

struct VaultResult {
    VaultError code = VaultError::Ok;
    std::string message;
    VaultStatus status;
};

using MountLookupFn = std::function<std::optional<MountEntry>(
    const std::filesystem::path&, std::string*)>;

bool parse_vault_meta(const std::string& content,
                      VaultMeta& out,
                      std::string* error_out = nullptr);

bool read_vault_meta(const std::filesystem::path& meta_path,
                     VaultMeta& out,
                     std::string* error_out = nullptr);

bool write_vault_meta(const std::filesystem::path& meta_path,
                      const VaultMeta& meta,
                      std::string* error_out = nullptr);

class VaultManager {
public:
    explicit VaultManager(std::unique_ptr<IVaultBackend> backend,
                          MountLookupFn mount_lookup = {});

    VaultStatus status(const std::filesystem::path& vault_dir,
                       const std::filesystem::path& mount_dir_override = {}) const;

    VaultResult init(const std::filesystem::path& vault_dir,
                     const SecureString& password,
                     const std::filesystem::path& mount_dir_override = {});

    VaultResult open(const std::filesystem::path& vault_dir,
                     const SecureString& password,
                     const std::filesystem::path& mount_dir_override = {});

    VaultResult lock(const std::filesystem::path& vault_dir,
                     const std::filesystem::path& mount_dir_override = {});

private:
    std::unique_ptr<IVaultBackend> backend_;
    MountLookupFn mount_lookup_;
};

}  // namespace fvault

#endif  // FVAULT_VAULT_MANAGER_HPP
