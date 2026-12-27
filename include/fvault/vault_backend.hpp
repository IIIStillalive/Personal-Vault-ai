#ifndef FVAULT_VAULT_BACKEND_HPP
#define FVAULT_VAULT_BACKEND_HPP

#include "fvault/secure_memory.hpp"

#include <filesystem>
#include <string>

namespace fvault {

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

inline const char* to_string(VaultError code) noexcept {
    switch (code) {
        case VaultError::Ok:
            return "Ok";
        case VaultError::InvalidPassword:
            return "InvalidPassword";
        case VaultError::AlreadyLocked:
            return "AlreadyLocked";
        case VaultError::AlreadyUnlocked:
            return "AlreadyUnlocked";
        case VaultError::NotInitialized:
            return "NotInitialized";
        case VaultError::MountPointNotEmpty:
            return "MountPointNotEmpty";
        case VaultError::MountBusy:
            return "MountBusy";
        case VaultError::BackendNotFound:
            return "BackendNotFound";
        case VaultError::IoError:
            return "IoError";
        case VaultError::UnknownError:
            return "UnknownError";
    }
    return "UnknownError";
}

}  // namespace fvault

#endif  // FVAULT_VAULT_BACKEND_HPP
