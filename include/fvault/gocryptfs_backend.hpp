#ifndef FVAULT_GOCRYPTFS_BACKEND_HPP
#define FVAULT_GOCRYPTFS_BACKEND_HPP

#include "fvault/vault_backend.hpp"

#include <filesystem>
#include <string>

namespace fvault {

class GocryptfsBackend final : public IVaultBackend {
public:
    GocryptfsBackend() = default;
    ~GocryptfsBackend() override = default;

    std::string name() const override;
    BackendResult init(const std::filesystem::path& cipher_dir,
                       const SecureString& password) override;
    BackendResult mount(const std::filesystem::path& cipher_dir,
                        const std::filesystem::path& mount_dir,
                        const SecureString& password) override;
    BackendResult unmount(const std::filesystem::path& mount_dir) override;
};

}  // namespace fvault

#endif  // FVAULT_GOCRYPTFS_BACKEND_HPP
