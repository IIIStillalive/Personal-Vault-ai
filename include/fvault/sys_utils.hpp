#ifndef FVAULT_SYS_UTILS_HPP
#define FVAULT_SYS_UTILS_HPP

#include <unistd.h>

#include <cerrno>
#include <string>
#include <system_error>
#include <utility>

namespace fvault {

class UniqueFd {
public:
    explicit UniqueFd(int fd = -1) noexcept
        : fd_(fd) {}

    ~UniqueFd() noexcept {
        reset();
    }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept
        : fd_(std::exchange(other.fd_, -1)) {}

    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }

    int get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ >= 0; }
    explicit operator bool() const noexcept { return valid(); }

    int release() noexcept {
        return std::exchange(fd_, -1);
    }

    void reset(int new_fd = -1) noexcept {
        if (fd_ == new_fd) {
            return;
        }
        if (fd_ >= 0) {
            const int saved_errno = errno;
            // On Linux, retrying close() after EINTR is unsafe because another
            // thread may have already reused the descriptor number.
            (void)::close(fd_);
            errno = saved_errno;
        }
        fd_ = new_fd;
    }

private:
    int fd_ = -1;
};

inline std::string format_errno_message(const char* prefix, int err) {
    const std::error_code ec(err, std::system_category());
    return std::string(prefix != nullptr ? prefix : "") + ec.message();
}

}  // namespace fvault

#endif  // FVAULT_SYS_UTILS_HPP
