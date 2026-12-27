#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "fvault/secure_memory.hpp"

#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>

namespace fvault {
namespace {

constexpr size_t kMaxPasswordBytes = 64u * 1024u;

volatile sig_atomic_t g_sigint_received = 0;

void handle_sigint(int /*signo*/) noexcept {
    g_sigint_received = 1;
}

size_t get_page_size() noexcept {
    const long ps = ::sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096u;
    }
    return static_cast<size_t>(ps);
}

void wipe_and_free_buffer(char* ptr, size_t alloc_size, bool locked) noexcept {
    if (ptr == nullptr || alloc_size == 0) {
        return;
    }
    ::explicit_bzero(ptr, alloc_size);
    if (locked) {
        (void)::munlock(ptr, alloc_size);
    }
    (void)::munmap(ptr, alloc_size);
}

class MappedBufferGuard {
public:
    MappedBufferGuard(size_t alloc_size)
        : alloc_size_(alloc_size) {
        void* mem = ::mmap(nullptr,
                           alloc_size_,
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS,
                           -1,
                           0);
        if (mem == MAP_FAILED) {
            throw std::bad_alloc();
        }
        ptr_ = static_cast<char*>(mem);
        if (::mlock(ptr_, alloc_size_) == 0) {
            locked_ = true;
        }
#ifdef MADV_DONTDUMP
        (void)::madvise(ptr_, alloc_size_, MADV_DONTDUMP);
#endif
    }

    ~MappedBufferGuard() noexcept {
        wipe_and_free_buffer(ptr_, alloc_size_, locked_);
    }

    MappedBufferGuard(const MappedBufferGuard&) = delete;
    MappedBufferGuard& operator=(const MappedBufferGuard&) = delete;

    char* data() const noexcept { return ptr_; }
    size_t alloc_size() const noexcept { return alloc_size_; }
    bool is_locked() const noexcept { return locked_; }

    void release_ownership() noexcept {
        ptr_ = nullptr;
        alloc_size_ = 0;
        locked_ = false;
    }

private:
    char* ptr_ = nullptr;
    size_t alloc_size_ = 0;
    bool locked_ = false;
};

void set_error(std::string* error_out, const std::string& message) {
    if (error_out != nullptr) {
        *error_out = message;
    }
}

std::string format_errno_message(const char* prefix, int errnum) {
    std::string msg(prefix);
    msg += std::strerror(errnum);
    return msg;
}

bool write_all(int fd, const char* buf, size_t len, bool stop_on_sigint = false) noexcept {
    size_t written = 0;
    while (written < len) {
        const ssize_t n = ::write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                if (stop_on_sigint && g_sigint_received != 0) {
                    return false;
                }
                continue;
            }
            return false;
        }
        if (n == 0) {
            errno = EIO;
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

int tcsetattr_retry(int fd, int optional_actions, const struct termios* term) noexcept {
    int rc = -1;
    do {
        rc = ::tcsetattr(fd, optional_actions, term);
    } while (rc == -1 && errno == EINTR);
    return rc;
}

int tcgetattr_retry(int fd, struct termios* term) noexcept {
    int rc = -1;
    do {
        rc = ::tcgetattr(fd, term);
    } while (rc == -1 && errno == EINTR);
    return rc;
}

class SigintGuard {
public:
    SigintGuard() noexcept {
        g_sigint_received = 0;
        struct sigaction sa{};
        sa.sa_handler = handle_sigint;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;  // Intentionally omit SA_RESTART so blocking syscalls return EINTR.
        if (::sigaction(SIGINT, &sa, &old_sa_) == 0) {
            active_ = true;
        } else {
            saved_errno_ = errno;
        }
    }

    ~SigintGuard() noexcept {
        if (active_) {
            (void)::sigaction(SIGINT, &old_sa_, nullptr);
        }
    }

    SigintGuard(const SigintGuard&) = delete;
    SigintGuard& operator=(const SigintGuard&) = delete;

    bool active() const noexcept { return active_; }
    int error_code() const noexcept { return saved_errno_; }

private:
    struct sigaction old_sa_{};
    bool active_ = false;
    int saved_errno_ = 0;
};

class SigintMaskGuard {
public:
    SigintMaskGuard() noexcept {
        sigset_t block_set;
        sigemptyset(&block_set);
        sigaddset(&block_set, SIGINT);
        if (::sigprocmask(SIG_BLOCK, &block_set, &old_mask_) == 0) {
            active_ = true;
            wait_mask_ = old_mask_;
            sigdelset(&wait_mask_, SIGINT);
        } else {
            saved_errno_ = errno;
        }
    }

    ~SigintMaskGuard() noexcept {
        if (active_) {
            (void)::sigprocmask(SIG_SETMASK, &old_mask_, nullptr);
        }
    }

    SigintMaskGuard(const SigintMaskGuard&) = delete;
    SigintMaskGuard& operator=(const SigintMaskGuard&) = delete;

    bool active() const noexcept { return active_; }
    int error_code() const noexcept { return saved_errno_; }
    const sigset_t* wait_mask() const noexcept { return &wait_mask_; }

private:
    sigset_t old_mask_{};
    sigset_t wait_mask_{};
    bool active_ = false;
    int saved_errno_ = 0;
};

class ByteWipeGuard {
public:
    explicit ByteWipeGuard(char& target) noexcept
        : target_(target) {}

    ~ByteWipeGuard() noexcept {
        ::explicit_bzero(&target_, sizeof(target_));
    }

    ByteWipeGuard(const ByteWipeGuard&) = delete;
    ByteWipeGuard& operator=(const ByteWipeGuard&) = delete;

private:
    char& target_;
};

class TerminalEchoGuard {
public:
    explicit TerminalEchoGuard(int fd) noexcept
        : fd_(fd) {
        if (tcgetattr_retry(fd_, &orig_) != 0) {
            saved_errno_ = errno;
            return;
        }
        struct termios no_echo = orig_;
        no_echo.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (tcsetattr_retry(fd_, TCSANOW, &no_echo) != 0) {
            saved_errno_ = errno;
            return;
        }
        active_ = true;
    }

    ~TerminalEchoGuard() noexcept {
        if (active_) {
            (void)tcsetattr_retry(fd_, TCSANOW, &orig_);
        }
    }

    TerminalEchoGuard(const TerminalEchoGuard&) = delete;
    TerminalEchoGuard& operator=(const TerminalEchoGuard&) = delete;

    bool active() const noexcept { return active_; }
    int error_code() const noexcept { return saved_errno_; }

private:
    int fd_ = -1;
    struct termios orig_{};
    bool active_ = false;
    int saved_errno_ = 0;
};

class ClearOnExitGuard {
public:
    explicit ClearOnExitGuard(SecureString& target) noexcept
        : target_(&target) {}

    ~ClearOnExitGuard() noexcept {
        if (target_ != nullptr) {
            target_->clear();
        }
    }

    ClearOnExitGuard(const ClearOnExitGuard&) = delete;
    ClearOnExitGuard& operator=(const ClearOnExitGuard&) = delete;

    void dismiss() noexcept { target_ = nullptr; }

private:
    SecureString* target_ = nullptr;
};

bool pointer_in_range(const char* ptr, const char* base, size_t len) noexcept {
    if (base == nullptr || len == 0) {
        return false;
    }
    const std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(ptr);
    const std::uintptr_t start = reinterpret_cast<std::uintptr_t>(base);
    return addr >= start && (addr - start) < len;
}

}  // namespace

SecureString::~SecureString() noexcept {
    release();
}

SecureString::SecureString(SecureString&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)),
      size_(std::exchange(other.size_, 0)),
      capacity_(std::exchange(other.capacity_, 0)),
      alloc_size_(std::exchange(other.alloc_size_, 0)),
      locked_(std::exchange(other.locked_, false)) {}

SecureString& SecureString::operator=(SecureString&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    release();
    data_ = std::exchange(other.data_, nullptr);
    size_ = std::exchange(other.size_, 0);
    capacity_ = std::exchange(other.capacity_, 0);
    alloc_size_ = std::exchange(other.alloc_size_, 0);
    locked_ = std::exchange(other.locked_, false);
    return *this;
}

void SecureString::append(const char* data, size_t len) {
    if (len == 0) {
        return;
    }
    if (data == nullptr) {
        throw std::invalid_argument("SecureString::append received null pointer with non-zero length");
    }

    const bool aliased = pointer_in_range(data, data_, alloc_size_);
    const size_t alias_offset = aliased ? static_cast<size_t>(data - data_) : 0u;

    ensure_capacity_for_additional(len);

    const char* src = aliased ? (data_ + alias_offset) : data;
    std::memmove(data_ + size_, src, len);
    size_ += len;
    data_[size_] = '\0';
}

void SecureString::append(char ch) {
    push_back(ch);
}

void SecureString::push_back(char ch) {
    ensure_capacity_for_additional(1u);
    data_[size_] = ch;
    ++size_;
    data_[size_] = '\0';
}

void SecureString::pop_back() noexcept {
    if (size_ == 0 || data_ == nullptr) {
        return;
    }
    --size_;
    ::explicit_bzero(data_ + size_, 1u);
}

void SecureString::clear() noexcept {
    if (data_ != nullptr && alloc_size_ > 0) {
        ::explicit_bzero(data_, alloc_size_);
    }
    size_ = 0;
}

void SecureString::reserve(size_t new_capacity) {
    if (new_capacity == 0 || new_capacity <= capacity_) {
        return;
    }

    const size_t page_size = get_page_size();
    const size_t max_usable = std::numeric_limits<size_t>::max() - page_size;
    if (new_capacity > max_usable) {
        throw std::length_error("SecureString capacity overflow");
    }

    const size_t needed = new_capacity + 1u;
    const size_t rem = needed % page_size;
    const size_t alloc_bytes = (rem == 0) ? needed : (needed + (page_size - rem));

    MappedBufferGuard next(alloc_bytes);
    if (data_ != nullptr && size_ > 0) {
        std::memcpy(next.data(), data_, size_);
    }
    next.data()[size_] = '\0';

    char* old_data = data_;
    const size_t old_alloc_size = alloc_size_;
    const bool old_locked = locked_;

    data_ = next.data();
    alloc_size_ = next.alloc_size();
    capacity_ = alloc_size_ - 1u;
    locked_ = next.is_locked();
    next.release_ownership();

    wipe_and_free_buffer(old_data, old_alloc_size, old_locked);
}

const char* SecureString::c_str() const noexcept {
    return (data_ != nullptr) ? data_ : "";
}

const char* SecureString::data() const noexcept {
    return (data_ != nullptr) ? data_ : "";
}

size_t SecureString::size() const noexcept {
    return size_;
}

size_t SecureString::capacity() const noexcept {
    return capacity_;
}

bool SecureString::empty() const noexcept {
    return size_ == 0;
}

bool SecureString::is_locked() const noexcept {
    return locked_;
}

bool SecureString::equals_const_time(const SecureString& other) const noexcept {
    const size_t max_len = (size_ > other.size_) ? size_ : other.size_;
    volatile unsigned char diff = static_cast<unsigned char>((size_ != other.size_) ? 1u : 0u);
    for (size_t i = 0; i < max_len; ++i) {
        const unsigned char a = (i < size_) ? static_cast<unsigned char>(data_[i]) : 0u;
        const unsigned char b = (i < other.size_) ? static_cast<unsigned char>(other.data_[i]) : 0u;
        diff = static_cast<unsigned char>(diff | static_cast<unsigned char>(a ^ b));
    }
    return diff == 0u;
}

void SecureString::ensure_capacity_for_additional(size_t additional) {
    if (additional > std::numeric_limits<size_t>::max() - size_) {
        throw std::length_error("SecureString size overflow");
    }
    const size_t required = size_ + additional;
    if (required <= capacity_) {
        return;
    }

    size_t target = required;
    if (capacity_ > 0 && capacity_ <= (std::numeric_limits<size_t>::max() / 2u)) {
        const size_t doubled = capacity_ * 2u;
        if (doubled > target) {
            target = doubled;
        }
    }
    reserve(target);
}

void SecureString::release() noexcept {
    wipe_and_free_buffer(data_, alloc_size_, locked_);
    data_ = nullptr;
    size_ = 0;
    capacity_ = 0;
    alloc_size_ = 0;
    locked_ = false;
}

bool disable_core_dump() noexcept {
    return ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
}

bool read_password_no_echo(const std::string& prompt,
                           SecureString& out,
                           std::string* error_out) {
    out.clear();
    ClearOnExitGuard clear_guard(out);

    errno = 0;
    const bool is_tty = (::isatty(STDIN_FILENO) == 1);
    if (!is_tty && errno == EBADF) {
        set_error(error_out, "Standard input descriptor is invalid");
        return false;
    }

    if (is_tty) {
        SigintGuard sigint_guard;
        if (!sigint_guard.active()) {
            set_error(error_out,
                      format_errno_message("Failed to install SIGINT handler: ", sigint_guard.error_code()));
            return false;
        }

        TerminalEchoGuard echo_guard(STDIN_FILENO);
        if (!echo_guard.active()) {
            set_error(error_out,
                      format_errno_message("Failed to disable terminal echo: ", echo_guard.error_code()));
            return false;
        }

        if (!prompt.empty()) {
            if (!write_all(STDERR_FILENO, prompt.data(), prompt.size(), true)) {
                const int saved_errno = errno;
                if (g_sigint_received != 0) {
                    set_error(error_out, "Password input interrupted");
                } else {
                    set_error(error_out,
                              format_errno_message("Failed to write password prompt: ", saved_errno));
                }
                return false;
            }
        }

        // Block SIGINT and atomically unmask it inside pselect() to eliminate
        // the TOCTOU race between checking g_sigint_received and blocking on input.
        SigintMaskGuard sigint_mask_guard;
        if (!sigint_mask_guard.active()) {
            set_error(error_out,
                      format_errno_message("Failed to mask SIGINT: ", sigint_mask_guard.error_code()));
            return false;
        }

        bool interrupted = false;
        while (true) {
            if (g_sigint_received != 0) {
                interrupted = true;
                break;
            }

            fd_set readfds;
            FD_ZERO(&readfds);
            FD_SET(STDIN_FILENO, &readfds);
            const int ready = ::pselect(STDIN_FILENO + 1,
                                        &readfds,
                                        nullptr,
                                        nullptr,
                                        nullptr,
                                        sigint_mask_guard.wait_mask());
            if (ready < 0) {
                const int saved_errno = errno;
                if (saved_errno == EINTR) {
                    if (g_sigint_received != 0) {
                        interrupted = true;
                        break;
                    }
                    continue;
                }
                (void)write_all(STDERR_FILENO, "\n", 1);
                set_error(error_out, format_errno_message("Failed to read password: ", saved_errno));
                return false;
            }
            if (ready == 0) {
                continue;
            }

            char ch = '\0';
            ByteWipeGuard ch_guard(ch);
            const ssize_t n = ::read(STDIN_FILENO, &ch, 1);
            if (n == 1) {
                if (ch == '\n') {
                    break;
                }
                if (out.size() >= kMaxPasswordBytes) {
                    (void)write_all(STDERR_FILENO, "\n", 1);
                    set_error(error_out, "Password input exceeds maximum supported length");
                    return false;
                }
                out.push_back(ch);
                continue;
            }
            if (n == 0) {
                break;
            }
            const int saved_errno = errno;
            if (saved_errno == EINTR) {
                if (g_sigint_received != 0) {
                    interrupted = true;
                    break;
                }
                continue;
            }
            (void)write_all(STDERR_FILENO, "\n", 1);
            set_error(error_out, format_errno_message("Failed to read password: ", saved_errno));
            return false;
        }
        (void)write_all(STDERR_FILENO, "\n", 1);

        if (interrupted || g_sigint_received != 0) {
            set_error(error_out, "Password input interrupted");
            return false;
        }
    } else {
        while (true) {
            char ch = '\0';
            ByteWipeGuard ch_guard(ch);
            const ssize_t n = ::read(STDIN_FILENO, &ch, 1);
            if (n == 1) {
                if (ch == '\n') {
                    break;
                }
                if (out.size() >= kMaxPasswordBytes) {
                    set_error(error_out, "Password input exceeds maximum supported length");
                    return false;
                }
                out.push_back(ch);
                continue;
            }
            if (n == 0) {
                break;
            }
            const int saved_errno = errno;
            if (saved_errno == EINTR) {
                continue;
            }
            set_error(error_out, format_errno_message("Failed to read password: ", saved_errno));
            return false;
        }
    }

    if (!out.empty() && out.data()[out.size() - 1u] == '\r') {
        out.pop_back();
    }

    clear_guard.dismiss();
    return true;
}

}  // namespace fvault
