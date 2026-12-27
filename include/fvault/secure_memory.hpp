#ifndef FVAULT_SECURE_MEMORY_HPP
#define FVAULT_SECURE_MEMORY_HPP

#include <cstddef>
#include <string>

namespace fvault {

class SecureString {
public:
    SecureString() noexcept = default;
    ~SecureString() noexcept;

    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    SecureString(SecureString&& other) noexcept;
    SecureString& operator=(SecureString&& other) noexcept;

    void append(const char* data, size_t len);
    void append(char ch);
    void push_back(char ch);
    void pop_back() noexcept;

    void clear() noexcept;
    void reserve(size_t new_capacity);

    const char* c_str() const noexcept;
    const char* data() const noexcept;
    size_t size() const noexcept;
    size_t capacity() const noexcept;
    bool empty() const noexcept;
    bool is_locked() const noexcept;

    // Compares two secrets without early byte-level return (sufficient for local
    // password confirmation). Note: the loop count reflects the longer length
    // and bounds checks may emit branches, so this does not guarantee immunity
    // against high-precision microarchitectural side channels.
    bool equals_const_time(const SecureString& other) const noexcept;

private:
    void ensure_capacity_for_additional(size_t additional);
    void release() noexcept;

    char* data_ = nullptr;
    size_t size_ = 0;
    size_t capacity_ = 0;
    size_t alloc_size_ = 0;
    bool locked_ = false;
};

bool disable_core_dump() noexcept;

// Reads a password from stdin with terminal echo disabled when stdin is a TTY.
// Not thread-safe and not reentrant: manipulates process-global SIGINT handler,
// signal mask, and interrupt flag.
bool read_password_no_echo(const std::string& prompt,
                           SecureString& out,
                           std::string* error_out = nullptr);

}  // namespace fvault

#endif  // FVAULT_SECURE_MEMORY_HPP
