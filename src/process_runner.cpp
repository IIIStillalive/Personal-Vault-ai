#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "fvault/process_runner.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace fvault {
namespace {

constexpr size_t kIoChunkSize = 4096u;
constexpr size_t kMaxCaptureBytes = 4u * 1024u * 1024u;

std::string format_errno_message(const char* prefix, int errnum) {
    std::string msg(prefix);
    msg += std::strerror(errnum);
    return msg;
}

class UniqueFd {
public:
    UniqueFd() noexcept = default;
    explicit UniqueFd(int fd) noexcept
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

    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
        fd_ = new_fd;
    }

    int release() noexcept {
        return std::exchange(fd_, -1);
    }

private:
    int fd_ = -1;
};

class SigpipeIgnoreGuard {
public:
    SigpipeIgnoreGuard() noexcept {
        struct sigaction sa{};
        sa.sa_handler = SIG_IGN;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        if (::sigaction(SIGPIPE, &sa, &old_sa_) == 0) {
            active_ = true;
        }
    }

    ~SigpipeIgnoreGuard() noexcept {
        if (active_) {
            (void)::sigaction(SIGPIPE, &old_sa_, nullptr);
        }
    }

    SigpipeIgnoreGuard(const SigpipeIgnoreGuard&) = delete;
    SigpipeIgnoreGuard& operator=(const SigpipeIgnoreGuard&) = delete;

private:
    struct sigaction old_sa_{};
    bool active_ = false;
};

bool make_cloexec_pipe(UniqueFd& read_end, UniqueFd& write_end, int& err_out) noexcept {
    int fds[2] = {-1, -1};
    if (::pipe2(fds, O_CLOEXEC) != 0) {
        err_out = errno;
        return false;
    }
    read_end.reset(fds[0]);
    write_end.reset(fds[1]);
    return true;
}

bool set_nonblocking(int fd, int& err_out) noexcept {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        err_out = errno;
        return false;
    }
    if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        err_out = errno;
        return false;
    }
    return true;
}

int dup2_retry(int oldfd, int newfd) noexcept {
    int rc = -1;
    do {
        rc = ::dup2(oldfd, newfd);
    } while (rc == -1 && errno == EINTR);
    return rc;
}

bool move_fd_above_stdio(UniqueFd& fd) noexcept {
    if (fd.get() >= 3) {
        return true;
    }
    int new_fd = -1;
    do {
        new_fd = ::fcntl(fd.get(), F_DUPFD_CLOEXEC, 3);
    } while (new_fd == -1 && errno == EINTR);
    if (new_fd < 0) {
        return false;
    }
    fd.reset(new_fd);
    return true;
}

bool is_executable_regular_file(const std::filesystem::path& path) noexcept {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
    return ::access(path.c_str(), X_OK) == 0;
}

void append_capped(std::string& target, const char* data, size_t len) {
    if (target.size() >= kMaxCaptureBytes) {
        return;
    }
    const size_t remaining = kMaxCaptureBytes - target.size();
    const size_t to_copy = (len < remaining) ? len : remaining;
    target.append(data, to_copy);
}

void drain_pipe_fd(UniqueFd& fd, std::string& target, std::string& io_error) {
    char buf[kIoChunkSize];
    while (fd.valid()) {
        const ssize_t n = ::read(fd.get(), buf, sizeof(buf));
        if (n > 0) {
            append_capped(target, buf, static_cast<size_t>(n));
            continue;
        }
        if (n == 0) {
            fd.reset();
            return;
        }
        const int saved_errno = errno;
        if (saved_errno == EINTR) {
            continue;
        }
        if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
            return;
        }
        if (io_error.empty()) {
            io_error = format_errno_message("Failed to read child output pipe: ", saved_errno);
        }
        fd.reset();
        return;
    }
}

void feed_secret_pipe(UniqueFd& stdin_w,
                      const SecureString& secret,
                      size_t& secret_offset,
                      bool& newline_sent,
                      std::string& io_error) {
    while (stdin_w.valid()) {
        if (secret_offset < secret.size()) {
            const ssize_t n = ::write(stdin_w.get(),
                                      secret.data() + secret_offset,
                                      secret.size() - secret_offset);
            if (n > 0) {
                secret_offset += static_cast<size_t>(n);
                continue;
            }
            if (n == 0) {
                stdin_w.reset();
                return;
            }
            const int saved_errno = errno;
            if (saved_errno == EINTR) {
                continue;
            }
            if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
                return;
            }
            // EPIPE is expected if the child exits early; record other write failures safely.
            if (saved_errno != EPIPE && io_error.empty()) {
                io_error = format_errno_message("Failed to write child stdin pipe: ", saved_errno);
            }
            stdin_w.reset();
            return;
        }

        if (!newline_sent) {
            const char nl = '\n';
            const ssize_t n = ::write(stdin_w.get(), &nl, 1u);
            if (n == 1) {
                newline_sent = true;
                stdin_w.reset();
                return;
            }
            if (n == 0) {
                stdin_w.reset();
                return;
            }
            const int saved_errno = errno;
            if (saved_errno == EINTR) {
                continue;
            }
            if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
                return;
            }
            if (saved_errno != EPIPE && io_error.empty()) {
                io_error = format_errno_message("Failed to write child stdin pipe: ", saved_errno);
            }
            stdin_w.reset();
            return;
        }

        stdin_w.reset();
        return;
    }
}

}  // namespace

std::optional<std::filesystem::path> find_executable(const std::string& name) {
    if (name.empty()) {
        return std::nullopt;
    }

    if (name.find('/') != std::string::npos) {
        std::filesystem::path candidate(name);
        if (is_executable_regular_file(candidate)) {
            return candidate;
        }
        return std::nullopt;
    }

    const char* path_env = std::getenv("PATH");
    if (path_env == nullptr || path_env[0] == '\0') {
        return std::nullopt;
    }

    const std::string path_str(path_env);
    size_t start = 0;
    while (start <= path_str.size()) {
        const size_t sep = path_str.find(':', start);
        const size_t end = (sep == std::string::npos) ? path_str.size() : sep;
        std::string dir = path_str.substr(start, end - start);
        if (dir.empty()) {
            dir = ".";
        }
        std::filesystem::path candidate = std::filesystem::path(dir) / name;
        if (is_executable_regular_file(candidate)) {
            return candidate;
        }
        if (sep == std::string::npos) {
            break;
        }
        start = sep + 1;
    }

    return std::nullopt;
}

ProcessResult run_process(const std::vector<std::string>& args,
                          const SecureString* stdin_secret) {
    ProcessResult result;
    if (args.empty() || args[0].empty()) {
        result.error_message = "Command arguments must not be empty";
        return result;
    }

    UniqueFd stdin_r;
    UniqueFd stdin_w;
    UniqueFd stdout_r;
    UniqueFd stdout_w;
    UniqueFd stderr_r;
    UniqueFd stderr_w;
    int err = 0;

    if (!make_cloexec_pipe(stdin_r, stdin_w, err) ||
        !make_cloexec_pipe(stdout_r, stdout_w, err) ||
        !make_cloexec_pipe(stderr_r, stderr_w, err)) {
        result.error_message = format_errno_message("Failed to create pipe: ", err);
        return result;
    }

    std::vector<char*> argv;
    argv.reserve(args.size() + 1u);
    for (const std::string& arg : args) {
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    const pid_t pid = ::fork();
    if (pid < 0) {
        const int saved_errno = errno;
        result.error_message = format_errno_message("Failed to fork child process: ", saved_errno);
        return result;
    }

    if (pid == 0) {
        if (!move_fd_above_stdio(stdin_r) ||
            !move_fd_above_stdio(stdout_w) ||
            !move_fd_above_stdio(stderr_w)) {
            ::_exit(127);
        }
        if (dup2_retry(stdin_r.get(), STDIN_FILENO) < 0 ||
            dup2_retry(stdout_w.get(), STDOUT_FILENO) < 0 ||
            dup2_retry(stderr_w.get(), STDERR_FILENO) < 0) {
            ::_exit(127);
        }
        // Pipes carry O_CLOEXEC, so original fds (>= 3) are closed automatically on execvp().
        ::execvp(argv[0], argv.data());
        ::_exit(127);
    }

    result.started = true;
    stdin_r.reset();
    stdout_w.reset();
    stderr_w.reset();

    if (!set_nonblocking(stdout_r.get(), err) || !set_nonblocking(stderr_r.get(), err)) {
        result.error_message = format_errno_message("Failed to set pipe non-blocking: ", err);
        stdout_r.reset();
        stderr_r.reset();
        stdin_w.reset();
    } else if (stdin_secret != nullptr) {
        if (!set_nonblocking(stdin_w.get(), err)) {
            result.error_message = format_errno_message("Failed to set stdin pipe non-blocking: ", err);
            stdin_w.reset();
        }
    } else {
        stdin_w.reset();
    }

    std::string io_error;
    {
        std::optional<SigpipeIgnoreGuard> sigpipe_guard;
        if (stdin_secret != nullptr && stdin_w.valid()) {
            sigpipe_guard.emplace();
        }

        size_t secret_offset = 0;
        bool newline_sent = false;

        while (stdin_w.valid() || stdout_r.valid() || stderr_r.valid()) {
            struct pollfd pfds[3];
            nfds_t count = 0;
            int idx_in = -1;
            int idx_out = -1;
            int idx_err = -1;

            if (stdin_w.valid() && stdin_secret != nullptr) {
                idx_in = static_cast<int>(count);
                pfds[count].fd = stdin_w.get();
                pfds[count].events = POLLOUT;
                pfds[count].revents = 0;
                ++count;
            }
            if (stdout_r.valid()) {
                idx_out = static_cast<int>(count);
                pfds[count].fd = stdout_r.get();
                pfds[count].events = POLLIN;
                pfds[count].revents = 0;
                ++count;
            }
            if (stderr_r.valid()) {
                idx_err = static_cast<int>(count);
                pfds[count].fd = stderr_r.get();
                pfds[count].events = POLLIN;
                pfds[count].revents = 0;
                ++count;
            }

            if (count == 0) {
                break;
            }

            const int ready = ::poll(pfds, count, -1);
            if (ready < 0) {
                const int saved_errno = errno;
                if (saved_errno == EINTR) {
                    continue;
                }
                if (io_error.empty()) {
                    io_error = format_errno_message("poll() failed while running child process: ", saved_errno);
                }
                break;
            }

            if (idx_in >= 0 && pfds[idx_in].revents != 0) {
                if ((pfds[idx_in].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    stdin_w.reset();
                } else if ((pfds[idx_in].revents & POLLOUT) != 0) {
                    feed_secret_pipe(stdin_w, *stdin_secret, secret_offset, newline_sent, io_error);
                }
            }

            if (idx_out >= 0 && pfds[idx_out].revents != 0) {
                if ((pfds[idx_out].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                    drain_pipe_fd(stdout_r, result.stdout_data, io_error);
                } else if ((pfds[idx_out].revents & POLLNVAL) != 0) {
                    stdout_r.reset();
                }
            }

            if (idx_err >= 0 && pfds[idx_err].revents != 0) {
                if ((pfds[idx_err].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                    drain_pipe_fd(stderr_r, result.stderr_data, io_error);
                } else if ((pfds[idx_err].revents & POLLNVAL) != 0) {
                    stderr_r.reset();
                }
            }
        }
    }

    stdin_w.reset();
    stdout_r.reset();
    stderr_r.reset();

    int status = 0;
    pid_t waited = -1;
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);

    if (waited < 0) {
        const int saved_errno = errno;
        if (result.error_message.empty()) {
            result.error_message = format_errno_message("waitpid() failed: ", saved_errno);
        }
        return result;
    }

    if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        result.term_signal = WTERMSIG(status);
    }

    if (result.error_message.empty() && !io_error.empty()) {
        result.error_message = std::move(io_error);
    }

    return result;
}

}  // namespace fvault
