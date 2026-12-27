#ifndef FVAULT_PROCESS_RUNNER_HPP
#define FVAULT_PROCESS_RUNNER_HPP

#include "fvault/secure_memory.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace fvault {

struct ProcessResult {
    bool started = false;
    int exit_code = -1;
    int term_signal = 0;
    std::string stdout_data;
    std::string stderr_data;
    std::string error_message;
};

// Looks up an executable regular file.
// If `name` contains '/', checks it directly; otherwise searches PATH entries.
std::optional<std::filesystem::path> find_executable(const std::string& name);

// Executes an external command directly via fork() + execvp() + pipe() without
// invoking a shell. If `stdin_secret` is non-null, its bytes followed by '\n'
// are written to the child's stdin pipe and the write end is closed immediately.
// Note: when `stdin_secret` is non-null, SIGPIPE is temporarily ignored in the
// parent via sigaction() so an early child exit yields EPIPE instead of killing
// the caller; concurrent calls with `stdin_secret` are therefore not thread-safe.
ProcessResult run_process(const std::vector<std::string>& args,
                          const SecureString* stdin_secret = nullptr);

}  // namespace fvault

#endif  // FVAULT_PROCESS_RUNNER_HPP
