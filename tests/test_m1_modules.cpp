#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "fvault/mount_inspector.hpp"
#include "fvault/process_runner.hpp"
#include "fvault/secure_memory.hpp"

#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>

namespace {

static_assert(!std::is_copy_constructible_v<fvault::SecureString>,
              "SecureString must not be copy constructible");
static_assert(!std::is_copy_assignable_v<fvault::SecureString>,
              "SecureString must not be copy assignable");
static_assert(std::is_move_constructible_v<fvault::SecureString>,
              "SecureString must be move constructible");
static_assert(std::is_move_assignable_v<fvault::SecureString>,
              "SecureString must be move assignable");

int g_failures = 0;

void check_impl(bool condition, const char* expr, int line) {
    if (!condition) {
        std::cerr << "[FAIL] line " << line << ": " << expr << '\n';
        ++g_failures;
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)

class ScopedStdinRedirect {
public:
    explicit ScopedStdinRedirect(int new_fd) noexcept {
        saved_fd_ = ::dup(STDIN_FILENO);
        if (saved_fd_ < 0) {
            return;
        }
        int rc = -1;
        do {
            rc = ::dup2(new_fd, STDIN_FILENO);
        } while (rc == -1 && errno == EINTR);
        if (rc >= 0) {
            active_ = true;
        }
    }

    ~ScopedStdinRedirect() noexcept {
        if (saved_fd_ >= 0) {
            if (active_) {
                int rc = -1;
                do {
                    rc = ::dup2(saved_fd_, STDIN_FILENO);
                } while (rc == -1 && errno == EINTR);
            }
            (void)::close(saved_fd_);
        }
    }

    ScopedStdinRedirect(const ScopedStdinRedirect&) = delete;
    ScopedStdinRedirect& operator=(const ScopedStdinRedirect&) = delete;

    bool active() const noexcept { return active_; }

private:
    int saved_fd_ = -1;
    bool active_ = false;
};

bool write_all_fd(int fd, const std::string& content) {
    size_t written = 0;
    while (written < content.size()) {
        const ssize_t n = ::write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

bool read_from_pipe(const std::string& input,
                    fvault::SecureString& out,
                    std::string* error_out = nullptr) {
    int pipe_fds[2] = {-1, -1};
    if (::pipe(pipe_fds) != 0) {
        if (error_out != nullptr) {
            *error_out = std::strerror(errno);
        }
        return false;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        const int saved_errno = errno;
        (void)::close(pipe_fds[0]);
        (void)::close(pipe_fds[1]);
        if (error_out != nullptr) {
            *error_out = std::strerror(saved_errno);
        }
        return false;
    }
    if (pid == 0) {
        (void)::close(pipe_fds[0]);
        const bool ok = write_all_fd(pipe_fds[1], input);
        (void)::close(pipe_fds[1]);
        _exit(ok ? 0 : 1);
    }

    (void)::close(pipe_fds[1]);
    bool result = false;
    {
        ScopedStdinRedirect redirect(pipe_fds[0]);
        (void)::close(pipe_fds[0]);
        if (!redirect.active()) {
            if (error_out != nullptr) {
                *error_out = "stdin redirect failed";
            }
        } else {
            result = fvault::read_password_no_echo("Password: ", out, error_out);
        }
    }

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            break;
        }
    }
    return result;
}

void test_secure_string_basic_ops() {
    fvault::SecureString s;
    CHECK(s.empty());
    CHECK(s.size() == 0);
    CHECK(s.capacity() == 0);
    CHECK(std::strcmp(s.c_str(), "") == 0);
    CHECK(std::strcmp(s.data(), "") == 0);

    s.append("abc", 0);
    CHECK(s.empty());
    s.append(nullptr, 0);
    CHECK(s.empty());

    s.reserve(0);
    CHECK(s.capacity() == 0);

    s.append("hello", 5);
    CHECK(!s.empty());
    CHECK(s.size() == 5);
    CHECK(std::strcmp(s.c_str(), "hello") == 0);

    s.append(' ');
    s.push_back('!');
    CHECK(s.size() == 7);
    CHECK(std::strcmp(s.c_str(), "hello !") == 0);

    s.pop_back();
    CHECK(s.size() == 6);
    CHECK(std::strcmp(s.c_str(), "hello ") == 0);

    s.reserve(8192);
    CHECK(s.capacity() >= 8192);
    CHECK(s.size() == 6);
    CHECK(std::strcmp(s.c_str(), "hello ") == 0);

    // Self-aliasing append should not trigger UAF or corruption.
    s.append(s.data(), s.size());
    CHECK(s.size() == 12);
    CHECK(std::strcmp(s.c_str(), "hello hello ") == 0);

    fvault::SecureString same;
    same.append("hello hello ", 12);
    CHECK(s.equals_const_time(same));

    fvault::SecureString diff_char;
    diff_char.append("hello hellO ", 12);
    CHECK(!s.equals_const_time(diff_char));

    fvault::SecureString diff_len;
    diff_len.append("hello", 5);
    CHECK(!s.equals_const_time(diff_len));

    fvault::SecureString empty_a;
    fvault::SecureString empty_b;
    CHECK(empty_a.equals_const_time(empty_b));

    bool threw_null = false;
    try {
        s.append(nullptr, 3);
    } catch (const std::invalid_argument&) {
        threw_null = true;
    }
    CHECK(threw_null);
}

void test_secure_string_move_semantics() {
    fvault::SecureString src;
    src.append("s3cr3t!", 7);

    fvault::SecureString moved_ctor(std::move(src));
    CHECK(src.empty());
    CHECK(src.size() == 0);
    CHECK(src.capacity() == 0);
    CHECK(std::strcmp(src.c_str(), "") == 0);
    CHECK(moved_ctor.size() == 7);
    CHECK(std::strcmp(moved_ctor.c_str(), "s3cr3t!") == 0);

    fvault::SecureString moved_assign;
    moved_assign.append("old_value", 9);
    moved_assign = std::move(moved_ctor);
    CHECK(moved_ctor.empty());
    CHECK(moved_ctor.size() == 0);
    CHECK(moved_ctor.capacity() == 0);
    CHECK(moved_assign.size() == 7);
    CHECK(std::strcmp(moved_assign.c_str(), "s3cr3t!") == 0);

    // Verify self-move-assignment leaves object intact.
    auto* self_ptr = &moved_assign;
    moved_assign = std::move(*self_ptr);
    CHECK(moved_assign.size() == 7);
    CHECK(std::strcmp(moved_assign.c_str(), "s3cr3t!") == 0);
}

void test_secure_string_clear_zeroes_memory() {
    fvault::SecureString s;
    const char secret[] = "TopSecret#2026";
    const size_t secret_len = sizeof(secret) - 1;
    s.append(secret, secret_len);

    const char* raw = s.data();
    CHECK(std::memcmp(raw, secret, secret_len) == 0);

    s.clear();
    CHECK(s.empty());
    CHECK(s.size() == 0);
    CHECK(std::strcmp(s.c_str(), "") == 0);
    for (size_t i = 0; i < secret_len; ++i) {
        CHECK(raw[i] == '\0');
    }
}

void test_disable_core_dump() {
    CHECK(fvault::disable_core_dump());
    CHECK(::prctl(PR_GET_DUMPABLE) == 0);
}

void test_read_password_no_echo_pipe() {
    fvault::SecureString out;
    std::string err;

    // LF terminated input.
    out.append("stale", 5);
    CHECK(read_from_pipe("my_pass_lf\n", out, &err));
    CHECK(out.size() == 10);
    CHECK(std::strcmp(out.c_str(), "my_pass_lf") == 0);

    // CRLF terminated input.
    CHECK(read_from_pipe("my_pass_crlf\r\n", out, &err));
    CHECK(out.size() == 12);
    CHECK(std::strcmp(out.c_str(), "my_pass_crlf") == 0);

    // Empty input (EOF).
    CHECK(read_from_pipe("", out, &err));
    CHECK(out.empty());
    CHECK(out.size() == 0);

    // Single newline input.
    CHECK(read_from_pipe("\n", out, &err));
    CHECK(out.empty());
    CHECK(out.size() == 0);

    // EOF without trailing newline.
    CHECK(read_from_pipe("no_newline_eof", out, &err));
    CHECK(out.size() == 14);
    CHECK(std::strcmp(out.c_str(), "no_newline_eof") == 0);

    // Trailing data after first newline must not be consumed into out.
    CHECK(read_from_pipe("first_line\nsecond_line\n", out, &err));
    CHECK(out.size() == 10);
    CHECK(std::strcmp(out.c_str(), "first_line") == 0);

    // Multiple trailing CR characters: only a single trailing CR before LF is stripped.
    CHECK(read_from_pipe("my_pass\r\r\n", out, &err));
    CHECK(out.size() == 8);
    CHECK(std::strcmp(out.c_str(), "my_pass\r") == 0);

    // Input exceeding kMaxPasswordBytes (64 KiB) must be rejected and clear out.
    const std::string too_long(64u * 1024u + 1u, 'a');
    out.append("stale_secret", 12);
    err.clear();
    CHECK(!read_from_pipe(too_long + "\n", out, &err));
    CHECK(out.empty());
    CHECK(out.size() == 0);
    CHECK(!err.empty());
}

void test_process_runner_basic_and_errors() {
    // 1. Normal execution capturing stdout.
    const fvault::ProcessResult ok = fvault::run_process({"echo", "hello world"});
    CHECK(ok.started);
    CHECK(ok.exit_code == 0);
    CHECK(ok.term_signal == 0);
    CHECK(ok.stdout_data == "hello world\n");
    CHECK(ok.stderr_data.empty());
    CHECK(ok.error_message.empty());

    // 2. Non-zero exit code and stderr capture.
    const fvault::ProcessResult fail =
        fvault::run_process({"ls", "/definitely_nonexistent_fvault_path_xyz"});
    CHECK(fail.started);
    CHECK(fail.exit_code != 0);
    CHECK(fail.term_signal == 0);
    CHECK(!fail.stderr_data.empty());

    // 3. Passing secret over anonymous stdin pipe (verified in memory, then wiped).
    fvault::SecureString secret;
    const char raw_secret[] = "P@ssw0rd! #2026";
    secret.append(raw_secret, sizeof(raw_secret) - 1u);
    fvault::ProcessResult cat_res = fvault::run_process({"cat"}, &secret);
    CHECK(cat_res.started);
    CHECK(cat_res.exit_code == 0);
    CHECK(cat_res.term_signal == 0);
    const std::string expected_secret = std::string(raw_secret) + "\n";
    CHECK(cat_res.stdout_data.size() == expected_secret.size());
    CHECK(cat_res.stdout_data == expected_secret);
    if (!cat_res.stdout_data.empty()) {
        ::explicit_bzero(cat_res.stdout_data.data(), cat_res.stdout_data.size());
    }

    // 4. Missing executable returns exit_code == 127.
    const fvault::ProcessResult missing =
        fvault::run_process({"definitely_missing_bin_xyz_12345"});
    CHECK(missing.started);
    CHECK(missing.exit_code == 127);
    CHECK(missing.term_signal == 0);

    // 5. Spaces and shell metacharacters must NOT be interpreted by a shell.
    const std::string injection = "a b; echo INJECTED $(whoami)";
    const fvault::ProcessResult no_shell = fvault::run_process({"echo", injection});
    CHECK(no_shell.started);
    CHECK(no_shell.exit_code == 0);
    CHECK(no_shell.stdout_data == injection + "\n");

    // 6. find_executable lookup.
    const auto found_echo = fvault::find_executable("echo");
    CHECK(found_echo.has_value());
    const auto missing_exec = fvault::find_executable("definitely_missing_bin_xyz");
    CHECK(!missing_exec.has_value());
    const auto empty_exec = fvault::find_executable("");
    CHECK(!empty_exec.has_value());
    const auto dir_exec = fvault::find_executable("/tmp");
    CHECK(!dir_exec.has_value());

    // 7. Empty args returns started == false.
    const fvault::ProcessResult empty_args = fvault::run_process({});
    CHECK(!empty_args.started);
    CHECK(!empty_args.error_message.empty());
    const fvault::ProcessResult empty_cmd = fvault::run_process({""});
    CHECK(!empty_cmd.started);
    CHECK(!empty_cmd.error_message.empty());

    // 8. SIGPIPE/EPIPE protection when child exits immediately before reading large stdin_secret.
    fvault::SecureString large_secret;
    const std::string large_chunk(128u * 1024u, 'S');
    large_secret.append(large_chunk.data(), large_chunk.size());
    const fvault::ProcessResult epipe_res = fvault::run_process({"true"}, &large_secret);
    CHECK(epipe_res.started);
    CHECK(epipe_res.exit_code == 0);
    CHECK(epipe_res.term_signal == 0);
    CHECK(epipe_res.error_message.empty());

    // 9. Output larger than typical 64 KiB pipe buffer must be drained without deadlock.
    const fvault::ProcessResult large_out =
        fvault::run_process({"head", "-c", "131072", "/dev/zero"});
    CHECK(large_out.started);
    CHECK(large_out.exit_code == 0);
    CHECK(large_out.term_signal == 0);
    CHECK(large_out.error_message.empty());
    CHECK(large_out.stdout_data.size() == 131072u);
}

void test_mount_inspector_parse_and_find() {
    // 1. Parsing regular lines, octal escapes (\040, \134, \011, \012), and malformed lines.
    const std::string sample =
        "/dev/sda1 / ext4 rw,relatime 0 0\n"
        "gocryptfs /home/alice/my\\040vault fuse.gocryptfs rw,nosuid,nodev 0 0\n"
        "src\\134dir /mnt/a\\011b\\012c fuse.gocryptfs ro 0 0\n"
        "malformed_short_line only_two\n"
        "only three fields\n"
        "\n"
        "   \t  \n"
        // Stacking: second entry on /mnt/stacked must win.
        "tmpfs /mnt/stacked tmpfs rw 0 0\n"
        "/home/alice/cipher /mnt/stacked fuse.gocryptfs rw,nodev 0 0\n";

    const auto entries = fvault::parse_mounts_text(sample);
    CHECK(entries.size() == 5u);
    if (entries.size() == 5u) {
        CHECK(entries[0].source == "/dev/sda1");
        CHECK(entries[0].mount_point == "/");
        CHECK(entries[0].fs_type == "ext4");
        CHECK(entries[0].options == "rw,relatime");

        CHECK(entries[1].source == "gocryptfs");
        CHECK(entries[1].mount_point == "/home/alice/my vault");
        CHECK(entries[1].fs_type == "fuse.gocryptfs");
        CHECK(entries[1].options == "rw,nosuid,nodev");

        CHECK(entries[2].source == "src\\dir");
        CHECK(entries[2].mount_point == "/mnt/a\tb\nc");
        CHECK(entries[2].fs_type == "fuse.gocryptfs");
        CHECK(entries[2].options == "ro");
    }

    // 2. Exact match, trailing slash normalization, space escape, stacking, and miss.
    const auto root = fvault::find_mount_entry_in_text(sample, "/");
    CHECK(root.has_value());
    if (root.has_value()) {
        CHECK(root->fs_type == "ext4");
    }

    const auto spaced = fvault::find_mount_entry_in_text(sample, "/home/alice/my vault");
    CHECK(spaced.has_value());
    if (spaced.has_value()) {
        CHECK(spaced->fs_type == "fuse.gocryptfs");
    }

    const auto spaced_slash = fvault::find_mount_entry_in_text(sample, "/home/alice/my vault/");
    CHECK(spaced_slash.has_value());
    if (spaced_slash.has_value()) {
        CHECK(spaced_slash->mount_point == "/home/alice/my vault");
    }

    const auto stacked = fvault::find_mount_entry_in_text(sample, "/mnt/stacked/");
    CHECK(stacked.has_value());
    if (stacked.has_value()) {
        CHECK(stacked->source == "/home/alice/cipher");
        CHECK(stacked->fs_type == "fuse.gocryptfs");
    }

    const auto missing = fvault::find_mount_entry_in_text(sample, "/does/not/exist");
    CHECK(!missing.has_value());

    const auto empty_query = fvault::find_mount_entry_in_text(sample, "");
    CHECK(!empty_query.has_value());

    // Lexical normalization with .. segment should match without filesystem stat.
    const auto lexical = fvault::find_mount_entry_in_text(sample, "/home/alice/other/../my vault/");
    CHECK(lexical.has_value());
    if (lexical.has_value()) {
        CHECK(lexical->mount_point == "/home/alice/my vault");
    }

    // Invalid and boundary octal escape sequences must be preserved literally.
    const std::string edge_escapes =
        "dev\\777src /mnt/a\\777b\\089c\\04 ext4 rw 0 0\n";
    const auto edge_entries = fvault::parse_mounts_text(edge_escapes);
    CHECK(edge_entries.size() == 1u);
    if (edge_entries.size() == 1u) {
        CHECK(edge_entries[0].source == "dev\\777src");
        CHECK(edge_entries[0].mount_point == "/mnt/a\\777b\\089c\\04");
    }

    // 3. Real /proc/self/mounts check for root mount (and stale error_out must be cleared).
    std::string err = "stale error";
    const auto real_root = fvault::find_mount_entry("/", &err);
    CHECK(real_root.has_value());
    CHECK(err.empty());
    if (real_root.has_value()) {
        CHECK(real_root->mount_point == "/");
        err = "stale error";
        CHECK(fvault::is_mounted_as("/", real_root->fs_type, &err));
        CHECK(err.empty());
        err = "stale error";
        CHECK(!fvault::is_mounted_as("/", "definitely_not_a_fs_type_xyz", &err));
        CHECK(err.empty());
    }
}

void test_mount_inspector_dir_empty_and_busy() {
    namespace fs = std::filesystem;

    std::error_code ec;
    const fs::path base = fs::temp_directory_path(ec) /
                          ("fvault_m1_3_test_" + std::to_string(::getpid()));
    fs::remove_all(base, ec);
    CHECK(fs::create_directories(base, ec));

    std::string err = "stale error";
    CHECK(fvault::check_directory_empty(base, &err) == fvault::DirEmptyState::Empty);
    CHECK(err.empty());
    err = "stale error";
    CHECK(fvault::is_directory_empty(base, &err));
    CHECK(err.empty());

    const auto empty_path_state = fvault::check_directory_empty("", &err);
    CHECK(empty_path_state == fvault::DirEmptyState::NotFound ||
          empty_path_state == fvault::DirEmptyState::Error);
    CHECK(!fvault::is_directory_empty("", &err));

    const fs::path file_path = base / "sample.txt";
    {
        std::ofstream ofs(file_path);
        ofs << "data";
    }
    CHECK(fvault::check_directory_empty(base, &err) == fvault::DirEmptyState::NotEmpty);
    CHECK(!fvault::is_directory_empty(base, &err));

    CHECK(fvault::check_directory_empty(file_path, &err) == fvault::DirEmptyState::NotDirectory);
    CHECK(!fvault::is_directory_empty(file_path, &err));

    const fs::path nonexistent = base / "no_such_subdir";
    CHECK(fvault::check_directory_empty(nonexistent, &err) == fvault::DirEmptyState::NotFound);
    CHECK(!fvault::is_directory_empty(nonexistent, &err));

    // Safe invocation of inspect_busy_processes / find_busy_processes (including shell-like characters).
    const fs::path missing_with_meta = base / "no_such; echo INJECTED";
    const fvault::BusyProcessResult busy_missing_res =
        fvault::inspect_busy_processes(missing_with_meta);
    CHECK(busy_missing_res.status == fvault::BusyCheckStatus::Failed);
    CHECK(!busy_missing_res.detail.empty());
    CHECK(busy_missing_res.detail != "INJECTED");
    CHECK(busy_missing_res.detail.find("INJECTED\n") == std::string::npos);
    CHECK(busy_missing_res.detail.find("\nINJECTED") == std::string::npos);

    const std::string busy_missing = fvault::find_busy_processes(missing_with_meta);
    CHECK(!busy_missing.empty());
    CHECK(busy_missing == busy_missing_res.detail);

    const fs::path empty_sub = base / "empty_sub";
    CHECK(fs::create_directories(empty_sub, ec));
    const fvault::BusyProcessResult busy_empty_res = fvault::inspect_busy_processes(empty_sub);
    if (busy_empty_res.status == fvault::BusyCheckStatus::NoBusy) {
        CHECK(busy_empty_res.detail.empty());
    } else {
        CHECK(!busy_empty_res.detail.empty());
    }
    const std::string busy_empty = fvault::find_busy_processes(empty_sub);
    // fuser -m inspects the containing filesystem, so either empty (no busy PIDs)
    // or a safe non-empty summary is acceptable; ensure no shell-like sentinel error.
    CHECK(busy_empty.empty() || busy_empty.find("INJECTED") == std::string::npos);

    fs::remove_all(base, ec);
    CHECK(!fs::exists(base, ec));
}

}  // namespace

int main() {
    test_secure_string_basic_ops();
    test_secure_string_move_semantics();
    test_secure_string_clear_zeroes_memory();
    test_disable_core_dump();
    test_read_password_no_echo_pipe();
    test_process_runner_basic_and_errors();
    test_mount_inspector_parse_and_find();
    test_mount_inspector_dir_empty_and_busy();

    if (g_failures != 0) {
        std::cerr << "Total failures: " << g_failures << '\n';
        return 1;
    }
    std::cout << "All M1 tests passed.\n";
    return 0;
}
