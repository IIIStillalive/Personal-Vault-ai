#ifndef FVAULT_MOUNT_INSPECTOR_HPP
#define FVAULT_MOUNT_INSPECTOR_HPP

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace fvault {

struct MountEntry {
    std::string source;
    std::string mount_point;
    std::string fs_type;
    std::string options;
};

enum class DirEmptyState {
    Empty,
    NotEmpty,
    NotFound,
    NotDirectory,
    Error
};

// Parses /proc/self/mounts formatted text into MountEntry records.
// Octal escape sequences (e.g. \040, \011, \012, \134) are decoded.
// Malformed lines with fewer than 4 fields are skipped.
std::vector<MountEntry> parse_mounts_text(const std::string& content);

// Searches parsed mount table text for `mount_dir` after path normalization.
// When multiple entries share the same mount point (stacking), returns the
// last matching entry per Linux kernel mount table semantics.
std::optional<MountEntry> find_mount_entry_in_text(
    const std::string& content,
    const std::filesystem::path& mount_dir);

// Reads /proc/self/mounts and searches for `mount_dir`.
// Reports read failures via `error_out` when non-null instead of swallowing errors.
std::optional<MountEntry> find_mount_entry(
    const std::filesystem::path& mount_dir,
    std::string* error_out = nullptr);

// Returns true if `mount_dir` is currently mounted with filesystem type `fstype`.
bool is_mounted_as(const std::filesystem::path& mount_dir,
                   const std::string& fstype,
                   std::string* error_out = nullptr);

// Inspects whether `dir` is an empty directory, non-empty, missing, not a
// directory, or encountered an I/O/permission error.
DirEmptyState check_directory_empty(const std::filesystem::path& dir,
                                    std::string* error_out = nullptr);

// Returns true if and only if check_directory_empty(dir, error_out) is Empty.
bool is_directory_empty(const std::filesystem::path& dir,
                        std::string* error_out = nullptr);

enum class BusyCheckStatus {
    NoBusy,
    Busy,
    Failed
};

struct BusyProcessResult {
    BusyCheckStatus status = BusyCheckStatus::NoBusy;
    std::string detail;
};

// Queries busy processes holding `mount_dir` via `fuser -m -v <mount_dir>`
// without invoking a shell, returning a structured status and summary.
BusyProcessResult inspect_busy_processes(const std::filesystem::path& mount_dir);

// Convenience wrapper returning inspect_busy_processes(mount_dir).detail.
// Returns an empty string when no processes are busy.
std::string find_busy_processes(const std::filesystem::path& mount_dir);

}  // namespace fvault

#endif  // FVAULT_MOUNT_INSPECTOR_HPP
