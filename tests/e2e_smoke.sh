#!/usr/bin/env bash
set -euo pipefail

# FileVault (fvault) 端到端冒烟集成测试
# 覆盖 CURRENT_TASK.md M4.1 场景 S1-S7（注：SPEC.md §6.2 第 7 项断网/离线验证需在无网环境或网络命名空间中单独确认）

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FVAULT_BIN="${FVAULT_BIN:-$REPO_ROOT/build/fvault}"

pass() {
    printf '[PASS] %s\n' "$1"
}

warn() {
    printf '[WARN] %s\n' "$1" >&2
}

fail() {
    printf '[FAIL] %s\n' "$1" >&2
    exit 1
}

# 1. 环境与依赖检查
if [[ ! -x "$FVAULT_BIN" ]]; then
    fail "未找到可执行文件 FVAULT_BIN=$FVAULT_BIN（请先编译或通过环境变量指定）"
fi

if ! command -v gocryptfs >/dev/null 2>&1; then
    fail "缺少依赖命令：gocryptfs"
fi

UNMOUNT_BIN=""
if command -v fusermount3 >/dev/null 2>&1; then
    UNMOUNT_BIN="fusermount3"
elif command -v fusermount >/dev/null 2>&1; then
    UNMOUNT_BIN="fusermount"
else
    fail "缺少依赖命令：fusermount3 / fusermount"
fi

if [[ ! -e /dev/fuse || ! -r /dev/fuse || ! -w /dev/fuse ]]; then
    fail "/dev/fuse 不存在或当前用户无读写权限，无法执行真实 FUSE 挂载测试"
fi

if ! command -v fuser >/dev/null 2>&1; then
    warn "未检测到 fuser 命令，S4 占用进程详情可能降级，但仍应返回退出码 4 并提示占用"
fi

HAS_STRINGS=0
if command -v strings >/dev/null 2>&1; then
    HAS_STRINGS=1
else
    warn "未检测到 strings 命令，S5 将跳过 strings 密文检查"
fi

# 2. 在原生 ext4 (/tmp) 创建隔离工作目录并注册清理钩子
WORK="$(mktemp -d /tmp/fvault_e2e_XXXXXX)"
VAULT_DIR="$WORK/vault"
CIPHER_DIR="$VAULT_DIR/cipher"
META_FILE="$VAULT_DIR/vault.meta"
MOUNT_DIR="$WORK/vault_open"
SHA_FILE="$WORK/expected.sha256"
HOLDER_PID=""

TEST_PASS="E2eTestPass_2026!"
WRONG_PASS="WrongPassword_999!"
SECRET_KEYWORD="FVAULT_E2E_CONFIDENTIAL_TOKEN_7X9Q"
TEXT_FILENAME="内部机密_测试.txt"
COPY_FILENAME="内部机密_副本.txt"
BIN_FILENAME="random_128k.bin"

is_mounted() {
    awk -v mp="$1" '$2 == mp { found = 1 } END { exit !found }' /proc/self/mounts
}

assert_empty_dir() {
    local dir="$1"
    local label="$2"
    [[ -d "$dir" ]] || fail "$label: 目录不存在: $dir"
    if [[ -n "$(ls -A "$dir")" ]]; then
        fail "$label: 挂载点目录不为空: $dir"
    fi
}

assert_status_contains() {
    local expected="$1"
    local label="$2"
    local out
    out="$("$FVAULT_BIN" status "$VAULT_DIR" --mount "$MOUNT_DIR")"
    if ! grep -qxF -- "状态: $expected" <<<"$out"; then
        fail "$label: status 输出未匹配整行 '状态: $expected'，实际输出："$'\n'"$out"
    fi
}

cleanup() {
    local rc=$?
    if [[ -n "$HOLDER_PID" ]]; then
        kill "$HOLDER_PID" 2>/dev/null || true
        wait "$HOLDER_PID" 2>/dev/null || true
        HOLDER_PID=""
    fi
    if [[ -n "${MOUNT_DIR:-}" ]] && is_mounted "$MOUNT_DIR"; then
        "$UNMOUNT_BIN" -u "$MOUNT_DIR" 2>/dev/null || true
    fi
    if [[ -n "${MOUNT_DIR:-}" ]] && is_mounted "$MOUNT_DIR"; then
        warn "cleanup: $MOUNT_DIR 仍处于挂载状态，跳过 rm -rf $WORK 以避免删除活跃挂载目录"
    elif [[ -n "${WORK:-}" && -d "$WORK" ]]; then
        rm -rf "$WORK" || true
    fi
    return "$rc"
}
trap cleanup EXIT

printf 'E2E 测试启动: FVAULT_BIN=%s, WORK=%s\n' "$FVAULT_BIN" "$WORK"

# S1: 创建与加密
printf '%s\n%s\n' "$TEST_PASS" "$TEST_PASS" | "$FVAULT_BIN" init "$VAULT_DIR" --mount "$MOUNT_DIR" >/dev/null
[[ -f "$CIPHER_DIR/gocryptfs.conf" ]] || fail "S1: 缺少 $CIPHER_DIR/gocryptfs.conf"
[[ -f "$META_FILE" ]] || fail "S1: 缺少 $META_FILE"

CIPHER_MODE="$(stat -c '%a' "$CIPHER_DIR")"
META_MODE="$(stat -c '%a' "$META_FILE")"
[[ "$CIPHER_MODE" == "700" ]] || fail "S1: cipher/ 权限期望 700，实际 $CIPHER_MODE"
[[ "$META_MODE" == "600" ]] || fail "S1: vault.meta 权限期望 600，实际 $META_MODE"
if is_mounted "$MOUNT_DIR"; then
    fail "S1: init 后挂载点不应处于挂载状态"
fi
assert_status_contains "LOCKED" "S1"
pass "S1 创建与加密：cipher/gocryptfs.conf(700) 与 vault.meta(600) 已生成，status=LOCKED"

# S2: 错口令拦截
set +e
wrong_out="$(printf '%s\n' "$WRONG_PASS" | "$FVAULT_BIN" open "$VAULT_DIR" --mount "$MOUNT_DIR" 2>&1)"
wrong_rc=$?
set -e
[[ "$wrong_rc" -eq 3 ]] || fail "S2: 错口令期望退出码 3，实际 $wrong_rc，输出：$wrong_out"
if grep -qF -- "$WRONG_PASS" <<<"$wrong_out"; then
    fail "S2: 错口令输出疑似回显了口令内容"
fi
if is_mounted "$MOUNT_DIR"; then
    fail "S2: 错口令后挂载点不应处于挂载状态"
fi
assert_empty_dir "$MOUNT_DIR" "S2"
assert_status_contains "LOCKED" "S2"
pass "S2 错口令拦截：退出码=3，挂载点为空且 status=LOCKED"

# S3: 正常挂载与文件操作
printf '%s\n' "$TEST_PASS" | "$FVAULT_BIN" open "$VAULT_DIR" --mount "$MOUNT_DIR" >/dev/null
is_mounted "$MOUNT_DIR" || fail "S3: open 后挂载点未出现在 /proc/self/mounts"
assert_status_contains "UNLOCKED" "S3"

# 重复 open 幂等返回 0
"$FVAULT_BIN" open "$VAULT_DIR" --mount "$MOUNT_DIR" >/dev/null

# 新建、编辑、复制、删除含中文名和敏感关键字的文本文件
TEXT_PATH="$MOUNT_DIR/$TEXT_FILENAME"
COPY_PATH="$MOUNT_DIR/$COPY_FILENAME"
BIN_PATH="$MOUNT_DIR/$BIN_FILENAME"

printf '第一行：包含敏感关键字 %s\n' "$SECRET_KEYWORD" > "$TEXT_PATH"
printf '第二行：编辑追加内容，时间标记=e2e\n' >> "$TEXT_PATH"
cp "$TEXT_PATH" "$COPY_PATH"
cmp -s "$TEXT_PATH" "$COPY_PATH" || fail "S3: 复制后的文本文件内容不一致"
rm "$COPY_PATH"
[[ ! -e "$COPY_PATH" ]] || fail "S3: 临时副本删除失败"

# 创建 128 KiB 随机二进制文件
head -c 131072 /dev/urandom > "$BIN_PATH"
[[ "$(stat -c '%s' "$BIN_PATH")" -eq 131072 ]] || fail "S3: 随机二进制文件大小不是 131072 字节"

sha256sum "$TEXT_PATH" "$BIN_PATH" > "$SHA_FILE"
pass "S3 正常挂载与文件操作：status=UNLOCKED，重复 open 返回 0，中文文本与 128 KiB 二进制文件哈希已记录"

# S4: 占用保护验证
bash -c 'cd "$1" && exec sleep 30' _ "$MOUNT_DIR" &
HOLDER_PID=$!
holder_ready=0
for _ in $(seq 1 30); do
    if ! kill -0 "$HOLDER_PID" 2>/dev/null; then
        fail "S4: 后台占用进程未能保持运行"
    fi
    if [[ "$(readlink "/proc/$HOLDER_PID/cwd" 2>/dev/null || true)" == "$MOUNT_DIR" ]]; then
        holder_ready=1
        break
    fi
    sleep 0.1
done
[[ "$holder_ready" -eq 1 ]] || fail "S4: 等待后台占用进程进入挂载点超时: $MOUNT_DIR"

set +e
busy_out="$("$FVAULT_BIN" lock "$VAULT_DIR" --mount "$MOUNT_DIR" 2>&1)"
busy_rc=$?
set -e
[[ "$busy_rc" -eq 4 ]] || fail "S4: 占用锁定保护期望退出码 4，实际 $busy_rc，输出：$busy_out"
if ! grep -qE '占用|忙|busy|EBUSY|进程|PID' <<<"$busy_out"; then
    fail "S4: lock 失败输出缺少占用/忙提示：$busy_out"
fi

kill "$HOLDER_PID" 2>/dev/null || true
wait "$HOLDER_PID" 2>/dev/null || true
HOLDER_PID=""
pass "S4 占用保护验证：退出码=4，已输出占用提示并清理占用进程"

# S5: 一键锁定与防读取验证
"$FVAULT_BIN" lock "$VAULT_DIR" --mount "$MOUNT_DIR" >/dev/null
if is_mounted "$MOUNT_DIR"; then
    fail "S5: lock 后挂载点仍处于挂载状态"
fi
assert_empty_dir "$MOUNT_DIR" "S5"
assert_status_contains "LOCKED" "S5"

set +e
grep_out="$(grep -rnF -- "$SECRET_KEYWORD" "$CIPHER_DIR" 2>&1)"
grep_rc=$?
set -e
if [[ "$grep_rc" -eq 0 ]]; then
    fail "S5: cipher/ 中发现明文敏感关键字：$grep_out"
elif [[ "$grep_rc" -ne 1 ]]; then
    fail "S5: grep 检查异常（退出码 $grep_rc）：$grep_out"
fi

if [[ "$HAS_STRINGS" -eq 1 ]]; then
    while IFS= read -r -d '' cipher_file; do
        set +e
        strings_out="$(strings "$cipher_file" 2>&1)"
        strings_rc=$?
        set -e
        if [[ "$strings_rc" -ne 0 ]]; then
            fail "S5: strings 读取密文文件 $cipher_file 异常（退出码 $strings_rc）：$strings_out"
        fi
        set +e
        grep -qF -- "$SECRET_KEYWORD" <<<"$strings_out"
        sgrep_rc=$?
        set -e
        if [[ "$sgrep_rc" -eq 0 ]]; then
            fail "S5: strings 在密文文件 $cipher_file 中发现明文敏感关键字"
        elif [[ "$sgrep_rc" -ne 1 ]]; then
            fail "S5: strings 输出的 grep 检查异常（退出码 $sgrep_rc）：$cipher_file"
        fi
    done < <(find "$CIPHER_DIR" -type f -print0)
fi

# 重复 lock 幂等返回 0
"$FVAULT_BIN" lock "$VAULT_DIR" --mount "$MOUNT_DIR" >/dev/null
if [[ "$HAS_STRINGS" -eq 1 ]]; then
    pass "S5 一键锁定与防读取验证：status=LOCKED，挂载点为空，grep/strings 无明文泄漏，重复 lock 返回 0"
else
    pass "S5 一键锁定与防读取验证：status=LOCKED，挂载点为空，grep 无明文泄漏（已跳过 strings），重复 lock 返回 0"
fi

# S6: 二次解锁完整性
printf '%s\n' "$TEST_PASS" | "$FVAULT_BIN" open "$VAULT_DIR" --mount "$MOUNT_DIR" >/dev/null
is_mounted "$MOUNT_DIR" || fail "S6: 二次 open 后挂载点未出现在 /proc/self/mounts"
assert_status_contains "UNLOCKED" "S6"
sha256sum -c "$SHA_FILE" >/dev/null
pass "S6 二次解锁完整性：中文名文本文件与 128 KiB 二进制文件 sha256sum 校验一致"

# S7: 再次锁定（注：SPEC.md §6.2 第 7 项断网/离线验证需在无网环境或网络命名空间中单独确认）
"$FVAULT_BIN" lock "$VAULT_DIR" --mount "$MOUNT_DIR" >/dev/null
if is_mounted "$MOUNT_DIR"; then
    fail "S7: 最终 lock 后挂载点仍处于挂载状态"
fi
assert_empty_dir "$MOUNT_DIR" "S7"
assert_status_contains "LOCKED" "S7"
pass "S7 再次锁定：status=LOCKED，挂载点为空，临时目录交由 trap 清理"

printf '\nAll E2E smoke tests PASSED (S1-S7).\n'
