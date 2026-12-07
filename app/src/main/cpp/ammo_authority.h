// Private ammunition ledger: parent CRC mirrors are caches, not authority.
// Scope: rejects forged parent snapshots, not hostile IPC callers or root.
#pragma once
#include <cerrno>
#include <climits>
#include <cstdint>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace ammoauth {
constexpr uint32_t kMagic = 0x414C4544u;
enum Op : uint32_t { Ready = 0, Query = 1, Shoot = 2, Reload = 3 };
struct Packet {
    uint32_t magic, op;
    uint64_t id;
    uint32_t ammo, since, status, reserved;
};
static_assert(sizeof(Packet) == 32, "ledger packet layout");
struct Ledger {
    uint64_t next = 1;
    uint32_t ammo = 100, since = 0;
    bool apply(const Packet& q, Packet& r) {
        r = {kMagic, q.op, q.id, ammo, since, 1, 0};
        if (q.magic != kMagic || q.reserved || q.status || q.id != next ||
            next == UINT64_MAX || q.ammo != ammo || q.since != since ||
            q.op < Query || q.op > Reload) return false;
        if (q.op == Shoot && ammo) { --ammo; ++since; }
        if (q.op == Reload) { ammo = 100; since = 0; }
        ++next;
        r.ammo = ammo; r.since = since; r.status = 0;
        return true;
    }
};
constexpr int kIoTimeoutMs = 300;
// 冻结补偿：进程被 SIGSTOP / 整组 Doze 冻住时，账本子进程可能也一起停过；
// 解冻后它刚把回复写进内核缓冲区，而我们的 deadline 早就过了。
// 这不是"账本失联"，所以给一次很短的补偿等待再定性。
constexpr int kFreezeGraceMs = 250;
inline int64_t monotonic_ms() {
    timespec t{};
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1;
    return int64_t(t.tv_sec) * 1000 + t.tv_nsec / 1000000;
}
inline bool wait_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        const int64_t now = monotonic_ms();
        if (now < 0 || now >= deadline) return false;
        pollfd p{fd, events, 0};
        const int64_t left = deadline - now;
        const int rc = poll(&p, 1, int(left > INT_MAX ? INT_MAX : left));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) return false;
        if (p.revents & events) return true;
    }
}
inline bool send_packet(int fd, const Packet& p, int64_t deadline) {
    for (;;) {
        if (!wait_fd(fd, POLLOUT, deadline)) return false;
        const ssize_t n = send(fd, &p, sizeof(p), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return n == static_cast<ssize_t>(sizeof(p));
    }
}
inline bool recv_packet(int fd, Packet& p, int64_t deadline, int grace_ms = 0) {
    bool graced = false;
    for (;;) {
        if (!wait_fd(fd, POLLIN, deadline)) {
            // 先做一次非阻塞收包：冻结期间到达的回复就在缓冲区里
            const ssize_t n0 = recv(fd, &p, sizeof(p), MSG_DONTWAIT | MSG_TRUNC);
            if (n0 == static_cast<ssize_t>(sizeof(p))) return true;
            if (!graced && grace_ms > 0) {
                graced = true;
                deadline = monotonic_ms() + grace_ms;
                continue;
            }
            return false;
        }
        const ssize_t n = recv(fd, &p, sizeof(p), MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return n == static_cast<ssize_t>(sizeof(p));
    }
}
// Fork child uses stack state and Linux system I/O only: no logging,
// allocation, dynamic symbol lookup, mutexes or lazy static initialization.
[[noreturn]] inline void child_loop(int fd, pid_t parent) {
    if (syscall(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 ||
        getppid() != parent) _exit(1);
    Ledger ledger; // Constant initial state, never imported from parent memory.
    Packet ready{kMagic, Ready, 0, 100, 0, 0, 0};
    if (!send_packet(fd, ready, monotonic_ms() + kIoTimeoutMs)) _exit(1);
    for (;;) {
        pollfd p{fd, POLLIN, 0};
        int rc;
        do { rc = poll(&p, 1, -1); } while (rc < 0 && errno == EINTR);
        if (rc <= 0 || !(p.revents & POLLIN) ||
            (p.revents & (POLLERR | POLLHUP | POLLNVAL))) _exit(0);
        Packet q{}, r{};
        if (!recv_packet(fd, q, monotonic_ms() + kIoTimeoutMs)) _exit(1);
        const bool valid = ledger.apply(q, r);
        // Any invalid request terminates this session, including snapshot rollback.
        if (!send_packet(fd, r, monotonic_ms() + kIoTimeoutMs) || !valid) _exit(1);
    }
}
struct Client {
    int fd = -1;
    pid_t pid = -1;
    uint64_t next = 1;
    void close_in_fork_child() { if (fd >= 0) close(fd); fd = -1; }
    void stop() {
        if (fd >= 0) close(fd);
        fd = -1;
        if (pid > 0) {
            // Do not add an unbounded wait after the IPC deadline.
            const pid_t reaped = waitpid(pid, nullptr, WNOHANG);
            if (reaped == pid || (reaped < 0 && errno == ECHILD)) {
                pid = -1;
            } else if (reaped == 0) {
                kill(pid, SIGKILL);
                const pid_t done = waitpid(pid, nullptr, WNOHANG);
                if (done == pid || (done < 0 && errno == ECHILD)) pid = -1;
            }
            // If still exiting, keep pid for a later nonblocking reap only.
        }
    }
    // The ONLY call site is JNI_OnLoad. No query/init/reconnect path calls this.
    // A writable 'already started' flag would not enforce this lifecycle.
    bool start_at_library_load() {
        int fds[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
                       0, fds) != 0) return false;
        const pid_t parent = getpid();
        pid = fork();
        if (pid == 0) { close(fds[0]); child_loop(fds[1], parent); }
        close(fds[1]);
        if (pid < 0) { close(fds[0]); return false; }
        fd = fds[0];
        Packet r{};
        if (!recv_packet(fd, r, monotonic_ms() + kIoTimeoutMs) ||
            r.magic != kMagic || r.op != Ready || r.id || r.ammo != 100 ||
            r.since || r.status || r.reserved) { stop(); return false; }
        return true;
    }
    bool exchange(Op op, uint32_t old_ammo, uint32_t old_since,
                  uint32_t& new_ammo, uint32_t& new_since) {
        if (fd < 0) { stop(); return false; }
        Packet q{kMagic, op, next, old_ammo, old_since, 0, 0}, r{};
        const int64_t deadline = monotonic_ms() + kIoTimeoutMs;
        const uint32_t expected_ammo = op == Reload ? 100 :
            (op == Shoot && old_ammo ? old_ammo - 1 : old_ammo);
        const uint32_t expected_since = op == Reload ? 0 :
            (op == Shoot && old_ammo ? old_since + 1 : old_since);
        if (!send_packet(fd, q, deadline) ||
            !recv_packet(fd, r, deadline, kFreezeGraceMs) ||
            r.magic != kMagic || r.op != op || r.id != next || r.status ||
            r.reserved || r.ammo > 100 || r.since > 100 ||
            r.ammo != expected_ammo || r.since != expected_since) {
            stop(); return false;
        }
        ++next;
        new_ammo = r.ammo; new_since = r.since;
        return true;
    }
};
} // namespace ammoauth
