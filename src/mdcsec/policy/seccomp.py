"""Seccomp profiles for AI containers and an observation-based profile learner.

Profiles are allow-lists (default action ``SCMP_ACT_ERRNO``).  New AI
containers start in *observe* mode: syscalls seen by the node agent (eBPF /
Tetragon / audit) are fed to :class:`SeccompLearner`, which proposes a profile
that an operator reviews before switching the workload to *enforce* mode.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

# Syscalls nearly every Linux userspace program needs (subset of the
# container runtime default profile; deliberately excludes mount, ptrace,
# kexec, bpf, unshare, setns, keyctl, add_key, init_module, ...).
BASE_SYSCALLS = sorted({
    "accept", "accept4", "access", "arch_prctl", "bind", "brk", "capget", "capset", "chdir", "chmod", "chown",
    "clock_getres", "clock_gettime", "clock_nanosleep", "clone", "clone3", "close", "close_range", "connect",
    "copy_file_range", "dup", "dup2", "dup3", "epoll_create", "epoll_create1", "epoll_ctl", "epoll_pwait",
    "epoll_wait", "eventfd", "eventfd2", "execve", "execveat", "exit", "exit_group", "faccessat", "faccessat2",
    "fadvise64", "fallocate", "fchdir", "fchmod", "fchmodat", "fchown", "fchownat", "fcntl", "fdatasync",
    "flock", "fork", "fstat", "fstatfs", "fsync", "ftruncate", "futex", "getcwd", "getdents", "getdents64",
    "getegid", "geteuid", "getgid", "getgroups", "getitimer", "getpeername", "getpgid", "getpgrp", "getpid",
    "getppid", "getpriority", "getrandom", "getresgid", "getresuid", "getrlimit", "getrusage", "getsid",
    "getsockname", "getsockopt", "gettid", "gettimeofday", "getuid", "getxattr", "inotify_add_watch",
    "inotify_init", "inotify_init1", "inotify_rm_watch", "ioctl", "kill", "lchown", "lgetxattr", "link",
    "linkat", "listen", "lseek", "lstat", "madvise", "membarrier", "memfd_create", "mincore", "mkdir",
    "mkdirat", "mmap", "mprotect", "mremap", "msync", "munmap", "nanosleep", "newfstatat", "open", "openat",
    "openat2", "pipe", "pipe2", "poll", "ppoll", "prctl", "pread64", "preadv", "preadv2", "prlimit64",
    "pselect6", "pwrite64", "pwritev", "pwritev2", "read", "readlink", "readlinkat", "readv", "recvfrom",
    "recvmmsg", "recvmsg", "rename", "renameat", "renameat2", "restart_syscall", "rmdir", "rseq",
    "rt_sigaction", "rt_sigpending", "rt_sigprocmask", "rt_sigqueueinfo", "rt_sigreturn", "rt_sigsuspend",
    "rt_sigtimedwait", "sched_getaffinity", "sched_getparam", "sched_get_priority_max",
    "sched_get_priority_min", "sched_getscheduler", "sched_yield", "select", "sendfile", "sendmmsg",
    "sendmsg", "sendto", "set_robust_list", "set_tid_address", "setgid", "setgroups", "setitimer",
    "setpgid", "setpriority", "setresgid", "setresuid", "setsid", "setsockopt", "setuid", "shutdown",
    "sigaltstack", "socket", "socketpair", "stat", "statfs", "statx", "symlink", "symlinkat", "sysinfo",
    "tgkill", "time", "timer_create", "timer_delete", "timer_getoverrun", "timer_gettime", "timer_settime",
    "timerfd_create", "timerfd_gettime", "timerfd_settime", "truncate", "umask", "uname", "unlink",
    "unlinkat", "utimensat", "vfork", "wait4", "waitid", "write", "writev",
})

# Never allowed in AI workload profiles regardless of what was observed.
FORBIDDEN_SYSCALLS = frozenset({
    "mount", "umount2", "pivot_root", "ptrace", "process_vm_readv", "process_vm_writev", "kexec_load",
    "kexec_file_load", "init_module", "finit_module", "delete_module", "bpf", "unshare", "setns",
    "open_by_handle_at", "name_to_handle_at", "keyctl", "add_key", "request_key", "reboot", "swapon",
    "swapoff", "acct", "iopl", "ioperm", "userfaultfd", "perf_event_open", "lookup_dcookie", "quotactl",
})

PROFILE_EXTRAS: dict[str, set[str]] = {
    # GPU/NPU drivers use ioctl + mmap on device files; NCCL/collectives need extra scheduling calls.
    "training": {"sched_setaffinity", "sched_setscheduler", "set_mempolicy", "get_mempolicy", "mbind",
                 "io_uring_setup", "io_uring_enter", "io_uring_register", "shmget", "shmat", "shmdt", "shmctl"},
    "inference": {"sched_setaffinity", "set_mempolicy", "get_mempolicy"},
    "preprocess": {"sched_setaffinity"},
}


def profile(syscalls: Iterable[str]) -> dict[str, Any]:
    allowed = sorted(set(syscalls) - FORBIDDEN_SYSCALLS)
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_AARCH64"],
        "syscalls": [{"names": allowed, "action": "SCMP_ACT_ALLOW"}],
    }


def profile_for(kind: str) -> dict[str, Any]:
    if kind not in PROFILE_EXTRAS:
        raise ValueError(f"unknown container profile {kind!r}; expected one of {sorted(PROFILE_EXTRAS)}")
    return profile(set(BASE_SYSCALLS) | PROFILE_EXTRAS[kind])


def allowed_syscalls(prof: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for rule in prof.get("syscalls", []):
        if rule.get("action") == "SCMP_ACT_ALLOW":
            out.update(rule.get("names", []))
    return out


@dataclass
class LearnedProfile:
    profile: dict[str, Any]
    observed: Counter
    rejected_forbidden: list[str] = field(default_factory=list)
    added_vs_baseline: list[str] = field(default_factory=list)
    unused_in_baseline: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(self.profile, indent=2)


class SeccompLearner:
    """Accumulate observed syscalls for one workload and propose a profile."""

    def __init__(self, kind: str = "inference", min_count: int = 1) -> None:
        self.kind = kind
        self.min_count = min_count
        self.observed: Counter = Counter()

    def observe(self, syscalls: Iterable[str]) -> None:
        self.observed.update(s.strip() for s in syscalls if s and s.strip())

    def observe_tetragon(self, events: Iterable[dict[str, Any]]) -> None:
        """Feed Tetragon ``process_kprobe``/``process_tracepoint`` events (syscall names in function_name)."""
        names = []
        for ev in events:
            body = ev.get("process_kprobe") or ev.get("process_tracepoint") or {}
            fn = body.get("function_name") or body.get("event") or ""
            fn = fn.removeprefix("__x64_sys_").removeprefix("__arm64_sys_").removeprefix("sys_")
            if fn:
                names.append(fn)
        self.observe(names)

    def propose(self) -> LearnedProfile:
        baseline = allowed_syscalls(profile_for(self.kind))
        seen = {s for s, n in self.observed.items() if n >= self.min_count}
        forbidden = sorted(seen & FORBIDDEN_SYSCALLS)
        # Keep the runtime-essential base set so rarely-used paths (signals, exit) do not break.
        proposal = profile((seen - FORBIDDEN_SYSCALLS) | (set(BASE_SYSCALLS) & {
            "exit", "exit_group", "rt_sigreturn", "restart_syscall", "futex", "brk", "mmap", "munmap",
            "close", "read", "write"}))
        allowed = allowed_syscalls(proposal)
        return LearnedProfile(
            profile=proposal,
            observed=self.observed.copy(),
            rejected_forbidden=forbidden,
            added_vs_baseline=sorted(allowed - baseline),
            unused_in_baseline=sorted(baseline - allowed),
        )
