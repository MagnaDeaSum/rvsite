// dynfacts.rs -- domain knowledge for live analysis (network, hardware, I/O,
// process, memory, IPC, events, signals, scheduling, system, security).
//
// Keeping the fact table in one place lets every dynamic backend agree on the
// same names and categories: the ptrace tracer (dyntrace.rs), the narrated run
// (dynexplain.rs), the text report (dynreport.rs) and the live GUI all read
// from here. std only, no crates, no data files.

use dynpcap;
use std::fs;

/// Domain tags used by Event.tag -- the "which part of the machine" axis.
pub const DOMAINS: [&str; 13] = ["network", "hardware", "io", "file", "memory",
    "process", "ipc", "event", "signal", "sched", "system", "security", "other"];

/// (name, domain, what it does, why / how the kernel does it).
/// An empty name means "unknown syscall" (rendered as syscall_<nr>).
pub fn describe(nr: u64) -> (&'static str, &'static str, &'static str, &'static str) {
    match nr {
        0 => ("read", "io", "read N bytes from a file descriptor",
              "user space cannot touch devices or disks directly: the kernel copies data from its file/page cache into the supplied buffer"),
        1 => ("write", "io", "write N bytes to a file descriptor",
              "the only way to emit output; the kernel copies the buffer into the fd's backing object (terminal, file, pipe or socket)"),
        2 => ("open", "file", "open a path and return a file descriptor",
              "the path is resolved through the VFS/dentry cache; the returned fd indexes this process's file descriptor table"),
        3 => ("close", "file", "release a file descriptor",
              "decrements the kernel's reference count on the open file description; the fd number becomes reusable"),
        4 => ("stat", "file", "read metadata of a path",
              "the kernel walks the path and fills in struct stat from the inode, without reading file contents"),
        5 => ("fstat", "file", "read metadata of an open fd",
              "same data as stat but reached directly through the fd, avoiding another path lookup"),
        6 => ("lstat", "file", "read metadata without following symlinks",
              "needed by tools that must distinguish a symlink from its target"),
        7 => ("poll", "event", "wait for readiness on a set of fds",
              "blocks until a device/socket buffer has data or room, so programs avoid busy-waiting"),
        8 => ("lseek", "file", "move the file offset",
              "changes the per-open-file position used by the next read/write; no disk I/O happens"),
        9 => ("mmap", "memory", "map pages of a file or anonymous memory",
              "the kernel creates a VMA and installs page-table entries; actual pages are faulted in lazily on first access"),
        10 => ("mprotect", "memory", "change protection of a page range",
              "updates PTE permission bits so the MMU raises SIGSEGV on forbidden access; used to make code pages RX and data RW"),
        11 => ("munmap", "memory", "unmap a page range",
              "tears down the VMA and page-table entries, freeing the virtual address range"),
        12 => ("brk", "memory", "move the program break (heap end)",
              "the classic heap allocator grows its arena here; glibc malloc falls back to mmap for large blocks"),
        13 => ("rt_sigaction", "signal", "install a signal handler",
              "registers a handler address in the process's signal descriptor; on delivery the kernel builds a signal frame on the user stack"),
        14 => ("rt_sigprocmask", "signal", "block or unblock signals",
              "changes the per-thread signal mask, used around critical sections to avoid reentrancy"),
        15 => ("rt_sigreturn", "signal", "return from a signal handler",
              "restores the register set saved in the signal frame the kernel put on the user stack"),
        16 => ("ioctl", "hardware", "device-specific control request",
              "the hardware escape hatch: the kernel dispatches the request code to a device driver, which talks to the actual device (terminal, NIC, GPU, block layer)"),
        17 => ("pread64", "io", "read at an explicit offset",
              "like read but does not move the shared file offset, which makes concurrent reads safe"),
        18 => ("pwrite64", "io", "write at an explicit offset",
              "positioned write without racing other threads on the shared file offset"),
        19 => ("readv", "io", "read into multiple buffers",
              "vectored I/O: one kernel entry fills several buffers, avoiding extra copies"),
        20 => ("writev", "io", "write from multiple buffers",
              "vectored output; libc often uses it to assemble a line from several pieces"),
        21 => ("access", "file", "check permissions on a path",
              "a real uid/gid permission check by the VFS, used before attempting an open"),
        22 => ("pipe", "ipc", "create a pipe (two fds)",
              "the kernel allocates an in-memory ring buffer; one fd writes, the other reads, which is how shells connect programs"),
        23 => ("select", "event", "wait for fd readiness (legacy)",
              "older readiness interface, same idea as poll but with fixed-size bit sets"),
        24 => ("sched_yield", "sched", "give up the CPU voluntarily",
              "moves the thread to the end of its scheduling queue; rarely needed with a modern scheduler"),
        25 => ("mremap", "memory", "resize or move a mapping",
              "lets allocators grow a mapping in place, or relocate it with MREMAP_MAYMOVE"),
        26 => ("msync", "memory", "flush a mapped file range",
              "forces dirty mapped pages back to the backing file through the page cache"),
        27 => ("mincore", "memory", "query which pages are resident",
              "reads the present bits of the page table, exposing the kernel's paging decisions"),
        28 => ("madvise", "memory", "hint about memory usage",
              "advisory: the kernel may change readahead or reclaim behaviour; no correctness effect"),
        29 => ("shmget", "ipc", "allocate a System V shared memory segment",
              "the kernel creates a shmid-backed object in its IPC namespace"),
        30 => ("shmat", "ipc", "attach a shared memory segment",
              "maps the kernel's segment object into this process's page table"),
        31 => ("shmctl", "ipc", "control a shared memory segment",
              "IPC_RMID / status operations on the kernel-side segment object"),
        32 => ("dup", "file", "duplicate a file descriptor",
              "returns the lowest free fd pointing at the same open file description"),
        33 => ("dup2", "file", "duplicate an fd onto a chosen number",
              "how shells set up stdin/stdout/stderr before exec"),
        34 => ("pause", "signal", "wait for any signal",
              "puts the task to sleep until a signal handler returns"),
        35 => ("nanosleep", "sched", "sleep for a duration",
              "the scheduler puts the thread on a timer wait queue instead of spinning"),
        36 => ("getitimer", "system", "read an interval timer",
              "reads the kernel's per-process timer state"),
        37 => ("alarm", "signal", "schedule SIGALRM",
              "the kernel arms a timer that will deliver SIGALRM after N seconds"),
        38 => ("setitimer", "system", "set an interval timer",
              "programs a kernel timer that periodically raises a signal"),
        39 => ("getpid", "process", "get the process id",
              "reads the pid from the task struct; cheap because it never enters the scheduler"),
        40 => ("sendfile", "io", "copy data between two fds in the kernel",
              "zero-copy-ish path: the kernel moves pages between the page cache and a socket without a round trip through user space"),
        41 => ("socket", "network", "create a socket and return an fd",
              "the kernel allocates a struct socket plus an inet sk buffer; family/type decide TCP vs UDP and IPv4 vs IPv6"),
        42 => ("connect", "network", "connect a socket to a peer",
              "for TCP this starts the three-way handshake (SYN); for UDP it only records the default peer"),
        43 => ("accept", "network", "accept an incoming connection",
              "pulls a completed connection off the listen queue and returns a new connected fd"),
        44 => ("sendto", "network", "send a datagram / buffer to a peer",
              "the payload is copied into the kernel socket buffer, then handed to the network stack for framing"),
        45 => ("recvfrom", "network", "receive a datagram / buffer",
              "copies data out of the socket receive queue; blocks if the queue is empty"),
        46 => ("sendmsg", "network", "vectored send with ancillary data",
              "like sendto but with msghdr: scatter/gather buffers plus control messages"),
        47 => ("recvmsg", "network", "vectored receive with ancillary data",
              "the receive-side counterpart of sendmsg, also returning the sender address"),
        48 => ("shutdown", "network", "shut down part of a socket",
              "sends FIN / disables further reads or writes without closing the fd"),
        49 => ("bind", "network", "bind a socket to a local address",
              "reserves a local IP/port pair in the kernel's socket hash table"),
        50 => ("listen", "network", "mark a socket as passive",
              "creates the accept and SYN queues so the kernel can complete handshakes for us"),
        51 => ("getsockname", "network", "query the local address of a socket",
              "used to learn the ephemeral port the kernel picked"),
        52 => ("getpeername", "network", "query the remote address of a socket",
              "reads the peer address recorded at connect/accept time"),
        53 => ("socketpair", "network", "create a connected pair of sockets",
              "local in-kernel bidirectional channel, often used for thread wakeups"),
        54 => ("setsockopt", "network", "set a socket option",
              "tunes kernel socket behaviour (reuse address, timeouts, buffer sizes)"),
        55 => ("getsockopt", "network", "read a socket option",
              "retrieves socket state such as pending errors or the current type"),
        56 => ("clone", "process", "create a thread or process",
              "the single primitive behind both fork and pthread_create; shared-vs-copied state is chosen by flags"),
        57 => ("fork", "process", "create a child process",
              "copy-on-write child: page tables are copied, pages are only duplicated when either side writes"),
        58 => ("vfork", "process", "create a child sharing the address space",
              "a shortcut used almost exclusively immediately before execve"),
        59 => ("execve", "process", "replace the process image",
              "the kernel parses the ELF headers, maps PT_LOAD segments, loads PT_INTERP (ld.so), builds the initial stack (argv/envp/auxv) and jumps to the entry point; with PTRACE_TRACEME this stop is a SIGTRAP"),
        60 => ("exit", "process", "terminate this thread",
              "the kernel starts tearing down this task's resources"),
        61 => ("wait4", "process", "wait for a child's status",
              "reaps a zombie and copies its exit code / signal back to the parent (and to a ptrace tracer)"),
        62 => ("kill", "signal", "send a signal to a process",
              "the kernel marks the signal pending in the target's task struct and wakes it if blocked"),
        63 => ("uname", "hardware", "read kernel/system identity",
              "libc uses it early to select optimised code paths and feature workarounds; the machine field reports the hardware architecture"),
        72 => ("fcntl", "file", "manipulate fd flags",
              "sets O_NONBLOCK, close-on-exec and descriptor locks without reopening"),
        73 => ("flock", "file", "apply or remove an advisory lock",
              "the kernel keeps a lock list on the inode; advisory means cooperating processes only"),
        74 => ("fsync", "io", "flush an fd's data and metadata to storage",
              "pushes dirty page-cache pages down to the block layer and waits for the device"),
        75 => ("fdatasync", "io", "flush an fd's data to storage",
              "like fsync but skips metadata that is not needed to retrieve the data"),
        76 => ("truncate", "file", "change a file's length",
              "the VFS updates the inode size and frees/truncates pages in the page cache"),
        77 => ("ftruncate", "file", "change an open file's length",
              "same as truncate, reached through the fd"),
        79 => ("getcwd", "file", "read the current working directory",
              "reconstructs the path from the process's dentry chain"),
        80 => ("chdir", "file", "change the current working directory",
              "switches the fs_struct's cwd pointer used for relative path lookups"),
        82 => ("rename", "file", "rename a directory entry",
              "atomic within a filesystem: the VFS updates dentries, the inode stays"),
        83 => ("mkdir", "file", "create a directory",
              "allocates an inode with directory operations and links it into the parent"),
        84 => ("rmdir", "file", "remove an empty directory",
              "unlinks the dentry after checking the directory has no entries left"),
        85 => ("creat", "file", "create/truncate a file and return an fd",
              "the legacy form of open(O_CREAT|O_WRONLY|O_TRUNC)"),
        86 => ("link", "file", "create a hard link",
              "adds another dentry pointing at the same inode and increments its link count"),
        87 => ("unlink", "file", "remove a directory entry",
              "decrements the inode link count; the file data is freed once no fd references it"),
        89 => ("readlink", "file", "read a symlink target",
              "returns the stored path string, without resolving it"),
        90 => ("chmod", "file", "change file mode bits",
              "updates the inode's permission bits used by the VFS on every open"),
        92 => ("chown", "file", "change file owner",
              "updates the inode's uid/gid; usually requires CAP_CHOWN"),
        96 => ("gettimeofday", "system", "read wall-clock time",
              "often served by the vDSO without a real syscall; here we still see the fallback"),
        97 => ("getrlimit", "system", "read a resource limit",
              "returns the soft/hard limits enforced by the kernel on this task"),
        98 => ("getrusage", "system", "read resource usage counters",
              "the kernel reports accumulated CPU time, page faults and I/O of the process"),
        99 => ("sysinfo", "hardware", "read system-wide statistics",
              "kernel counters for uptime, load averages, total/free RAM, swap and process count"),
        100 => ("times", "system", "read process CPU times",
              "clock ticks spent in user and kernel mode, as counted by the scheduler"),
        101 => ("ptrace", "process", "trace / control another process",
              "the same kernel facility rvsite itself uses: it lets a tracer inspect registers and memory of a tracee"),
        102 => ("getuid", "system", "read the real user id",
              "credentials live in the task's cred struct; used for permission decisions"),
        104 => ("getgid", "system", "read the real group id",
              "the group counterpart of getuid"),
        105 => ("setuid", "security", "change the user id",
              "updates the task's credentials; allowed only with the right capability"),
        107 => ("geteuid", "security", "read the effective user id",
              "the credential the kernel actually checks for permission decisions"),
        110 => ("getppid", "process", "get the parent pid",
              "reads the parent pointer from the task struct"),
        115 => ("getpgrp", "process", "get the process group",
              "the group used for job-control signal delivery"),
        116 => ("setsid", "process", "create a new session",
              "detaches from the controlling terminal; how daemons are made"),
        125 => ("madvise_compat", "memory", "memory advice (compat)",
              "32-bit compatibility entry for madvise"),
        131 => ("sigaltstack", "signal", "set an alternate signal stack",
              "lets a handler run on a separate stack when the main stack overflowed"),
        137 => ("setpriority", "sched", "set scheduling priority",
              "changes the nice value the scheduler uses to divide CPU time"),
        140 => ("getpriority", "sched", "read scheduling priority",
              "reads the nice value of a process / process group / user"),
        141 => ("sched_setparam", "sched", "set scheduling parameters",
              "configures real-time scheduling policy on a task"),
        142 => ("sched_getparam", "sched", "read scheduling parameters",
              "reads the real-time priority of a task"),
        143 => ("sched_setscheduler", "sched", "set scheduling policy",
              "switches a task between normal (CFS) and real-time scheduling classes"),
        144 => ("sched_getscheduler", "sched", "read scheduling policy",
              "reports which scheduling class currently owns the task"),
        145 => ("sched_get_priority_max", "sched", "read max realtime priority",
              "queries the scheduler class's priority range"),
        146 => ("sched_get_priority_min", "sched", "read min realtime priority",
              "queries the scheduler class's priority range"),
        149 => ("mlock", "memory", "lock pages into RAM",
              "sets VM_LOCKED so the kernel will not swap those pages out"),
        151 => ("mlockall", "memory", "lock all current/future pages",
              "applies VM_LOCKED to the whole address space"),
        157 => ("prctl", "security", "process-level control knob",
              "changes name, dumpable flag, seccomp mode and other task attributes"),
        158 => ("arch_prctl", "hardware", "set architecture-specific thread state",
              "on x86-64 glibc uses ARCH_SET_FS to point the FS segment register at the thread-local storage block; this is a real CPU register write"),
        165 => ("mount", "hardware", "mount a filesystem",
              "attaches a block/virtual device's superblock to the VFS namespace"),
        166 => ("umount2", "hardware", "unmount a filesystem",
              "flushes and detaches a superblock from the VFS namespace"),
        172 => ("prctl64", "security", "process control (compat)",
              "compatibility entry for prctl"),
        186 => ("gettid", "process", "get the thread id",
              "the kernel-level id of this task, distinct from the process-wide pid"),
        187 => ("readahead", "io", "prefetch file pages",
              "asks the page cache to start I/O for pages that will likely be needed soon"),
        201 => ("time", "system", "read time in seconds",
              "the oldest time interface, usually handled by the vDSO"),
        202 => ("futex", "ipc", "fast user-space mutex operation",
              "user space compares an atomic word; only on contention does the kernel park/wake the thread, which keeps uncontended locks syscall-free"),
        203 => ("sched_setaffinity", "hardware", "pin a task to CPUs",
              "sets the cpumask the scheduler uses; a direct view of the machine's CPU topology"),
        204 => ("sched_getaffinity", "hardware", "read the CPU affinity mask",
              "reports which physical/logical CPUs this task may run on"),
        213 => ("epoll_create", "event", "create an epoll instance (legacy)",
              "allocates the kernel-side event poll structure behind an fd"),
        217 => ("getdents64", "file", "read directory entries",
              "the kernel walks a directory and returns packed dirent records; this is what ls/readdir really do"),
        218 => ("set_tid_address", "process", "publish the thread's clear-child-tid address",
              "glibc uses it so the kernel can wake futex waiters when a thread exits"),
        221 => ("fadvise64", "io", "advise the kernel about an access pattern",
              "POSIX_FADV_SEQUENTIAL / WILLNEED / DONTNEED tune readahead and page-cache reclaim"),
        228 => ("clock_gettime", "system", "read a monotonic/realtime clock",
              "reads the kernel timekeeping structures; usually served by the vDSO"),
        229 => ("clock_getres", "system", "read a clock's resolution",
              "reports the precision the kernel timekeeping subsystem can deliver"),
        230 => ("clock_nanosleep", "sched", "high-resolution sleep",
              "timer-based sleep against a chosen clock, more precise than nanosleep"),
        231 => ("exit_group", "process", "terminate the whole process",
              "the kernel frees mm, fds and signals of every thread, then reports the exit status to the tracer via waitpid"),
        232 => ("epoll_wait", "event", "wait for ready fds on an epoll set",
              "scalable readiness: the kernel maintains an interest list and returns only the fds that became ready"),
        233 => ("epoll_ctl", "event", "add/modify/remove an epoll interest",
              "registers an fd with the kernel's ready list instead of rescanning all fds each loop"),
        234 => ("tgkill", "signal", "send a signal to a specific thread",
              "targets one task inside a thread group, used by libc's pthread_kill"),
        239 => ("io_setup", "io", "create an asynchronous I/O context",
              "the kernel allocates a ring for submitted I/O requests, so the program need not block per request"),
        240 => ("io_destroy", "io", "destroy an async I/O context",
              "waits for outstanding requests and frees the kernel ring"),
        241 => ("io_getevents", "io", "collect completed async I/O",
              "reads completion events the block/network layer placed in the AIO ring"),
        242 => ("io_submit", "io", "submit async I/O requests",
              "queues read/write operations without a user-space context switch per operation"),
        243 => ("io_cancel", "io", "cancel an async I/O request",
              "asks the kernel to remove a still-pending request from the AIO ring"),
        254 => ("inotify_add_watch", "event", "watch a path for changes",
              "the VFS attaches a mark to the inode and queues events on file mutations"),
        257 => ("openat", "file", "open a path relative to a directory fd",
              "avoids races on relative paths and lets the dynamic loader search library directories efficiently"),
        258 => ("mkdirat", "file", "create a directory relative to a dirfd",
              "dirfd-relative variant of mkdir"),
        260 => ("fchownat", "file", "change owner relative to a dirfd",
              "the modern chown variant used by libc"),
        261 => ("futimesat", "file", "change timestamps relative to a dirfd",
              "updates inode atime/mtime without a full path lookup"),
        262 => ("newfstatat", "file", "stat a path relative to a dirfd",
              "the modern fstatat variant used by libc for stat() and by the loader to check libraries"),
        263 => ("unlinkat", "file", "unlink relative to a dirfd",
              "dirfd-relative unlink/rmdir with an AT_REMOVEDIR flag"),
        264 => ("renameat", "file", "rename relative to dirfds",
              "avoids races and lets both endpoints live under different dirfds"),
        265 => ("linkat", "file", "hard link relative to dirfds",
              "dirfd-relative link creation"),
        266 => ("symlinkat", "file", "symlink relative to a dirfd",
              "creates a symlink inode holding a target path string"),
        267 => ("readlinkat", "file", "read a symlink relative to a dirfd",
              "used to inspect /proc/self/exe and /proc/self/fd without a global cwd"),
        268 => ("fchmodat", "file", "chmod relative to a dirfd",
              "dirfd-relative permission change"),
        269 => ("faccessat", "file", "check access relative to a dirfd",
              "dirfd-relative permission probe"),
        270 => ("pselect6", "event", "poll with a signal mask",
              "poll plus an atomic signal-mask swap, avoiding the select/poll signal race"),
        271 => ("ppoll", "event", "poll with a signal mask and timespec",
              "the modern readiness wait with nanosecond timeout"),
        272 => ("unshare", "process", "detach parts of the process namespace",
              "lets a task get private mount/net/user namespaces, the basis of containers"),
        273 => ("set_robust_list", "process", "register the robust mutex list",
              "lets the kernel release a futex owned by a thread that died unexpectedly"),
        274 => ("get_robust_list", "process", "read the robust mutex list",
              "debugger/introspection view of the same list"),
        275 => ("splice", "io", "move data between fds through a pipe",
              "the kernel splices page-cache pages into a pipe without copying bytes into user space"),
        276 => ("tee", "io", "duplicate data between two pipes",
              "copies references to pipe pages, used to tap a data stream"),
        277 => ("sync_file_range", "io", "flush a sub-range of a file",
              "fine-grained writeback control for databases and large sequential I/O"),
        278 => ("vmsplice", "io", "map user pages into a pipe",
              "hands user-space pages to the kernel pipe buffer, avoiding a copy"),
        281 => ("epoll_pwait", "event", "epoll_wait with a signal mask",
              "readiness wait with an atomic signal-mask change"),
        282 => ("signalfd4", "event", "receive signals as fd reads",
              "the kernel turns pending signals into readable fd events, unifying signals with the I/O loop"),
        283 => ("timerfd_create", "event", "create a timer as an fd",
              "kernel timers surface as readable fds, so timers can join epoll"),
        284 => ("eventfd", "event", "create an event counter fd",
              "a 64-bit kernel counter used as a lightweight thread/process wakeup channel"),
        285 => ("epoll_create1", "event", "create an epoll instance",
              "allocates the kernel-side event poll structure behind an fd"),
        286 => ("dup3", "file", "duplicate an fd with flags",
              "dup2 with atomic close-on-exec control"),
        287 => ("pipe2", "ipc", "create a pipe with flags",
              "pipe with atomic O_NONBLOCK / O_CLOEXEC flags"),
        288 => ("accept4", "network", "accept with flags (e.g. close-on-exec)",
              "accept plus atomically applied fd flags, avoiding a race with another thread's exec"),
        289 => ("inotify_init1", "event", "create an inotify instance",
              "allocates the kernel's inode-event queue behind an fd"),
        290 => ("eventfd2", "event", "create an event counter fd with flags",
              "eventfd with atomic flags"),
        291 => ("epoll_create1_compat", "event", "epoll instance (compat numbering)",
              "compatibility alias for epoll_create1"),
        292 => ("dup3_compat", "file", "duplicate with flags (compat numbering)",
              "compatibility alias for dup3"),
        293 => ("pipe2_compat", "ipc", "create a pipe with flags (compat numbering)",
              "compatibility alias for pipe2"),
        294 => ("inotify_init1_compat", "event", "inotify instance (compat numbering)",
              "compatibility alias for inotify_init1"),
        295 => ("preadv", "io", "vectored positioned read",
              "readv plus an explicit offset, used by databases and loaders"),
        296 => ("pwritev", "io", "vectored positioned write",
              "writev plus an explicit offset"),
        299 => ("recvmmsg", "network", "receive multiple messages at once",
              "batches receive calls into one kernel entry, cutting syscall overhead on busy sockets"),
        300 => ("prlimit64", "system", "get/set resource limits of a task",
              "the unified rlimit interface that replaces several older per-limit calls"),
        301 => ("fanotify_init", "event", "create a filesystem event group",
              "kernel-wide filesystem notification with access-permission decisions"),
        302 => ("fanotify_mark", "event", "add a filesystem watch mark",
              "attaches a mark to an inode/mount in the fanotify group"),
        303 => ("socket_compat", "network", "socket call (compat numbering)",
              "compatibility alias for socket"),
        304 => ("name_to_handle_at", "file", "export a file handle",
              "the kernel serialises an inode into an opaque handle for later open_by_handle_at"),
        307 => ("sendmmsg", "network", "send multiple messages at once",
              "batches send calls into one kernel entry, used by high-rate UDP servers"),
        308 => ("setns", "process", "join an existing namespace",
              "moves a task into a mount/net/user namespace, used by container tooling"),
        309 => ("getcpu", "hardware", "read current CPU and NUMA node",
              "reads the kernel's per-CPU data; often served by the vDSO, but a real hardware topology query when trapped"),
        310 => ("process_vm_readv", "process", "read another process's memory",
              "the kernel copies pages directly between two address spaces (no ptrace needed)"),
        311 => ("process_vm_writev", "process", "write another process's memory",
              "the write-side counterpart of process_vm_readv"),
        316 => ("membarrier", "memory", "force a memory barrier on other threads",
              "the kernel sends an IPI / schedules a barrier so lock-free code can rely on ordering"),
        317 => ("seccomp", "security", "install a syscall filter",
              "a BPF program in the kernel decides which syscalls this task may still make"),
        318 => ("getrandom", "system", "read kernel entropy",
              "the kernel CSPRNG feeds libc's stack canaries, ASLR helpers and hash seeds"),
        319 => ("memfd_create", "io", "create an anonymous memory file",
              "a file backed only by RAM with a real fd, useful for passing data between processes"),
        322 => ("execveat", "process", "exec relative to a dirfd",
              "execve with an explicit directory fd and optional AT_EMPTY_PATH"),
        324 => ("bpf", "security", "load or query an eBPF program",
              "the kernel verifier checks the program, then JIT-compiles it into kernel code (tracing, filtering, networking)"),
        326 => ("copy_file_range", "io", "copy between files in the kernel",
              "page-cache/reflink copy that never passes the bytes through user space"),
        332 => ("statx", "file", "extended file metadata",
              "modern stat with attribute masks, timestamps and optional mount/dio info"),
        334 => ("rseq", "sched", "register a restartable sequence",
              "glibc registers per-CPU fast paths; the kernel fixes them up on preemption"),
        425 => ("io_uring_setup", "io", "create an io_uring instance",
              "sets up shared submission/completion rings, the modern high-throughput async I/O interface"),
        426 => ("io_uring_enter", "io", "submit / reap io_uring I/O",
              "hands queued operations to the kernel and collects completions from the shared ring"),
        427 => ("io_uring_register", "io", "register io_uring buffers/files",
              "pins user buffers and fds in the kernel so each operation avoids setup overhead"),
        435 => ("clone3", "process", "create a task with an extensible struct",
              "the newer clone with a versioned argument structure and finer namespace/cgroup control"),
        436 => ("close_range", "file", "close a whole fd range",
              "bulk fd teardown, done in the kernel's fd table in one pass"),
        437 => ("openat2", "file", "open with an extensible how-struct",
              "openat with explicit resolve flags against symlink/magic-link races"),
        439 => ("faccessat2", "file", "access check with flags",
              "faccessat with an explicit flag word"),
        _ => ("", "other", "kernel service entry",
              "an unlisted syscall; the same enter/exit mechanism and register ABI apply"),
    }
}

/// Reverse lookup for backends that already know a syscall's name.
pub fn domain_by_name(name: &str) -> &'static str {
    match name {
        "socket" | "connect" | "accept" | "accept4" | "sendto" | "recvfrom" |
        "sendmsg" | "recvmsg" | "shutdown" | "bind" | "listen" | "getsockname" |
        "getpeername" | "socketpair" | "setsockopt" | "getsockopt" | "recvmmsg" |
        "sendmmsg" | "socket_compat" => "network",
        "ioctl" | "uname" | "sysinfo" | "arch_prctl" | "mount" | "umount2" |
        "sched_setaffinity" | "sched_getaffinity" | "getcpu" => "hardware",
        "read" | "write" | "pread64" | "pwrite64" | "readv" | "writev" | "preadv" |
        "pwritev" | "sendfile" | "splice" | "tee" | "vmsplice" | "sync_file_range" |
        "fsync" | "fdatasync" | "fadvise64" | "readahead" | "io_setup" | "io_destroy" |
        "io_getevents" | "io_submit" | "io_cancel" | "copy_file_range" | "memfd_create" |
        "io_uring_setup" | "io_uring_enter" | "io_uring_register" => "io",
        "mmap" | "mprotect" | "munmap" | "brk" | "mremap" | "msync" | "mincore" |
        "madvise" | "madvise_compat" | "mlock" | "mlockall" | "membarrier" => "memory",
        "clone" | "fork" | "vfork" | "execve" | "execveat" | "exit" | "exit_group" |
        "wait4" | "getpid" | "gettid" | "getppid" | "getpgrp" | "setsid" | "ptrace" |
        "unshare" | "setns" | "set_tid_address" | "set_robust_list" | "get_robust_list" |
        "process_vm_readv" | "process_vm_writev" | "clone3" => "process",
        "pipe" | "pipe2" | "pipe2_compat" | "futex" | "shmget" | "shmat" | "shmctl" => "ipc",
        "poll" | "select" | "pselect6" | "ppoll" | "epoll_create" | "epoll_create1" |
        "epoll_wait" | "epoll_ctl" | "epoll_pwait" | "inotify_init1" | "inotify_add_watch" |
        "signalfd4" | "timerfd_create" | "eventfd" | "eventfd2" | "fanotify_init" |
        "fanotify_mark" => "event",
        "rt_sigaction" | "rt_sigprocmask" | "rt_sigreturn" | "pause" | "alarm" |
        "kill" | "sigaltstack" | "tgkill" => "signal",
        "sched_yield" | "nanosleep" | "clock_nanosleep" | "setpriority" | "getpriority" |
        "sched_setparam" | "sched_getparam" | "sched_setscheduler" | "sched_getscheduler" |
        "sched_get_priority_max" | "sched_get_priority_min" | "rseq" => "sched",
        "getitimer" | "setitimer" | "gettimeofday" | "getrlimit" | "getrusage" |
        "times" | "time" | "getuid" | "getgid" | "clock_gettime" | "clock_getres" |
        "prlimit64" | "getrandom" => "system",
        "setuid" | "geteuid" | "prctl" | "prctl64" | "seccomp" | "bpf" => "security",
        _ => "file",
    }
}

/// One-line principle for each runtime domain, used in reports.
pub fn domain_note(domain: &str) -> &'static str {
    match domain {
        "network" => "sockets are kernel objects reachable only through an fd; payloads are copied into/out of socket buffers and then framed by the network stack",
        "hardware" => "ioctl, affinity, sysinfo and arch_prctl are where the kernel exposes real devices, CPUs and CPU registers to user space",
        "io" => "read/write/vectored/async/splice variants all move bytes between user buffers and the page cache; the choice trades copies against syscalls",
        "file" => "paths become dentries and inodes in the VFS; an fd is a per-process index into the kernel's open-file table",
        "memory" => "mmap/mprotect/brk manage VMAs and page-table entries; the MMU enforces what the kernel allowed",
        "process" => "clone/exec/exit are the lifetime primitives; ptrace observes them via waitpid stops",
        "ipc" => "pipes, futexes and shared memory are kernel-mediated rendezvous points between tasks",
        "event" => "poll/epoll/eventfd/inotify/timerfd turn blocking into readiness, so one thread can watch many sources",
        "signal" => "the kernel builds a signal frame on the user stack and resumes the handler on rt_sigreturn",
        "sched" => "the scheduler decides which task owns a CPU and when it sleeps or wakes",
        "system" => "identity, clocks, entropy and limits -- facts the kernel keeps about the machine and the task",
        "security" => "credentials, seccomp and capabilities decide what this task is allowed to do",
        _ => "kernel services that do not fit the other domains",
    }
}

/// Which lifetime stage a call belongs to, with a short principle note.
pub fn stage_of(nr: u64, decoded: &str) -> Option<(&'static str, &'static str)> {
    match nr {
        59 => Some(("1. Process creation / image replacement",
            "The kernel replaced this process image with the target ELF. PTRACE_TRACEME + PTRACE_SYSCALL make every following syscall raise a SIGTRAP|0x80 stop, where we read registers twice: once at entry (arguments) and once at exit (return value).")),
        257 | 2 | 262 if decoded.contains(".so") || decoded.contains("ld.so") || decoded.contains("libc") =>
            Some(("2. Dynamic loader and libc startup",
            "Before main() the ELF interpreter (ld.so) maps dependencies with mmap, applies GOT/PLT relocations, then libc sets up TLS (arch_prctl), heap (brk), signals and stdio. Nearly all of the early calls you see belong to this bootstrap, not to the program's own logic.")),
        231 | 60 => Some(("4. Termination",
            "The kernel frees the address space, file descriptors and pending signals, then delivers the exit status to this tracer through waitpid. Nothing of the process survives except its status byte.")),
        _ => None,
    }
}

/// Common ioctl request codes (Linux x86-64), i.e. the "hardware" vocabulary.
pub fn ioctl_note(req: u64) -> Option<&'static str> {
    Some(match req {
        0x5401 => "TCGETS: read terminal line settings (tty driver)",
        0x5402 => "TCSETS: set terminal line settings (tty driver)",
        0x5403 => "TCSETSW: set tty settings after draining output",
        0x540b => "TIOCINQ/FIONREAD alias: bytes waiting in the input queue",
        0x5413 => "TIOCGWINSZ: get terminal window size",
        0x5414 => "TIOCSWINSZ: set terminal window size / send SIGWINCH",
        0x541b => "FIONREAD: bytes available to read",
        0x5421 => "FIONBIO: set non-blocking I/O on the device",
        0x8912 => "SIOCGIFCONF: enumerate network interfaces (NIC configuration)",
        0x8913 => "SIOCGIFFLAGS: read interface flags (up, loopback, ...)",
        0x8915 => "SIOCGIFADDR: read an interface's IP address",
        0x8919 => "SIOCGIFBRDADDR: read the broadcast address",
        0x891d => "SIOCGIFNETMASK: read the interface netmask",
        0x8927 => "SIOCGIFHWADDR: read the MAC address of a NIC",
        0x8933 => "SIOCGIFINDEX: map interface name to kernel ifindex",
        0x8b01 => "BLKGETSIZE64: block device size in bytes",
        0x1268 => "BLKSSZGET: block device sector size",
        0x80016a41 => "EVIOCGID: input device id (USB/HID)",
        _ => return None,
    })
}

/// A few socket option numbers worth naming in a walkthrough.
pub fn sockopt_note(level: u64, opt: u64) -> Option<&'static str> {
    if level == 1 { // SOL_SOCKET
        return Some(match opt {
            2 => "SO_REUSEADDR", 3 => "SO_TYPE", 4 => "SO_ERROR", 5 => "SO_DONTROUTE",
            6 => "SO_BROADCAST", 7 => "SO_SNDBUF", 8 => "SO_RCVBUF", 9 => "SO_KEEPALIVE",
            13 => "SO_LINGER", 20 => "SO_RCVTIMEO", 21 => "SO_SNDTIMEO",
            _ => "socket-level option",
        });
    }
    if level == 6 { return Some(match opt { 1 => "TCP_NODELAY", 2 => "TCP_MAXSEG", _ => "TCP-level option" }); }
    if level == 0 { return Some("IPPROTO_IP level option"); }
    None
}

/// Classify a path by the kernel subsystem that will serve it.
pub fn path_domain(path: &str) -> &'static str {
    if path.starts_with("/dev/") { "hardware" }
    else if path.starts_with("/sys/") { "hardware" }
    else if path.starts_with("/proc/") { "system" }
    else if path.starts_with("/run/") || path.starts_with("/var/run/") { "ipc" }
    else if path.starts_with("/etc/") { "file" }
    else { "file" }
}

/// Dissect a payload with the existing protocol helpers.
pub fn protocol_of(payload: &[u8]) -> Option<String> {
    dynpcap::http_info(payload)
        .or_else(|| dynpcap::dns_info(payload))
        .or_else(|| dynpcap::tls_info(payload))
}

/// Sockaddr bytes -> "IP:port" (or a family name for unsupported families).
pub fn sockaddr_text(d: &[u8]) -> Option<String> {
    dynpcap::parse_sockaddr(d).map(|(_, ip, port)| dynpcap::endpoint(&ip, port))
}

/// Read a small, bounded snapshot of the machine the target is running on.
/// This is the "hardware" evidence chain: /proc and /sys are kernel-exported
/// views of the real CPU, memory, NICs and block devices, not guesses.
pub fn hardware_snapshot() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut push = |k: &str, v: String| { if !v.is_empty() { out.push((k.to_string(), v)); } };
    if let Ok(s) = fs::read_to_string("/proc/version") {
        push("kernel", s.trim().chars().take(160).collect());
    }
    if let Ok(s) = fs::read_to_string("/proc/cpuinfo") {
        for line in s.lines() {
            if line.starts_with("model name") || line.starts_with("Hardware") || line.starts_with("Processor") {
                if let Some(i) = line.find(':') {
                    push("cpu", line[i + 1..].trim().chars().take(120).collect());
                    break;
                }
            }
        }
        let n = s.lines().filter(|l| l.starts_with("processor")).count();
        if n > 0 { push("cpu count", n.to_string()); }
    }
    if let Ok(s) = fs::read_to_string("/proc/meminfo") {
        for line in s.lines() {
            if line.starts_with("MemTotal:") {
                push("memory", line[9..].trim().chars().take(60).collect());
                break;
            }
        }
    }
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        let mut v: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        if !v.is_empty() { push("network interfaces", v.join(", ").chars().take(160).collect()); }
    }
    if let Ok(rd) = fs::read_dir("/sys/class/block") {
        let mut v: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        if !v.is_empty() { push("block devices", v.join(", ").chars().take(160).collect()); }
    }
    out
}
