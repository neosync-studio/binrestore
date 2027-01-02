"""
binrestore.lift
===============
Instruction -> IR lifting. This is the layer that decides how readable the
output pseudo-code is.

The model is an approximate SSA (not formally verified):
    1. keep a symbol table of "register -> expression currently held"
    2. only memory writes produce statements -- register shuffling is
       compiler noise and disappears into the folded expressions
    3. cmp/test results are stored as a pending condition and assembled into
       the if/while predicate when the following jcc is lifted
    4. stack slots and parameter registers are recognised here; naming is
       left to the naming pass

This is a "looks right" decompiler: it does not claim to be line-for-line
identical to the original source, but the control-flow skeleton and the
arithmetic should be functionally equivalent to the binary.
"""

from __future__ import annotations

import time
from bisect import bisect_left
from dataclasses import dataclass, field, fields, is_dataclass, replace
from typing import Dict, List, Optional, Set, Tuple

from .abi import SYSV, WIN64, resolve, score
from .cfg import Block, CFG
from .disasm import (
    JCC_MNEMS, Disassembler, Insn, MemRef, Operand, canon_reg,
)
from .funcs import Function
from .ir import (
    AddrOf, Assign, AsmHint, Binary, Call, CallStmt, Cast, Comment, Const, Expr, Global,
    Goto, If, Load, Return, Select, Stmt, StructField, StructMake, Switch, Unary, Var,
    While, For, walk_expr,
)
from .loader import Image
from .naming import c_ident
from .progress import heartbeat
from .switches import JumpTable, parent as switch_parent


JCC_COND = {
    "je": ("==", True), "jz": ("==", True),
    "jne": ("!=", True), "jnz": ("!=", True),
    "jg": (">", True), "jnle": (">", True),
    "jge": (">=", True), "jnl": (">=", True),
    "jl": ("<", True), "jnge": ("<", True),
    "jle": ("<=", True), "jng": ("<=", True),
    "ja": (">", False), "jnbe": (">", False),
    "jae": (">=", False), "jnb": (">=", False), "jnc": (">=", False),
    "jb": ("<", False), "jnae": ("<", False), "jc": ("<", False),
    "jbe": ("<=", False), "jna": ("<=", False),
    "js": ("<", True), "jns": (">=", True),
    "jo": (None, True), "jno": (None, True),
    "jp": (None, True), "jnp": (None, True),
}

CMP_MNEMS = {"cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd"}

NOT_WRITE_MNEMS = {"cmp", "test", "push", "pop", "jmp", "call", "nop", "ret"}

COMPARE_OPS = {"==", "!=", "<", ">", "<=", ">="}

MAX_STACK_PARAM_SLOTS = 32

HELPER_ARGC = {
    "__divti3": 4, "__udivti3": 4, "__modti3": 4, "__umodti3": 4,
    "__divmodti4": 5, "__udivmodti4": 5,
    "__multi3": 4, "__ashlti3": 3, "__ashrti3": 3, "__lshrti3": 3,
    "__divdi3": 2, "__udivdi3": 2, "__moddi3": 2, "__umoddi3": 2,
    "__popcountdi2": 1, "__popcountsi2": 1, "__popcountti2": 2,
    "__clzdi2": 1, "__clzsi2": 1, "__clzti2": 2,
    "__ctzdi2": 1, "__ctzsi2": 1, "__ctzti2": 2,
    "__ffsdi2": 1, "__ffssi2": 1, "__paritydi2": 1,
    "__paritysi2": 1, "__parityti2": 2,
}

HELPER_RET128 = frozenset({
    "__divti3", "__udivti3", "__modti3", "__umodti3",
    "__divmodti4", "__udivmodti4", "__multi3",
    "__ashlti3", "__ashrti3", "__lshrti3",
    "__atomic_load_16", "__atomic_exchange_16",
})

# libgcc helpers that return long double _Complex in ST(0)/ST(1).
LDC_RET_HELPERS = frozenset({
    "__mulxc3", "__divxc3", "__addxc3", "__subxc3", "__negxc3",
    "__conjxc3",
})

# Common C math library signatures: (SSE argument widths, return width).
# GCC emits direct calls (sometimes tail jumps) to these symbols at -Os and
# above, often leaving the incoming argument register untouched.  The
# imported symbol name is the only reliable arity/type source then.
_LIBC_MATH_1D = (
    "sqrt", "sin", "cos", "tan", "asin", "acos", "atan", "sinh", "cosh",
    "tanh", "asinh", "acosh", "atanh", "exp", "exp2", "expm1", "exp10",
    "log", "log2", "log10", "log1p", "logb", "floor", "ceil", "trunc",
    "round", "rint", "nearbyint", "cbrt", "fabs", "erf", "erfc", "lgamma",
    "tgamma", "gamma", "j0", "j1", "y0", "y1", "significand",
)
_LIBC_MATH_1F = tuple(n + "f" for n in _LIBC_MATH_1D)
_LIBC_MATH_2D = (
    "pow", "atan2", "fmod", "fdim", "hypot", "copysign", "fmin", "fmax",
    "remainder", "nextafter", "drem", "scalb",
)
_LIBC_MATH_2F = tuple(n + "f" for n in _LIBC_MATH_2D)
_LIBC_MATH_3D = ("fma",)
_LIBC_MATH_3F = tuple(n + "f" for n in _LIBC_MATH_3D)
LIBC_FP_SIGS = {}
for _n in _LIBC_MATH_1D:
    LIBC_FP_SIGS[_n] = (0, (64,), (("F", 0),), 64)
for _n in _LIBC_MATH_1F:
    LIBC_FP_SIGS[_n] = (0, (32,), (("F", 0),), 32)
for _n in _LIBC_MATH_2D:
    LIBC_FP_SIGS[_n] = (0, (64, 64), (("F", 0), ("F", 1)), 64)
for _n in _LIBC_MATH_2F:
    LIBC_FP_SIGS[_n] = (0, (32, 32), (("F", 0), ("F", 1)), 32)
for _n in _LIBC_MATH_3D:
    LIBC_FP_SIGS[_n] = (0, (64, 64, 64), (("F", 0), ("F", 1), ("F", 2)), 64)
for _n in _LIBC_MATH_3F:
    LIBC_FP_SIGS[_n] = (0, (32, 32, 32), (("F", 0), ("F", 1), ("F", 2)), 32)

# Integer-argument libc entry points.  Without these, an uncompiled wrapper
# at -O1 and above has no signature source at all and is emitted as a
# zero-argument function; the generic fallback also forwards stale argument
# registers as trailing call arguments.

_LIBC_C_0 = (
    "__ctype_b_loc", "__ctype_get_mb_cur_max", "__ctype_tolower_loc",
    "__ctype_toupper_loc", "__errno_location", "__h_errno_location",
    "__libc_current_sigrtmax", "__libc_current_sigrtmin", "__stack_chk_fail",
    "__stack_chk_fail_local", "abort", "clearenv",
    "clock", "drand48", "endhostent", "endnetent", "endnetgrent",
    "endprotoent", "endrpcent", "endservent", "endusershell", "fork",
    "get_avphys_pages", "get_nprocs", "get_nprocs_conf", "get_phys_pages",
    "getchar", "getchar_unlocked", "getdtablesize", "getegid", "geteuid",
    "getgid", "gethostid", "getlogin", "getpagesize", "getpgrp", "getpid",
    "getppid", "getuid", "getusershell", "getwchar", "localeconv", "lrand48",
    "mrand48", "munlockall", "pause", "pthread_self", "pthread_testcancel",
    "rand", "random", "sched_getcpu", "sched_yield", "setpgrp", "setsid",
    "setusershell", "siggetmask", "sync", "tmpfile", "ttyslot", "tzset",
    "vfork", "vhangup",
)

_LIBC_C_1 = (
    "_Exit", "_IO_getc", "_IO_puts", "__fpurge", "__freading", "__fwriting",
    "__getpgid", "__pthread_register_cancel", "__pthread_unregister_cancel",
    "__pthread_unwind_next", "__sched_cpualloc", "__sched_cpufree", "__uflow",
    "__underflow", "_exit", "_setjmp", "a64l", "abs", "acct", "alarm",
    "alloca", "asctime", "at_quick_exit", "atexit", "atoi", "atol", "atoll",
    "basename", "brk", "btowc", "canonicalize_file_name", "cfgetispeed",
    "cfgetospeed", "cfmakeraw", "chdir", "chroot", "clearerr",
    "clearerr_unlocked", "close", "closedir", "closefrom", "ctermid", "ctime",
    "dirfd", "dirname", "dlclose", "dup", "duplocale", "dysize", "endmntent",
    "epoll_create", "epoll_create1", "exit", "fchdir", "fclose", "fdatasync",
    "fdopendir", "feof", "feof_unlocked", "ferror", "ferror_unlocked",
    "fflush", "fflush_unlocked", "ffs", "ffsl", "ffsll", "fgetc",
    "fgetc_unlocked", "fgetwc", "fileno", "fileno_unlocked", "flockfile",
    "free", "freeaddrinfo", "freeifaddrs", "freelocale", "fsync", "ftell",
    "ftello", "ftrylockfile", "funlockfile", "gai_strerror", "getauxval",
    "getc", "getc_unlocked", "getcontext", "getdate", "getenv", "getgrgid",
    "getgrnam", "gethostbyname", "getifaddrs", "getmntent", "getnetbyname",
    "getpass", "getpgid", "getprotobyname", "getprotobynumber", "getpwnam",
    "getpwuid", "gets", "getsid", "getw", "getwc", "getwd", "globfree",
    "gmtime", "grantpt", "gsignal", "herror", "hstrerror", "htonl", "htons",
    "iconv_close", "if_nametoindex", "imaxabs", "inet_addr", "inotify_init1",
    "isalnum", "isalpha", "isatty", "isblank", "iscntrl", "isdigit",
    "isgraph", "islower", "isprint", "ispunct", "isspace", "isupper",
    "isxdigit", "jrand48", "l64a", "labs", "lcong48", "llabs", "localtime",
    "malloc", "malloc_usable_size", "mbsinit", "mkdtemp", "mkstemp", "mktemp",
    "mktime", "mlockall", "nice", "nl_langinfo", "nrand48", "ntohl", "ntohs",
    "opendir", "pclose", "perror", "personality", "pipe", "posix_openpt",
    "pthread_attr_destroy", "pthread_attr_init", "pthread_barrier_destroy",
    "pthread_barrier_wait", "pthread_barrierattr_destroy",
    "pthread_barrierattr_init", "pthread_cancel", "pthread_cond_broadcast",
    "pthread_cond_destroy", "pthread_cond_signal", "pthread_condattr_destroy",
    "pthread_condattr_init", "pthread_detach", "pthread_exit",
    "pthread_getspecific", "pthread_key_delete", "pthread_mutex_consistent",
    "pthread_mutex_destroy", "pthread_mutex_lock", "pthread_mutex_trylock",
    "pthread_mutex_unlock", "pthread_mutexattr_destroy",
    "pthread_mutexattr_init", "pthread_rwlock_destroy",
    "pthread_rwlock_rdlock", "pthread_rwlock_tryrdlock",
    "pthread_rwlock_trywrlock", "pthread_rwlock_unlock",
    "pthread_rwlock_wrlock", "pthread_rwlockattr_destroy",
    "pthread_rwlockattr_init", "pthread_spin_destroy", "pthread_spin_lock",
    "pthread_spin_trylock", "pthread_spin_unlock", "ptsname", "putchar",
    "putchar_unlocked", "putenv", "puts", "putwchar", "pvalloc", "quick_exit",
    "raise", "rand_r", "readdir", "reboot", "regfree", "remove", "revoke",
    "rewind", "rewinddir", "rmdir", "rpmatch", "rresvport", "sbrk",
    "sched_get_priority_max", "sched_get_priority_min", "sched_getscheduler",
    "secure_getenv", "seed48", "sem_close", "sem_destroy", "sem_post",
    "sem_trywait", "sem_unlink", "sem_wait", "setcontext", "setegid",
    "seteuid", "setfsgid", "setfsuid", "setgid", "sethostent", "sethostid",
    "setlinebuf", "setlogin", "setnetent", "setnetgrent", "setprotoent",
    "setrpcent", "setservent", "setstate", "setuid", "shm_unlink", "shmdt",
    "sigblock", "sigemptyset", "sigfillset", "sigpending", "sigsetmask",
    "sigsuspend", "sleep", "sockatmark", "srand", "srand48", "srandom",
    "strdup", "strerror", "strerrordesc_np", "strerrorname_np", "strlen",
    "strsignal", "swapoff", "sysconf", "sysinfo", "system", "tcgetpgrp",
    "telldir", "textdomain", "time", "timegm", "timer_delete",
    "timer_getoverrun", "tmpnam", "tmpnam_r", "tolower", "toupper", "ttyname",
    "umask", "umount", "uname", "unlink", "unlockpt", "unsetenv", "unshare",
    "uselocale", "usleep", "valloc", "wait", "wcsdup", "wcslen", "wctob",
)

_LIBC_C_2 = (
    "_IO_putc", "__fsetlocking", "__overflow", "__sched_cpucount", "__stpcpy",
    "__sysv_signal", "access", "aligned_alloc", "asctime_r", "backtrace",
    "backtrace_symbols", "bindtextdomain", "bzero", "calloc", "cfsetispeed",
    "cfsetospeed", "chmod", "clock_getcpuclockid", "clock_getres",
    "clock_gettime", "clock_settime", "creat", "crypt", "ctime_r", "daemon",
    "difftime", "div", "dl_iterate_phdr", "dladdr", "dlopen", "dlsym", "dup2",
    "eventfd", "execv", "execvp", "explicit_bzero", "fchmod", "fdopen",
    "fgetpos", "flock", "fopen", "fopen64", "fpathconf", "fputc",
    "fputc_unlocked", "fputs", "fputs_unlocked", "fputwc", "fputws",
    "fsetpos", "fstat", "fstatfs", "fstatvfs", "ftruncate", "fwide", "getcpu",
    "getcwd", "getdomainname", "getentropy", "getgroups", "gethostbyname2",
    "gethostname", "getitimer", "getloadavg", "getlogin_r", "getnetbyaddr",
    "getpriority", "getrlimit", "getrusage", "getservbyname", "getservbyport",
    "gettimeofday", "gmtime_r", "hasmntopt", "iconv_open", "if_indextoname",
    "imaxdiv", "index", "initgroups", "inotify_rm_watch", "isfdtype", "kill",
    "killpg", "lchmod", "ldiv", "link", "listen", "lldiv", "localtime_r",
    "longjmp", "lstat", "mallopt", "mblen", "memalign", "memfrob", "mkdir",
    "mkfifo", "mkostemp", "mkstemps", "mlock", "msgget", "munlock", "munmap",
    "nanosleep", "nl_langinfo_l", "open_memstream", "open_wmemstream",
    "pathconf", "pipe2", "popen", "psiginfo", "psignal",
    "pthread_attr_getdetachstate", "pthread_attr_getguardsize",
    "pthread_attr_getinheritsched", "pthread_attr_getschedpolicy",
    "pthread_attr_getscope", "pthread_attr_getstackaddr",
    "pthread_attr_getstacksize", "pthread_attr_setdetachstate",
    "pthread_attr_setguardsize", "pthread_attr_setinheritsched",
    "pthread_attr_setschedpolicy", "pthread_attr_setscope",
    "pthread_attr_setstackaddr", "pthread_attr_setstacksize",
    "pthread_barrierattr_getpshared", "pthread_barrierattr_setpshared",
    "pthread_cond_init", "pthread_cond_wait", "pthread_condattr_getclock",
    "pthread_condattr_getpshared", "pthread_condattr_setclock",
    "pthread_condattr_setpshared", "pthread_equal", "pthread_getcpuclockid",
    "pthread_join", "pthread_key_create", "pthread_kill",
    "pthread_mutex_getprioceiling", "pthread_mutex_init",
    "pthread_mutexattr_getprioceiling", "pthread_mutexattr_getprotocol",
    "pthread_mutexattr_getpshared", "pthread_mutexattr_getrobust",
    "pthread_mutexattr_gettype", "pthread_mutexattr_setprioceiling",
    "pthread_mutexattr_setprotocol", "pthread_mutexattr_setpshared",
    "pthread_mutexattr_setrobust", "pthread_mutexattr_settype",
    "pthread_once", "pthread_rwlock_init", "pthread_rwlockattr_getkind_np",
    "pthread_rwlockattr_getpshared", "pthread_rwlockattr_setkind_np",
    "pthread_rwlockattr_setpshared", "pthread_setcancelstate",
    "pthread_setcanceltype", "pthread_setschedprio", "pthread_setspecific",
    "pthread_spin_init", "putc", "putc_unlocked", "putw", "putwc",
    "rawmemchr", "realloc", "realpath", "rename", "rindex", "rresvport_af",
    "sched_getparam", "sched_setparam", "seekdir", "sem_getvalue", "setbuf",
    "setdomainname", "setgroups", "sethostname", "setlocale", "setmntent",
    "setns", "setpgid", "setregid", "setreuid", "setrlimit", "shutdown",
    "sigaddset", "sigaltstack", "sigdelset", "siginterrupt", "sigismember",
    "siglongjmp", "signal", "sigwait", "sigwaitinfo", "ssignal", "stat",
    "statfs", "statvfs", "stpcpy", "strcasecmp", "strcasestr", "strcat",
    "strchr", "strchrnul", "strcmp", "strcoll", "strcpy", "strcspn",
    "strerror_l", "strndup", "strnlen", "strpbrk", "strrchr", "strsep",
    "strspn", "strstr", "strtok", "strverscmp", "swapcontext", "swapon",
    "symlink", "tcgetattr", "tcsetpgrp", "tempnam", "timerfd_create",
    "timerfd_gettime", "truncate", "twalk", "ualarm", "umount2", "ungetc",
    "ungetwc", "vprintf", "vwarn", "vwarnx", "vwprintf", "vwscanf", "wcpcpy",
    "wcscasecmp", "wcscat", "wcschr", "wcscmp", "wcscoll", "wcscpy",
    "wcscspn", "wcsnlen", "wcspbrk", "wcsrchr", "wcsspn", "wcsstr", "wcstod",
    "wcstold", "wctomb",
)

_LIBC_C_3 = (
    "__assert", "__mbrlen", "__memcmpeq", "__stpncpy", "__strtok_r", "accept",
    "backtrace_symbols_fd", "bcmp", "bcopy", "bind", "c16rtomb", "c32rtomb",
    "chown", "confstr", "connect", "dcgettext", "dlvsym", "dup3", "execve",
    "fchown", "fexecve", "fgets", "fgets_unlocked", "fgetws", "fmemopen",
    "fnmatch", "freopen", "freopen64", "fseek", "fseeko", "fseeko64", "ftw",
    "gethostbyaddr", "getline", "getnetgrent", "getopt", "getpeername",
    "getrandom", "getsockname", "getsubopt", "inet_pton", "initstate",
    "inotify_add_watch", "klogctl", "lchown", "lockf", "lseek", "madvise",
    "mbrlen", "mbstowcs", "mbtowc", "memchr", "memcmp", "memcpy", "memmove",
    "mempcpy", "memrchr", "memset", "mincore", "mkdirat", "mkfifoat", "mknod",
    "mprotect", "msgctl", "msync", "newlocale", "posix_fallocate",
    "posix_madvise", "posix_memalign", "pthread_attr_getstack",
    "pthread_attr_setstack", "pthread_barrier_init",
    "pthread_mutex_setprioceiling", "pthread_sigmask", "read", "readlink",
    "readv", "reallocarray", "recvmsg", "regcomp", "sched_getaffinity",
    "sched_setaffinity", "sched_setscheduler", "sem_init", "semget", "semop",
    "sendmsg", "setbuffer", "setenv", "setitimer", "setpriority", "shm_open",
    "shmat", "shmctl", "shmget", "sigaction", "signalfd", "sigprocmask",
    "sigqueue", "sigtimedwait", "socket", "stpncpy", "strcasecmp_l",
    "strcoll_l", "strerror_r", "strncasecmp", "strncat", "strncmp", "strncpy",
    "strptime", "strtod_l", "strtof_l", "strtoimax", "strtok_r", "strtol",
    "strtold_l", "strtoll", "strtoq", "strtoul", "strtoull", "strtoumax",
    "strtouq", "strxfrm", "symlinkat", "tcsetattr", "tdelete", "tfind",
    "tsearch", "ttyname_r", "unlinkat", "verr", "verrx", "vfwprintf",
    "vfwscanf", "vswscanf", "waitpid", "wcpncpy", "wcrtomb", "wcscasecmp_l",
    "wcscoll_l", "wcsncasecmp", "wcsncat", "wcsncmp", "wcsncpy", "wcstod_l",
    "wcstof_l", "wcstok", "wcstol", "wcstold_l", "wcstoll", "wcstombs",
    "wcstoul", "wcstoull", "wcsxfrm", "wmemchr", "wmemcmp", "wmemcpy",
    "wmemmove", "wmemset", "write", "writev",
)

_LIBC_C_4 = (
    "__assert_fail", "__assert_perror_fail", "accept4", "clock_nanosleep",
    "epoll_ctl", "epoll_wait", "faccessat", "fchmodat", "fread",
    "fread_unlocked", "fstatat", "fwrite", "fwrite_unlocked", "getaddrinfo",
    "getdelim", "getdirentries", "getgrouplist", "glob", "inet_ntop",
    "innetgr", "iruserok", "mbrtoc16", "mbrtoc32", "mbrtowc", "mbsrtowcs",
    "memccpy", "memmem", "mknodat", "mremap", "msgsnd", "nftw",
    "posix_fadvise", "pread", "preadv", "prlimit", "profil", "pthread_create",
    "ptrace", "pwrite", "pwritev", "qsort", "readlinkat", "recv", "renameat",
    "ruserok", "scandir", "send", "setvbuf", "socketpair", "strftime",
    "strncasecmp_l", "strxfrm_l", "timerfd_settime", "utimensat", "verror",
    "vswprintf", "wcsncasecmp_l", "wcsrtombs", "wcsxfrm_l",
)

_LIBC_C_5 = (
    "bsearch", "dcngettext", "epoll_pwait", "fchownat", "getnetgrent_r",
    "getopt_long", "getopt_long_only", "getpwuid_r", "getsockopt", "iconv",
    "iruserok_af", "lfind", "linkat", "lsearch", "mbsnrtowcs", "mount",
    "msgrcv", "qsort_r", "regexec", "ruserok_af", "select", "setsockopt",
    "wcsnrtombs",
)

_LIBC_C_6 = (
    "__vsnprintf_chk", "mmap", "process_vm_readv", "process_vm_writev",
    "pselect", "rcmd", "recvfrom", "rexec", "sendto", "verror_at_line",
)

_LIBC_C_7 = (
    "getnameinfo", "rcmd_af", "rexec_af",
)

for _arity, _names in (
    (0, _LIBC_C_0), (1, _LIBC_C_1), (2, _LIBC_C_2),
    (3, _LIBC_C_3), (4, _LIBC_C_4), (5, _LIBC_C_5),
    (6, _LIBC_C_6), (7, _LIBC_C_7),
):
    for _n in _names:
        LIBC_FP_SIGS.setdefault(_n, (_arity, (), (), 0))
LIBC_FP_SIGS["atof"] = (1, (), (), 64)
LIBC_FP_SIGS["strtod"] = (2, (), (), 64)
LIBC_FP_SIGS["strtof"] = (2, (), (), 32)
LIBC_FP_SIGS["drand48"] = (0, (), (), 64)
LIBC_FP_SIGS["erand48"] = (1, (), (), 64)
LIBC_FP_SIGS["nan"] = (1, (), (), 64)
LIBC_FP_SIGS["nanf"] = (1, (), (), 32)
LIBC_FP_SIGS["wcstod"] = (2, (), (), 64)
LIBC_FP_SIGS["wcstof"] = (2, (), (), 32)
LIBC_FP_SIGS["strtod_l"] = (3, (), (), 64)
LIBC_FP_SIGS["strtof_l"] = (3, (), (), 32)
LIBC_FP_SIGS["wcstod_l"] = (3, (), (), 64)
for _n in ("__mulsc3", "__divsc3"):
    LIBC_FP_SIGS[_n] = (4, (32, 32, 32, 32),
                        (("F", 0), ("F", 1), ("F", 2), ("F", 3)), 64)
LIBC_FP_SIGS["wcstof_l"] = (3, (), (), 32)
LIBC_FP_SIGS.setdefault("__longjmp_chk", (2, (), (), 0))
LIBC_FP_SIGS["finite"] = (0, (64,), (("F", 0),), 0)
LIBC_FP_SIGS["finitef"] = (0, (32,), (("F", 0),), 0)
LIBC_FP_SIGS["isinf"] = (0, (64,), (("F", 0),), 0)
LIBC_FP_SIGS["isinff"] = (0, (32,), (("F", 0),), 0)
LIBC_FP_SIGS["isnan"] = (0, (64,), (("F", 0),), 0)
LIBC_FP_SIGS["isnanf"] = (0, (32,), (("F", 0),), 0)
LIBC_FP_SIGS["signbit"] = (0, (64,), (("F", 0),), 0)
LIBC_FP_SIGS["signbitf"] = (0, (32,), (("F", 0),), 0)
LIBC_FP_SIGS["fpclassify"] = (0, (64,), (("F", 0),), 0)
LIBC_FP_SIGS["fpclassifyf"] = (0, (32,), (("F", 0),), 0)
LIBC_FP_SIGS["issignaling"] = (0, (64,), (("F", 0),), 0)
LIBC_FP_SIGS["issignalingf"] = (0, (32,), (("F", 0),), 0)
LIBC_FP_SIGS["iseqsig"] = (0, (64, 64), (("F", 0), ("F", 1)), 0)
LIBC_FP_SIGS["iseqsigf"] = (0, (32, 32), (("F", 0), ("F", 1)), 0)
# difftime takes two integer time_t values but returns a double in XMM0.
LIBC_FP_SIGS["difftime"] = (2, (), (), 64)

# Floating-point math entry points that return an integer value in RAX.
for _n in ("lround", "llround", "lrint", "llrint", "ilogb"):
    LIBC_FP_SIGS[_n] = (0, (64,), (("F", 0),), 0)
for _n in ("lroundf", "llroundf", "lrintf", "llrintf", "ilogbf"):
    LIBC_FP_SIGS[_n] = (0, (32,), (("F", 0),), 0)
LIBC_FP_SIGS["jn"] = (1, (64,), (("I", 0), ("F", 0)), 64)
LIBC_FP_SIGS["yn"] = (1, (64,), (("I", 0), ("F", 0)), 64)
LIBC_FP_SIGS["jnf"] = (1, (32,), (("I", 0), ("F", 0)), 32)
LIBC_FP_SIGS["ynf"] = (1, (32,), (("I", 0), ("F", 0)), 32)

# Math helpers mixing SSE and integer arguments.  Tuple layout matches
# _external_fp_sig: (leading integer arguments, SSE widths, call order,
# floating return width where 0 means an integer return in RAX).
LIBC_MIXED_FP_SIGS = {
    "ldexp": (1, (64,), (("F", 0), ("I", 0)), 64),
    "scalbn": (1, (64,), (("F", 0), ("I", 0)), 64),
    "scalbln": (1, (64,), (("F", 0), ("I", 0)), 64),
    "frexp": (1, (64,), (("F", 0), ("I", 0)), 64),
    "modf": (1, (64,), (("F", 0), ("I", 0)), 64),
    "remquo": (1, (64, 64), (("F", 0), ("F", 1), ("I", 0)), 64),
    "sincos": (2, (64,), (("F", 0), ("I", 0), ("I", 1)), 0),
    "ldexpf": (1, (32,), (("F", 0), ("I", 0)), 32),
    "scalbnf": (1, (32,), (("F", 0), ("I", 0)), 32),
    "scalblnf": (1, (32,), (("F", 0), ("I", 0)), 32),
    "frexpf": (1, (32,), (("F", 0), ("I", 0)), 32),
    "modff": (1, (32,), (("F", 0), ("I", 0)), 32),
    "remquof": (1, (32, 32), (("F", 0), ("F", 1), ("I", 0)), 32),
    "sincosf": (2, (32,), (("F", 0), ("I", 0), ("I", 1)), 0),
    "lgamma_r": (1, (64,), (("F", 0), ("I", 0)), 64),
    "lgammaf_r": (1, (32,), (("F", 0), ("I", 0)), 32),
    "ecvt": (3, (64,), (("F", 0), ("I", 0), ("I", 1), ("I", 2)), 0),
    "fcvt": (3, (64,), (("F", 0), ("I", 0), ("I", 1), ("I", 2)), 0),
    "gcvt": (2, (64,), (("F", 0), ("I", 0), ("I", 1)), 0),
    "ecvt_r": (5, (64,), (("F", 0), ("I", 0), ("I", 1), ("I", 2),
                          ("I", 3), ("I", 4)), 0),
    "fcvt_r": (5, (64,), (("F", 0), ("I", 0), ("I", 1), ("I", 2),
                          ("I", 3), ("I", 4)), 0),
}
LIBC_FP_SIGS.update(LIBC_MIXED_FP_SIGS)

# libatomic 16-byte entry points (SysV x86-64): integer-only arguments, the
# load/exchange pair returns 128 bits in RAX:RDX, compare_exchange returns int.
for _n, _arity in (
        ("__atomic_load_16", 2),
        ("__atomic_store_16", 4),
        ("__atomic_exchange_16", 4),
        ("__atomic_compare_exchange_16", 6)):
    LIBC_FP_SIGS[_n] = (_arity, (),
                        tuple(("I", _i) for _i in range(_arity)), 0)

# C99 complex libc entry points.  A complex double argument occupies two SSE
# slots; its result is returned in XMM0/XMM1 (the same br_sse2 aggregate ABI
# used for recovered internal functions).  A complex float argument is packed
# into the low 64 bits of one SSE register, represented as a raw 64-bit FP
# slot so its bit pattern survives the call unchanged.
_LIBC_COMPLEX_D_UNARY = (
    "cacos", "cacosh", "casin", "casinh", "catan", "catanh", "ccos",
    "ccosh", "cexp", "clog", "clog10", "conj", "cproj", "csin", "csinh",
    "csqrt", "ctan", "ctanh",
)
_LIBC_COMPLEX_F_UNARY = tuple(n + "f" for n in _LIBC_COMPLEX_D_UNARY)
for _n in _LIBC_COMPLEX_D_UNARY:
    LIBC_FP_SIGS[_n] = (0, (64, 64), (("F", 0), ("F", 1)), "sse2")
for _n in _LIBC_COMPLEX_F_UNARY:
    LIBC_FP_SIGS[_n] = (0, (64,), (("F", 0),), 64)
LIBC_FP_SIGS["cpow"] = (0, (64, 64, 64, 64),
                        (("F", 0), ("F", 1), ("F", 2), ("F", 3)), "sse2")
LIBC_FP_SIGS["cpowf"] = (0, (64, 64), (("F", 0), ("F", 1)), 64)
for _n in ("cabs", "carg", "creal", "cimag"):
    LIBC_FP_SIGS[_n] = (0, (64, 64), (("F", 0), ("F", 1)), 64)
for _n in ("cabsf", "cargf", "crealf", "cimagf"):
    LIBC_FP_SIGS[_n] = (0, (64,), (("F", 0),), 32)

# Fortified libc wrappers emitted by GCC with _FORTIFY_SOURCE.
for _n in ("__strcpy_chk", "__strcat_chk", "__stpcpy_chk"):
    LIBC_FP_SIGS.setdefault(_n, (3, (), (), 0))
for _n in ("__memcpy_chk", "__memmove_chk", "__memset_chk",
           "__strncpy_chk", "__strncat_chk", "__stpncpy_chk"):
    LIBC_FP_SIGS.setdefault(_n, (4, (), (), 0))
for _n in ("__open_2", "__open64_2"):
    LIBC_FP_SIGS.setdefault(_n, (2, (), (), 0))
for _n in ("__openat_2", "__openat64_2"):
    LIBC_FP_SIGS.setdefault(_n, (3, (), (), 0))
for _n, _arity in (
        ("__fgets_chk", 4), ("__fgets_unlocked_chk", 4),
        ("__getdelim", 4), ("__readlink_chk", 4),
        ("__readlinkat_chk", 5), ("__realpath_chk", 3),
        ("__getcwd_chk", 3), ("__gethostname_chk", 3),
        ("__confstr_chk", 4), ("__getgroups_chk", 3),
        ("__fread_chk", 5), ("__fread_unlocked_chk", 5),
        ("__poll_chk", 4), ("__pread_chk", 5), ("__pread64_chk", 5),
        ("__pwrite_chk", 5), ("__pwrite64_chk", 5),
        ("__recv_chk", 5), ("__recvfrom_chk", 7), ("__read_chk", 4),
        ("__mempcpy_chk", 4), ("__ttyname_r_chk", 3),
        ("__getlogin_r_chk", 3), ("__explicit_bzero_chk", 3)):
    LIBC_FP_SIGS.setdefault(_n, (_arity, (), (), 0))
for _n, _arity in (
        ("vfprintf", 3), ("vsprintf", 3), ("vsnprintf", 4),
        ("vdprintf", 3), ("vasprintf", 3), ("vscanf", 2),
        ("vfscanf", 3), ("vsscanf", 3), ("__vprintf_chk", 3),
        ("__vfprintf_chk", 4), ("__vdprintf_chk", 4),
        ("__vsprintf_chk", 5), ("__vasprintf_chk", 4)):
    LIBC_FP_SIGS.setdefault(_n, (_arity, (), (), 0))

# Variadic libc entry points: value is the number of fixed integer argument
# registers.  Extra integer/SSE registers are forwarded only when they carry
# explicit call arguments; AL/EAX supplies the SysV vector-argument count.
LIBC_VARARGS_SIGS = {
    "printf": 1,
    "fprintf": 2, "dprintf": 2, "sprintf": 2, "asprintf": 2, "syslog": 2,
    "snprintf": 3,
    "__printf_chk": 2, "__asprintf_chk": 3, "__fprintf_chk": 3,
    "__syslog_chk": 3,
    "__dprintf_chk": 3, "__sprintf_chk": 4, "__snprintf_chk": 5,
    "scanf": 1, "fscanf": 2, "sscanf": 2,
    "__isoc99_scanf": 1, "__isoc99_fscanf": 2, "__isoc99_sscanf": 2,
    "open": 2, "open64": 2, "openat": 3, "openat64": 3,
    "fcntl": 2, "ioctl": 2,
    "err": 2, "errx": 2, "warn": 1, "warnx": 1,
    "error": 3, "error_at_line": 6, "syscall": 1,
    "execl": 2, "execlp": 2, "execle": 2,
    "wprintf": 1, "fwprintf": 2, "swprintf": 3,
    "wscanf": 1, "fwscanf": 2, "swscanf": 2,
}

# Variadic libc entry points whose optional integer argument is commonly
# forwarded untouched by a wrapper.  In a pure thunk RDI/RSI/RDX still hold
# the incoming arguments at -O1 and above, so RDX is a real third parameter
# even though no instruction inside the wrapper mentions it.
LIBC_VARARGS_OPTIONAL_INT = {
    "open": 3, "open64": 3, "openat": 4, "openat64": 4,
    "fcntl": 3, "ioctl": 3, "syscall": 6,
}

# Long double math entry points: arguments are passed on the stack as
# 16-byte slots and the result comes back in x87 ST0.  Keeping this separate
# from LIBC_FP_SIGS avoids pretending the argument or return lives in XMM/RAX.
LIBC_LD_SIGS = {}
for _n in _LIBC_MATH_1D:
    LIBC_LD_SIGS[_n + "l"] = ("L",)
for _n in _LIBC_MATH_2D:
    LIBC_LD_SIGS[_n + "l"] = ("L", "L")
for _n in _LIBC_MATH_3D:
    LIBC_LD_SIGS[_n + "l"] = ("L", "L", "L")
LIBC_LD_SIGS["nexttowardl"] = ("L", "L")

# Mixed long-double and integer/SSE entry points.  Categories follow source
# order and describe the ABI classes passed to the callee.  The first map
# returns long double in ST0; the second returns an integer/pointer in RAX.
LIBC_LD_MIXED_SIGS = {
    "frexpl": (("L", "I"), "L"),
    "ldexpl": (("L", "I"), "L"),
    "modfl": (("L", "I"), "L"),
    "scalbnl": (("L", "I"), "L"),
    "scalblnl": (("L", "I"), "L"),
    "lgammal_r": (("L", "I"), "L"),
    "jnl": (("I", "L"), "L"),
    "ynl": (("I", "L"), "L"),
    "remquol": (("L", "L", "I"), "L"),
    "nexttoward": (("F64", "L"), 64),
    "nexttowardf": (("F32", "L"), 32),
}
LIBC_LD_IN_SIGS = {
    "signbitl": ("L",),
    "fpclassifyl": ("L",),
    "issignalingl": ("L",),
    "iseqsigl": ("L", "L"),
    "finitel": ("L",),
    "isinfl": ("L",),
    "isnanl": ("L",),
    "ilogbl": ("L",),
    "lrintl": ("L",),
    "llrintl": ("L",),
    "lroundl": ("L",),
    "llroundl": ("L",),
    "qecvt": ("L", "I", "I", "I"),
    "qfcvt": ("L", "I", "I", "I"),
    "qgcvt": ("L", "I", "I"),
    "qecvt_r": ("L", "I", "I", "I", "I", "I"),
    "qfcvt_r": ("L", "I", "I", "I", "I", "I"),
}

# libc entry points that take ordinary register arguments and return a
# long double in x87 ST0.  Values use the same tuple layout as the FP
# signatures: (integer argument count, SSE widths, call order).
LIBC_LD_INT_SIGS = {
    "strtold": (2, (), ()),
    "wcstold": (2, (), ()),
    "strtold_l": (3, (), ()),
    "wcstold_l": (3, (), ()),
    "nanl": (1, (), ()),
}

PREFIX_MNEMS = {"lock", "bnd", "rep", "repe", "repne", "xacquire", "xrelease", "notrack"}

NORETURN_CALLS = {"br_fastfail", "ExitProcess", "TerminateProcess", "abort", "__stack_chk_fail"}

STRING_MNEMS = {
    "movsb": 8, "movsw": 16, "movsd": 32, "movsq": 64,
    "stosb": 8, "stosw": 16, "stosd": 32, "stosq": 64,
    "lodsb": 8, "lodsw": 16, "lodsd": 32, "lodsq": 64,
    "scasb": 8, "scasw": 16, "scasd": 32, "scasq": 64,
    "cmpsb": 8, "cmpsw": 16, "cmpsd": 32, "cmpsq": 64,
}

FLAG_WRITE_MNEMS = {
    "add", "sub", "adc", "sbb", "and", "or", "xor", "inc", "dec", "neg",
    "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr",
    "shld", "shrd",
    "imul", "mul", "div", "idiv", "bt", "bts", "btr", "btc", "xadd",
}

ZF_MNEMS = {
    "add", "sub", "and", "or", "xor", "inc", "dec", "neg",
    "shl", "sal", "shr", "sar",
    "shld", "shrd",
}

STACK_MNEMS = {"push", "pop", "leave", "enter", "endbr64", "endbr32", "nop", "cld", "std"}

FALLTHROUGH_TERMS = ("jcc", "fall")

IGNORE_MNEMS = {"int3", "pause", "lfence", "sfence", "mfence",
                "wait", "fwait",
                "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta",
                "prefetchw", "prefetchwt1", "vzeroupper", "vzeroall"}

X87_MNEMS = {
    "fld", "fild", "fst", "fstp", "fist", "fistp", "fisttp", "fxch",
    "fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp",
    "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp",
    "fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr",
    "fcom", "fcomp", "fcomi", "fcomip", "fcompi", "fucom", "fucomp", "fucomi",
    "fucomip", "fucompi",
    "fabs", "fchs", "fsqrt", "fxam", "fld1", "fldz", "fldpi",
    "fcmovb", "fcmove", "fcmovbe", "fcmovu",
    "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
}

X87_FCMOV_CC = {
    "fcmovb": "jb", "fcmove": "je", "fcmovbe": "jbe", "fcmovu": "jp",
    "fcmovnb": "jae", "fcmovne": "jne", "fcmovnbe": "ja", "fcmovnu": "jnp",
}

X87_ARITH = {
    "fadd": ("+", False, False), "faddp": ("+", False, True),
    "fsub": ("-", False, False), "fsubp": ("-", False, True),
    "fsubr": ("-", True, False), "fsubrp": ("-", True, True),
    "fmul": ("*", False, False), "fmulp": ("*", False, True),
    "fdiv": ("/", False, False), "fdivp": ("/", False, True),
    "fdivr": ("/", True, False), "fdivrp": ("/", True, True),
    "fiadd": ("+", False, False), "fisub": ("-", False, False),
    "fisubr": ("-", True, False), "fimul": ("*", False, False),
    "fidiv": ("/", False, False), "fidivr": ("/", True, False),
}

X87_CMP = {"fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi"}
X87_CMP_POP = {"fcomip", "fcompi", "fucomip", "fucompi"}
X87_CMP_SW = {"fcom", "fcomp", "fucom", "fucomp"}
X87_CMP_SW_POP = {"fcomp", "fucomp"}

X87_MEM_READ = set(X87_ARITH) | X87_CMP | X87_CMP_SW | {
    "fld", "fild", "fldcw", "ficom", "ficomp", "fbld",
}
X87_MEM_WRITE = {
    "fst", "fstp", "fist", "fistp", "fisttp", "fbstp",
    "fnstcw", "fstcw", "fnstsw", "fstsw",
}

X87_WIDTH = 80

X87_PUSH_MNEMS = {"fld", "fild", "fld1", "fldz", "fldpi"}

X87_POP_MNEMS = {
    "fstp", "fistp", "fisttp", "faddp", "fsubp", "fsubrp", "fmulp", "fdivp", "fdivrp",
    "fcomp", "fucomp", "fcomip", "fcompi", "fucomip", "fucompi",
}


class UnmodeledInstruction(Exception):
    """Raised in strict mode on the first instruction the lifter cannot model."""

    def __init__(self, mnem: str, addr: int):
        self.mnem = mnem
        self.addr = addr
        super().__init__(f"Unmodeled instruction '{mnem}' encountered at 0x{addr:x}")


class UnsupportedStack(Exception):
    """Raised when a function changes RSP by a dynamic amount."""

    def __init__(self, addr: int):
        self.addr = addr
        super().__init__(f"dynamic stack allocation at 0x{addr:x} is not supported")


@dataclass
class LiftedBlock:
    block: Block
    stmts: List[Stmt] = field(default_factory=list)
    cond: Optional[Expr] = None
    cond_inverted: bool = False
    writes: Set[str] = field(default_factory=set)
    reads: Set[str] = field(default_factory=set)


@dataclass
class LiftedFunction:
    fn: Function
    cfg: CFG
    blocks: Dict[int, LiftedBlock]
    stackvars: Dict[str, Var]
    globals: Dict[int, Global]
    ret_expr: Optional[Expr] = None
    params_used: List[int] = field(default_factory=list)
    float_params: Dict[int, int] = field(default_factory=dict)
    vector_params: Dict[int, int] = field(default_factory=dict)
    ret_fp: Optional[int] = None
    unmodeled: List[Tuple[int, str, str]] = field(default_factory=list)
    abi_name: str = ""
    abi_debug: str = ""
    stack_param_widths: Dict[int, int] = field(default_factory=dict)
    stack_param_fp: Dict[int, int] = field(default_factory=dict)
    stack_note: str = ""
    frame_origin: int = 0
    frame_size: int = 0
    import_aliases: Dict[str, str] = field(default_factory=dict)
    imported_raw: Set[str] = field(default_factory=set)
    weak_imports: Set[str] = field(default_factory=set)
    struct_ret: str = ""
    ret_ldc: bool = False
    is_variadic: bool = False


def sar_mask(width: int) -> int:
    """Bits the hardware masks a shift count with: 5, or 6 for 64-bit operands."""
    return 0x3F if width == 64 else 0x1F


class Lifter:
    MAX_PROBE_DEPTH = 4
    MAX_RET_FP_DEPTH = 2

    def __init__(self, image: Image, dis: Disassembler, bits: int = 64,
                 strict: bool = False, abi: str = "auto",
                 deadline: Optional[float] = None, x87: bool = True,
                 probe_cache: Optional[dict] = None):
        """Bind the image and remember which calling convention to assume."""
        self.image = image
        self.dis = dis
        self.bits = bits
        self.strict = strict
        self.abi_choice = abi
        self.deadline = deadline
        self.x87_enabled = x87
        self._reloc_keys: Optional[List[int]] = None
        self.unmodeled: List[Tuple[int, str, str]] = []
        self._pending: List[Stmt] = []
        self.abi = resolve(abi, image.fmt) or WIN64
        self._probe_cache = probe_cache if probe_cache is not None else {}
        self._probe_cache_key = None
        self._sysv_sig_cache = {}
        self._sysv_stack_cache = {}
        self._sysv_variadic_cache = {}
        self._ret_ld_cache = {}
        self._ret_ldc_cache = {}
        self._ret_fp_cache = {}
        self._x87_ret_cache = {}
        self._target_sig_cache = {}
        self._ret128_cache = {}
        self._ret_struct_cache = {}
        self._ret_struct_active: Set[int] = set()
        self._i128_raw = False
        self._ret_rdx_map: Dict[int, Optional[Expr]] = {}
        self._ret_xmm0_map: Dict[int, Optional[Expr]] = {}
        self._ret_xmm1_map: Dict[int, Optional[Expr]] = {}
        self._ret_xmm0_written: Dict[int, bool] = {}
        self._ret_rax_map: Dict[int, Optional[Expr]] = {}
        self.struct_ret = ""
        self._reg_mention_fn = None
        self._reg_first_addr: Dict[str, int] = {}
        self._target_stack_cache = {}
        self._sysv_probe_active: Set[int] = set()
        self._sysv_stack_active: Set[int] = set()
        self._ret_ld_active: Set[int] = set()
        self._ret_ldc_active: Set[int] = set()

    def _bind_probe_caches(self) -> None:
        """Reuse target probes across passes and across functions of one image."""
        key = (getattr(self.abi, "name", str(self.abi)), bool(self.x87_enabled))
        if key == self._probe_cache_key:
            return
        bundle = self._probe_cache.get(key)
        if bundle is None:
            bundle = {
                "sysv": {},
                "sysv_stack": {},
                "sysv_variadic": {},
                "ret_ld": {},
                "ret_ldc": {},
                "ret_fp": {},
                "x87_ret": {},
                "target_sig": {},
                "target_stack": {},
                "ret128": {},
                "ret_struct": {},
            }
            bundle.setdefault("ret_struct", {})
            self._probe_cache[key] = bundle
        self._probe_cache_key = key
        self._sysv_sig_cache = bundle["sysv"]
        self._sysv_stack_cache = bundle["sysv_stack"]
        self._sysv_variadic_cache = bundle["sysv_variadic"]
        self._ret_ld_cache = bundle["ret_ld"]
        self._ret_ldc_cache = bundle["ret_ldc"]
        self._ret_fp_cache = bundle["ret_fp"]
        self._x87_ret_cache = bundle["x87_ret"]
        self._target_sig_cache = bundle["target_sig"]
        self._target_stack_cache = bundle["target_stack"]
        self._ret128_cache = bundle["ret128"]
        self._ret_struct_cache = bundle["ret_struct"]

    def lift_function(self, fn: Function, cfg: CFG) -> LiftedFunction:
        """Lift a whole function: find merge registers, then walk every block."""
        self.fn = fn
        heartbeat("lift", fn.name)
        fixed = resolve(self.abi_choice, self.image.fmt)
        self._abi_debug = ""
        self._import_aliases: Dict[str, str] = {}
        self._imported_raw: Set[str] = set()
        self._weak_imports: Set[str] = set()
        if fixed is not None:
            self.abi = fixed
            if self.abi_choice in ("win64", "sysv"):
                self._abi_debug = f"forced {fixed.name} (--abi)"
            else:
                self._abi_debug = f"container {self.image.fmt} -> {fixed.name}"
        else:
            self.abi = self._detect_abi()
        self._bind_probe_caches()
        self._cfg = cfg
        self._ret_ld_active = set()
        self._ret_ldc_active = set()
        self.ret_ldc = bool(self.x87_enabled and (
            (fn.name or "") in LDC_RET_HELPERS
            or self._probe_target_ret_ldc(fn.start)))
        self._ordered_cache = None
        self._frame_array_origin = 0
        self._frame_array_size = 0
        self._frame_base_obj: Optional[Var] = None
        self._dynamic_stack: Optional[int] = None
        self._rbp_frame = self._has_rbp_frame(cfg)
        self.is_variadic = self._detect_variadic_al(cfg)
        indexed, forigin, fsize = self._scan_frame_layout(
            cfg, force_indexed=self.is_variadic)
        if self._dynamic_stack is not None:
            raise UnsupportedStack(self._dynamic_stack)
        if indexed:
            self._frame_array_origin = forigin
            self._frame_array_size = fsize
            self._frame_base_obj = Var(key="frame:base", name="br_frame", width=64)
        self._arg_regs = list(self.abi.int_args)
        self._incoming_cache = None
        self._arg_slot = self._assign_arg_slots()
        self._last_arith = None
        self.stackvars: Dict[str, Var] = {}
        self.globals: Dict[int, Global] = {}
        self.regvars: Dict[str, Var] = {}
        self.materialize: Set[str] = set()
        self._fp_known: Dict[str, int] = {}
        self._stack_access: Dict[int, bool] = {}
        self._stack_arg_offsets: Set[int] = set()
        self._stack_arg_rel: Dict[int, int] = {}
        self._ld_stack_starts: Set[int] = set(
            getattr(self, "_pre_ld_stack_starts", ()))
        self._stack_alias_inits: List[Stmt] = []
        self._stack_sub_offsets: Set[int] = set()
        self._push_src: Dict[int, Optional[str]] = {}
        self._ret_ld_active: Set[int] = set()
        self._stack_param_widths: Dict[int, int] = {}
        self._stack_param_fp: Dict[int, int] = {}
        self._stack_fp: Dict[int, int] = {}
        self._fp_slot_keys: set = set()
        self._stack_note = ""
        self._win_stack_vals: Dict[str, Expr] = {}
        self._rsp_valid = True
        self._insn_pos = 0
        self._canary_addrs = set()
        self._canary_clobbered = set()
        canary_insns = []
        for blk in cfg.blocks.values():
            for i, ins in enumerate(blk.insns):
                if "fs:[0x28]" not in (ins.op_str or "").replace(" ", ""):
                    continue
                canary_insns.append(ins)
                self._canary_addrs.add(ins.addr)
                if i > 0:
                    self._add_canary_predecessor(blk.insns[i - 1])
        if canary_insns:
            ordered_insns = sorted(
                {ins.addr: ins for blk in cfg.blocks.values()
                 for ins in blk.insns}.values(),
                key=lambda x: x.addr)
            pos = {ins.addr: n for n, ins in enumerate(ordered_insns)}
            for ins in canary_insns:
                n = pos.get(ins.addr, 0)
                if n > 0:
                    prev = ordered_insns[n - 1]
                    if prev.end == ins.addr:
                        self._add_canary_predecessor(prev)
            all_insns = [ins for blk in cfg.blocks.values()
                         for ins in blk.insns]
            self._canary_addrs |= self._canary_set_from_insns(all_insns)

        self._i128_raw_evidence = self._i128_raw_scan(cfg)
        lifted = self._lift_passes(cfg)
        carried = self._loop_carried(cfg, lifted) | self._merge_regs(cfg, lifted)
        if carried:
            self.materialize = carried
            self.regvars = {}
            lifted = self._lift_passes(cfg)

        self._fix_vector_returns(lifted)
        self._fix_float_returns(lifted)
        self._fix_int128_returns(lifted)
        self._fix_struct_returns(lifted)
        if self.fp_ret_width in (32, 64):
            for lb in lifted.values():
                for s in lb.stmts:
                    if (isinstance(s, Return) and isinstance(s.value, Call)
                            and getattr(s.value, "fp_width", 0) == 0):
                        s.value.fp_width = self.fp_ret_width
        self._prune_dead_temps(lifted)
        if self.fp_ret_width is None and self._x87_return:
            self.fp_ret_width = X87_WIDTH
        ret_expr = self._last_return(lifted)
        self._dedup_calls(lifted)
        self._promote_cross_block_calls(lifted)
        self._finalize_stack_args()
        if getattr(self, "is_variadic", False):
            self._rewrite_variadic_overflow(lifted)
        self._shadow_stack_params_in_frame(lifted)
        if self._stack_alias_inits and lifted:
            first_block = cfg.id_map.get(cfg.entry_block)
            first_lifted = lifted.get(first_block.id) if first_block else None
            if first_lifted is not None:
                first_lifted.stmts[:0] = list(self._stack_alias_inits)
        self._trim_unused_trailing_params(lifted)
        return LiftedFunction(
            fn=fn, cfg=cfg, blocks=lifted, stackvars=self.stackvars,
            globals=self.globals, ret_expr=ret_expr,
            params_used=sorted(self.params_used),
            float_params=dict(self.float_params),
            vector_params=dict(self.vector_params),
            ret_fp=self.fp_ret_width,
            unmodeled=list(self.unmodeled),
            abi_name=self.abi.name,
            abi_debug=self._abi_debug,
            stack_param_widths=dict(self._stack_param_widths),
            stack_param_fp=dict(self._stack_param_fp),
            stack_note=self._stack_note,
            frame_origin=self._frame_array_origin,
            frame_size=self._frame_array_size,
            import_aliases=dict(self._import_aliases),
            imported_raw=set(self._imported_raw),
            weak_imports=set(self._weak_imports),
            struct_ret=getattr(self, "struct_ret", "") or "",
            ret_ldc=bool(getattr(self, "ret_ldc", False)),
            is_variadic=bool(getattr(self, "is_variadic", False)),
        )

    def _rewrite_variadic_overflow(self, lifted: Dict[int, LiftedBlock]) -> None:
        """Point incoming stack argument addresses at the real overflow area."""
        va = Var(key="va:overflow", name="br_va_overflow", width=64)

        def walk(obj):
            if isinstance(obj, AddrOf) and isinstance(obj.target, Var) \
                    and obj.target.is_param and obj.target.key.startswith("stk:"):
                key = obj.target.key
                off = None
                try:
                    off = int(key.split(":", 1)[1])
                except (IndexError, ValueError):
                    off = None
                rel = self._stack_arg_rel.get(off, 0) if off is not None else 0
                if rel:
                    return Binary("+", va, Const(rel, 64), 64)
                return va
            if isinstance(obj, list):
                for i, item in enumerate(obj):
                    new_item = walk(item)
                    if new_item is not item:
                        obj[i] = new_item
                return obj
            if is_dataclass(obj) and not isinstance(obj, type):
                for f in fields(obj):
                    if f.name in ("target", "fn"):
                        continue
                    try:
                        val = getattr(obj, f.name)
                    except AttributeError:
                        continue
                    if isinstance(val, (Expr, Stmt, list)):
                        new_val = walk(val)
                        if new_val is not val:
                            setattr(obj, f.name, new_val)
                return obj
            return obj

        for lb in lifted.values():
            walk(lb.stmts)

    @staticmethod
    def _replace_call_expr(expr: Optional[Expr], call: Call,
                           tmp: Var) -> Optional[Expr]:
        """Replace one Call node with a temporary, preserving node types."""
        if expr is None:
            return None
        if isinstance(expr, Call) and expr == call:
            return tmp
        if is_dataclass(expr):
            updates = {}
            for f in fields(expr):
                value = getattr(expr, f.name)
                new_value = Lifter._replace_call_expr(value, call, tmp)
                if new_value is not value:
                    updates[f.name] = new_value
            if updates:
                return replace(expr, **updates)
        elif isinstance(expr, list):
            changed = False
            out: List[Expr] = []
            for item in expr:
                new_item = Lifter._replace_call_expr(item, call, tmp)
                if new_item is not item:
                    changed = True
                out.append(new_item)
            if changed:
                return out
        return expr

    def _dedup_calls(self, lifted: Dict[int, LiftedBlock]) -> None:
        """
        Materialize a call result at the call site instead of dropping the
        standalone statement and leaving the expression in a later return.

        Keeping the Call expression in a register and deleting the statement
        looks equivalent for pure calls, but it moves the call past every
        intervening store. A caller like `s = sum(a); a[i] ^= 1; return s;`
        then reads the modified array instead of the original, so the result
        no longer matches the binary. Replacing later uses with a temporary
        preserves both the single execution and the original order.
        """
        for lb in lifted.values():
            stmts = lb.stmts
            i = 0
            while i < len(stmts):
                stmt = stmts[i]
                if not isinstance(stmt, CallStmt) or stmt.call is None:
                    i += 1
                    continue
                call = stmt.call

                def uses_call(e: Optional[Expr]) -> bool:
                    return any(isinstance(node, Call) and node == call
                               for node in walk_expr(e))

                used_after = False
                for later in stmts[i + 1:]:
                    if isinstance(later, Assign) and (
                            uses_call(later.src) or uses_call(later.dst)):
                        used_after = True
                        break
                    if isinstance(later, Return) and uses_call(later.value):
                        used_after = True
                        break
                    if isinstance(later, CallStmt) and uses_call(later.call):
                        used_after = True
                        break
                if not used_after and uses_call(lb.cond):
                    used_after = True
                if not used_after:
                    i += 1
                    continue

                tmp = self._new_temp_var(getattr(call, "width", 0) or 64)
                stmts[i] = Assign(dst=tmp, src=call)
                for j in range(i + 1, len(stmts)):
                    later = stmts[j]
                    if isinstance(later, Assign):
                        later.src = self._replace_call_expr(
                            later.src, call, tmp)
                        later.dst = self._replace_call_expr(
                            later.dst, call, tmp)
                    elif isinstance(later, Return):
                        later.value = self._replace_call_expr(
                            later.value, call, tmp)
                    elif isinstance(later, CallStmt):
                        later.call = self._replace_call_expr(
                            later.call, call, tmp)
                lb.cond = self._replace_call_expr(lb.cond, call, tmp)
                i += 1

    def _promote_cross_block_calls(self, lifted: Dict[int, LiftedBlock]) -> None:
        """
        call in one block, ret in another: keep the call where it happens
        and return its result through a register variable.
        """
        owners: Dict[int, int] = {}
        for lb in lifted.values():
            for s in lb.stmts:
                if isinstance(s, CallStmt):
                    owners[s.call.site] = lb.block.id

        for lb in lifted.values():
            for s in lb.stmts:
                if not isinstance(s, Return) or s.value is None:
                    continue
                calls = [c for c in walk_expr(s.value)
                         if isinstance(c, Call) and c.site in owners
                         and owners[c.site] != lb.block.id]
                for call in calls:
                    owner = owners.get(call.site)
                    if owner is None:
                        continue
                    var = self._reg_var("RAX")
                    s.value = self._replace_call_expr(s.value, call, var)
                    oblk = lifted[owner]
                    for j, t in enumerate(oblk.stmts):
                        if isinstance(t, CallStmt) and t.call.site == call.site:
                            oblk.stmts[j] = Assign(dst=var, src=t.call)
                            break

    def _alignment_push_addrs(self, addr: Optional[int] = None) -> Set[int]:
        """Addresses of push instructions undone by pop before returning.

        GCC -Os uses push/pop pairs only to align the stack around a call.
        The pushed value is discarded, so the push must not count as a read
        of an incoming argument register.  A push that passes a stack
        argument is cleaned with add rsp, not pop, and stays a real read.
        """
        if addr is None:
            addr = self.fn.start
        cache = getattr(self, "_align_push_cache", None)
        if cache is None:
            cache = {}
            self._align_push_cache = cache
        if addr in cache:
            return cache[addr]
        insns: List[Insn] = []
        if addr == self.fn.start:
            insns = list(self.fn.insns)
        else:
            va = addr
            for _ in range(512):
                ins = self.dis.decode_one(va)
                if ins is None:
                    break
                insns.append(ins)
                va = ins.end
                if (ins.mnem or "").lower() in ("ret", "retf", "iret", "iretq"):
                    break
        marked: Set[int] = set()
        pending: List[Tuple[int, int]] = []
        delta = 0
        for ins in insns:
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if m == "push":
                if ops and ops[0].kind == "reg":
                    pending.append((ins.addr, delta))
                delta -= 8
            elif m == "pop":
                delta += 8
                for rec in list(pending):
                    if rec[1] == delta:
                        marked.add(rec[0])
                        pending.remove(rec)
            elif m in ("sub", "add") and len(ops) == 2 \
                    and ops[0].kind == "reg" \
                    and canon_reg(ops[0].reg) == "RSP" \
                    and ops[1].kind == "imm":
                delta += -ops[1].imm if m == "sub" else ops[1].imm
            elif m == "leave":
                delta = 0
                pending.clear()
            elif m in ("ret", "retf", "iret", "iretq"):
                break
        cache[addr] = marked
        return marked

    _GPR_NAMES = frozenset({
        "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP",
        "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
    })

    @classmethod
    def _canary_marks_gpr(cls, ins: Insn) -> bool:
        """True when ins writes a GPR that may hold the stack guard copy."""
        if not ins.ops or ins.ops[0].kind != "reg" or not ins.ops[0].reg:
            return False
        reg = canon_reg(ins.ops[0].reg)
        if reg not in cls._GPR_NAMES:
            return False
        m = (ins.mnem or "").lower()
        if m in ("cmp", "test", "push", "pop", "call", "jmp", "ret",
                 "leave", "endbr64", "endbr32", "nop"):
            return False
        return True

    def _add_canary_predecessor(self, prev: Insn) -> None:
        """Mark the canary-save load feeding a fs:0x28 check."""
        if self._canary_marks_gpr(prev):
            self._canary_addrs.add(prev.addr)

    @classmethod
    def _canary_set_from_insns(cls, insns: List[Insn]) -> Set[int]:
        """Canary bookkeeping instructions inside an instruction sequence.

        Works on a target function during probing, where self._canary_addrs
        belongs to the function being lifted rather than the target.  Marks
        fs:0x28 accesses, the RAX load feeding a check, and the prologue
        xor eax,eax GCC emits after saving the guard.
        """
        out: Set[int] = set()
        ordered = sorted({ins.addr: ins for ins in insns}.values(),
                         key=lambda x: x.addr)
        for idx, ins in enumerate(ordered):
            if "fs:[0x28]" not in (ins.op_str or "").replace(" ", ""):
                continue
            out.add(ins.addr)
            if idx > 0:
                prev = ordered[idx - 1]
                if prev.end == ins.addr and cls._canary_marks_gpr(prev):
                    out.add(prev.addr)
        for idx, ins in enumerate(ordered):
            if "fs:[0x28]" not in (ins.op_str or "").replace(" ", ""):
                continue
            m = (ins.mnem or "").lower()
            if m not in ("mov", "movq", "movl"):
                continue
            ops = ins.ops
            if not ops or ops[0].kind != "reg" or not ops[0].reg:
                continue
            guard_reg = canon_reg(ops[0].reg)
            if guard_reg not in cls._GPR_NAMES:
                continue
            if idx + 2 >= len(ordered):
                continue
            st, xo = ordered[idx + 1], ordered[idx + 2]
            if st.addr != ins.end or xo.addr != st.end:
                continue
            if not st.ops or st.ops[0].kind != "mem":
                continue
            if not any(o.kind == "reg" and o.reg
                       and canon_reg(o.reg) == guard_reg
                       for o in st.ops[1:]):
                continue
            if (xo.mnem or "").lower() not in ("xor", "sub"):
                continue
            if len(xo.ops) == 2 and all(
                    o.kind == "reg" and o.reg
                    and canon_reg(o.reg) == guard_reg
                    for o in xo.ops):
                out.add(xo.addr)
        return out

    @staticmethod
    def _has_rbp_frame(cfg: CFG) -> bool:
        """True when rbp is used as a frame pointer, not a saved register.

        GCC emits two frame-pointer prologues: the classic push rbp/mov rbp,rsp
        pair and, for Win64 and some PIC builds, push rbp followed by a stack
        adjustment and lea rbp,[rsp+disp].  A plain lea rbp,[rsp+disp] can
        also compute an ordinary local pointer, so require that the address is
        subsequently dereferenced through rbp before rbp is overwritten.
        """
        saw_push_rbp = False
        lea_fp = False
        candidate = False
        insns = sorted((i for blk in cfg.blocks.values() for i in blk.insns),
                       key=lambda i: i.addr)
        for insn in insns:
            m = (insn.mnem or "").lower()
            ops = insn.ops
            if m == "push" and ops and ops[0].kind == "reg" \
                    and canon_reg(ops[0].reg) in ("RBP", "EBP"):
                saw_push_rbp = True
            if m in ("enter", "leave"):
                return True
            if m == "mov" and len(ops) >= 2:
                a, b = ops[0], ops[1]
                if a.kind == "reg" and canon_reg(a.reg) in ("RBP", "EBP") \
                        and b.kind == "reg" \
                        and canon_reg(b.reg) in ("RSP", "ESP"):
                    return True
            if m == "lea" and len(ops) >= 2:
                a, b = ops[0], ops[1]
                if a.kind == "reg" and canon_reg(a.reg) in ("RBP", "EBP") \
                        and b.kind == "mem" and b.mem is not None \
                        and b.mem.base in ("RSP", "ESP") and not b.mem.index:
                    lea_fp = True
                    candidate = True
                    # lea writes rbp itself; do not treat it as a clobber.
                    continue
            if candidate:
                for op in ops:
                    if op.kind == "mem" and op.mem is not None \
                            and canon_reg(op.mem.base) in ("RBP", "EBP"):
                        return True
            # A write to rbp/ebp that is not a frame setup ends the
            # candidate lifetime; a memory base can also be the destination.
            if ops and ops[0].kind == "reg" \
                    and canon_reg(ops[0].reg) in ("RBP", "EBP") \
                    and m not in ("cmp", "test", "bt"):
                candidate = False
        return lea_fp if not saw_push_rbp else False

    @staticmethod
    def _is_variadic_prologue(insns: List[Insn]) -> bool:
        """Detect GCC/Clang SysV variadic entry sequences.

        Besides the classic AL test that guards XMM saves, an integer-only
        variadic function at -O1/-O2 omits the XMM block entirely and only
        spills RSI..R9 into a contiguous register-save area before storing a
        small multiple of 8 (the va_list gp_offset) next to it.
        """
        rax_written = False
        saves: Dict[str, int] = {}
        imm_small = False
        int_saved = ("RSI", "RDX", "RCX", "R8", "R9")
        skip_dst = {"cmp", "test", "bt", "push", "pop", "jmp", "call",
                    "ucomisd", "ucomiss", "comisd", "comiss", "ret",
                    "retf", "iret", "iretq", "nop"}
        for ins in insns:
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if m == "test":
                for op in ops:
                    if op.kind == "reg" and op.reg \
                            and canon_reg(op.reg) == "RAX" \
                            and (op.width or 0) == 8 and not rax_written:
                        return True
            if m in ("call", "ret", "retf", "iret", "iretq"):
                break
            if m in ("mov", "movq") and len(ops) == 2:
                dst, src = ops
                if dst.kind == "mem" and dst.mem is not None \
                        and dst.mem.base in ("RSP", "ESP", "RBP", "EBP") \
                        and not dst.mem.index and src.kind == "reg" \
                        and src.reg:
                    r = canon_reg(src.reg)
                    if r in int_saved:
                        saves.setdefault(r, dst.mem.disp)
                if dst.kind == "mem" and dst.mem is not None \
                        and dst.mem.base in ("RSP", "ESP", "RBP", "EBP") \
                        and not dst.mem.index and src.kind == "imm":
                    imm = int(src.imm)
                    if 0 < imm <= 48 and imm % 8 == 0:
                        imm_small = True
            if ops and ops[0].kind == "reg" and ops[0].reg \
                    and m not in skip_dst \
                    and canon_reg(ops[0].reg) == "RAX":
                rax_written = True
        if imm_small and len(saves) >= 5:
            seq = [saves[r] for r in int_saved]
            if all(seq[i + 1] - seq[i] == 8 for i in range(4)):
                return True
        return False

    @classmethod
    def _detect_variadic_al(cls, cfg: CFG) -> bool:
        """True when the SysV entry saves variadic argument registers."""
        if not cfg.order:
            return False
        entry = cfg.blocks.get(cfg.order[0])
        insns = entry.insns if entry is not None else []
        return cls._is_variadic_prologue(insns)

    def _scan_stack_states(self, cfg: CFG) -> Dict[int, Tuple[Optional[int], int, bool]]:
        """Abstract stack-pointer/frame-pointer state at each block entry.

        Walking the blocks in cfg.order linearly lets an epilogue block reset
        rsp_rel before a later branch that is still inside the body; that
        shifted the frame origin and left negative br_frame indexes.  Merge
        predecessor states per CFG edge instead, and keep conflicting states
        explicitly unknown so the caller can refuse dynamic stack probes.
        """
        states: Dict[int, Tuple[Optional[int], int, bool]] = {}
        out_states: Dict[int, Tuple[Optional[int], int, bool]] = {}
        entry_ids = {b.id for b in cfg.blocks.values() if not b.pred}
        root = getattr(cfg, "entry_block", None)
        if root is not None:
            entry_ids.add(root if isinstance(root, int) else root.id)
        initial = (0, 0, False)

        def step_block(blk, state) -> Tuple[Optional[int], int, bool]:
            rsp, fp, uses = state
            for insn in blk.insns:
                m = (insn.mnem or "").lower()
                ops = insn.ops
                if m in ("push", "pop"):
                    op = ops[0] if ops else None
                    reg = (op.reg or "").upper() if (
                        op is not None and op.kind == "reg") else ""
                    if reg in ("RSP", "ESP"):
                        rsp = None
                    else:
                        frame_save = reg in ("RBP", "EBP") and self._rbp_frame
                        if not frame_save and rsp is not None:
                            rsp += (self.bits // 8 if m == "pop"
                                    else -(self.bits // 8))
                    continue
                if m == "leave":
                    rsp = 0
                    continue
                if m == "lea" and len(ops) == 2:
                    a, b = ops
                    if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                        if (b.kind == "mem" and b.mem
                                and b.mem.base in ("RSP", "ESP")
                                and not b.mem.index and rsp is not None):
                            rsp += b.mem.disp
                        else:
                            rsp = None
                        continue
                    if (a.kind == "reg" and a.reg in ("RBP", "EBP")
                            and b.kind == "mem" and b.mem
                            and b.mem.base in ("RSP", "ESP")
                            and not b.mem.index):
                        fp = (rsp if rsp is not None else 0) + b.mem.disp
                        uses = True
                        continue
                if m == "mov" and len(ops) == 2:
                    a, b = ops
                    if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                        if (b.kind == "reg" and b.reg in ("RBP", "EBP")
                                and uses):
                            rsp = fp
                        elif b.kind == "reg" and b.reg in ("RSP", "ESP"):
                            pass
                        else:
                            rsp = None
                        continue
                    if (a.kind == "reg" and a.reg in ("RBP", "EBP")
                            and b.kind == "reg" and b.reg in ("RSP", "ESP")):
                        if rsp is not None:
                            fp = rsp
                        uses = True
                        continue
                if m in ("sub", "add") and len(ops) == 2:
                    a, b = ops
                    if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                        if b.kind == "imm" and rsp is not None:
                            rsp += -b.imm if m == "sub" else b.imm
                        else:
                            rsp = None
                        continue
                if m in ("and", "or", "xor") and len(ops) == 2:
                    a = ops[0]
                    if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                        rsp = None
            return (rsp, fp, uses)

        changed = True
        rounds = 0
        while changed and rounds < max(4, len(cfg.blocks) * 4):
            changed = False
            rounds += 1
            for va in cfg.order:
                blk = cfg.blocks[va]
                if blk.id in entry_ids:
                    cur = initial
                else:
                    known = [out_states[p] for p in blk.pred
                             if p in out_states]
                    if not known:
                        continue
                    rsp_vals = [k[0] for k in known]
                    fp_vals = [k[1] for k in known]
                    use_vals = [k[2] for k in known]
                    cur = (
                        rsp_vals[0] if all(v == rsp_vals[0] for v in rsp_vals)
                        and rsp_vals[0] is not None else None,
                        fp_vals[0] if all(v == fp_vals[0] for v in fp_vals)
                        else 0,
                        use_vals[0] if all(v == use_vals[0] for v in use_vals)
                        else False,
                    )
                states[blk.id] = cur
                nxt = step_block(blk, cur)
                if out_states.get(blk.id) != nxt:
                    out_states[blk.id] = nxt
                    changed = True
        return states

    def _block_uses_rsp(self, blk) -> bool:
        """True when a block reads or writes the hardware stack pointer."""
        for insn in blk.insns:
            m = (insn.mnem or "").lower()
            if m in ("push", "pop", "leave", "call", "ret", "retf", "iret", "iretq"):
                return True
            for op in insn.ops:
                if op.kind == "reg" and (op.reg or "").upper() in ("RSP", "ESP"):
                    return True
                if (op.kind == "mem" and op.mem is not None
                        and op.mem.base in ("RSP", "ESP")):
                    return True
        return False

    def _scan_frame_layout(self, cfg: CFG,
                           force_indexed: bool = False) -> Tuple[bool, int, int]:
        """Find indexed stack accesses and size a byte-accurate local frame."""
        block_states = self._scan_stack_states(cfg)
        rsp_rel: Optional[int] = 0
        fp_off = 0
        uses_fp = False
        indexed = False
        min_off = 0
        max_off = 0
        frame_alloc = 0
        fp_pos_alloc = 0
        stack_regs: set = set()
        rsp_alias_regs: set = set()
        stack_reg_offs: Dict[str, int] = {}
        stack_slots: set = set()
        direct_ranges: List[Tuple[int, int]] = []
        copy_reg: Dict[str, int] = {}
        copy_stack: Dict[int, int] = {}
        reg_imm: Dict[str, int] = {}
        ld_copy_starts: set = set()

        def direct_stack_off(mem) -> Optional[int]:
            """Frame-relative offset when mem addresses the local frame directly."""
            if mem.base in ("RSP", "ESP") and rsp_rel is not None:
                return rsp_rel + mem.disp
            if mem.base in ("RBP", "EBP") and uses_fp:
                return mem.disp + fp_off
            return None

        def reg_is_stack(name: Optional[str]) -> bool:
            """True when a register may hold the address of something on the stack."""
            if not name:
                return False
            r = canon_reg(name)
            if r in stack_regs:
                return True
            if uses_fp and r in ("RBP", "EBP"):
                return True
            return r in ("RSP", "ESP") and rsp_rel is not None

        for va in cfg.order:
            blk = cfg.blocks[va]
            state = block_states.get(blk.id)
            if state is not None:
                rsp_rel, fp_off, uses_fp = state
                if rsp_rel is None and self._block_uses_rsp(blk):
                    if self._dynamic_stack is None or blk.start < self._dynamic_stack:
                        self._dynamic_stack = blk.start
            for insn in blk.insns:
                m = (insn.mnem or "").lower()
                ops = insn.ops
                if m in ("push", "pop"):
                    op = ops[0] if ops else None
                    reg = (op.reg or "").upper() if op is not None and op.kind == "reg" else ""
                    frame_save = reg in ("RBP", "EBP") and self._rbp_frame
                    if m == "pop" and not frame_save and rsp_rel is not None:
                        rsp_rel += self.bits // 8
                    if op is not None and op.kind == "mem" and op.mem is not None:
                        mem = op.mem
                        off = direct_stack_off(mem)
                        if off is not None:
                            if mem.index:
                                indexed = True
                            width = (op.width or 64) // 8
                            direct_ranges.append((off, max(width, 1)))
                            min_off = min(min_off, off)
                            max_off = max(max_off, off + width)
                        else:
                            alias_base = canon_reg(mem.base) if mem.base else ""
                            if not mem.index and alias_base in rsp_alias_regs \
                                    and alias_base in stack_reg_offs:
                                aoff = stack_reg_offs[alias_base] + mem.disp
                                awidth = max((op.width or 64) // 8, 1)
                                direct_ranges.append((aoff, awidth))
                                min_off = min(min_off, aoff)
                                max_off = max(max_off, aoff + awidth)
                            else:
                                base_ptr = reg_is_stack(mem.base)
                                index_ptr = reg_is_stack(mem.index)
                                if base_ptr and not mem.index:
                                    bcan = canon_reg(mem.base)
                                    if bcan in stack_reg_offs:
                                        aoff = stack_reg_offs[bcan] + mem.disp
                                        awidth = max((op.width or 64) // 8, 1)
                                        min_off = min(min_off, aoff)
                                        max_off = max(max_off, aoff + awidth)
                                    elif bcan not in ("RBP", "EBP", "RSP", "ESP") \
                                            and (mem.disp != 0 or mem.scale != 1):
                                        indexed = True
                                if base_ptr or index_ptr:
                                    if mem.index or mem.disp != 0 or mem.scale != 1:
                                        indexed = True
                    if m == "push" and not frame_save and rsp_rel is not None:
                        rsp_rel -= self.bits // 8
                    continue
                if m.startswith("rep") and "movs" in m:
                    src_off = stack_reg_offs.get("RSI")
                    dst_off = stack_reg_offs.get("RDI")
                    cnt = reg_imm.get("RCX")
                    esz = 4
                    if len(ops) > 1 and ops[1].kind == "mem" \
                            and ops[1].mem is not None and ops[1].mem.width:
                        esz = max(1, ops[1].mem.width // 8)
                    if cnt is not None and cnt > 0:
                        nbytes = cnt * esz
                        if dst_off is not None and src_off is not None:
                            for x in range(0, nbytes - 7, 8):
                                copy_stack[dst_off + x] = src_off + x
                            direct_ranges.append((dst_off, nbytes))
                            min_off = min(min_off, dst_off)
                            max_off = max(max_off, dst_off + nbytes)
                        elif dst_off is not None:
                            for x in range(0, nbytes - 7, 8):
                                copy_stack.pop(dst_off + x, None)
                if m in ("movdqa", "movdqu", "lddqu", "movntdqa", "movaps", "movapd",
                         "movups", "movupd") and len(ops) == 2:
                    dst, src = ops
                    if dst.kind == "reg" and dst.reg \
                            and canon_reg(dst.reg).startswith("XMM"):
                        dr = canon_reg(dst.reg)
                        if src.kind == "reg" and src.reg \
                                and canon_reg(src.reg).startswith("XMM"):
                            sr = canon_reg(src.reg)
                            if sr in copy_reg:
                                copy_reg[dr] = copy_reg[sr]
                            else:
                                copy_reg.pop(dr, None)
                        elif src.kind == "mem" and src.mem is not None \
                                and not src.mem.index:
                            so = direct_stack_off(src.mem)
                            if so is not None and so >= 8:
                                copy_reg[dr] = so
                            else:
                                copy_reg.pop(dr, None)
                        else:
                            copy_reg.pop(dr, None)
                    elif dst.kind == "mem" and dst.mem is not None \
                            and src.kind == "reg" and src.reg \
                            and canon_reg(src.reg).startswith("XMM"):
                        sr = canon_reg(src.reg)
                        do = direct_stack_off(dst.mem)
                        if do is not None and not dst.mem.index \
                                and sr in copy_reg:
                            copy_stack[do] = copy_reg[sr]
                        elif do is not None:
                            copy_stack.pop(do, None)
                elif m in ("fld", "fldt") and ops and ops[0].kind == "mem" \
                        and ops[0].mem is not None:
                    mo = direct_stack_off(ops[0].mem)
                    if mo is not None and mo in copy_stack:
                        src_off = copy_stack[mo]
                        if src_off >= 8 and (src_off - 8) % 8 == 0:
                            ld_copy_starts.add(src_off)
                elif ops and ops[0].kind == "reg" and ops[0].reg \
                        and canon_reg(ops[0].reg).startswith("XMM"):
                    copy_reg.pop(canon_reg(ops[0].reg), None)
                if m == "lea" and len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[0].reg in ("RBP", "EBP") and ops[1].kind == "mem" \
                        and ops[1].mem and ops[1].mem.base in ("RSP", "ESP") \
                        and not ops[1].mem.index:
                    fp_off = (rsp_rel or 0) + ops[1].mem.disp
                    uses_fp = True
                    stack_regs.discard(canon_reg(ops[0].reg))
                    continue
                if m == "lea" and len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[0].reg in ("RSP", "ESP") and ops[1].kind == "mem" \
                        and ops[1].mem and ops[1].mem.base in ("RSP", "ESP") \
                        and not ops[1].mem.index and rsp_rel is not None:
                    rsp_rel += ops[1].mem.disp
                    frame_alloc = max(frame_alloc, -rsp_rel)
                    min_off = min(min_off, rsp_rel)
                    stack_regs.discard(canon_reg(ops[0].reg))
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg" and ops[0].reg in ("RSP", "ESP") \
                        and ops[1].reg in ("RBP", "EBP") and uses_fp:
                    rsp_rel = fp_off
                    continue
                if m == "mov" and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg" and ops[0].reg == "RBP" \
                        and ops[1].reg == "RSP":
                    # Keep offset coordinates relative to the entry stack
                    # pointer, matching the lifter.  GCC can emit
                    # sub rsp, N before mov rbp, rsp (for example at -O2), so
                    # resetting rsp_rel here would disagree with every stack
                    # key produced later and shift br_frame out of bounds.
                    if rsp_rel is not None:
                        fp_off = rsp_rel
                    if rsp_rel is not None and rsp_rel < 0:
                        fp_pos_alloc = max(fp_pos_alloc, -rsp_rel)
                    uses_fp = True
                    continue
                if m == "leave":
                    rsp_rel = 0
                    continue
                if m in ("sub", "add") and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[0].reg == "RSP" and rsp_rel is not None:
                    if ops[1].kind != "imm":
                        self._dynamic_stack = insn.addr
                        continue
                    if m == "sub":
                        rsp_rel -= ops[1].imm
                        frame_alloc = max(frame_alloc, -rsp_rel)
                    else:
                        rsp_rel += ops[1].imm
                    continue

                # First inspect operands against the register state from before
                # this instruction writes its result.
                for op in ops:
                    if op.kind != "mem" or op.mem is None:
                        continue
                    mem = op.mem
                    off = direct_stack_off(mem)
                    if off is not None:
                        if mem.index:
                            indexed = True
                        width = (op.width or 64) // 8
                        if m != "lea":
                            direct_ranges.append((off, max(width, 1)))
                        min_off = min(min_off, off)
                        max_off = max(max_off, off + width)
                        continue
                    alias_base = canon_reg(mem.base) if mem.base else ""
                    if not mem.index and alias_base in rsp_alias_regs \
                            and alias_base in stack_reg_offs:
                        aoff = stack_reg_offs[alias_base] + mem.disp
                        awidth = max((op.width or 64) // 8, 1)
                        if m != "lea":
                            direct_ranges.append((aoff, awidth))
                        min_off = min(min_off, aoff)
                        max_off = max(max_off, aoff + awidth)
                        continue
                    base_ptr = reg_is_stack(mem.base)
                    index_ptr = reg_is_stack(mem.index)
                    if base_ptr and not mem.index:
                        bcan = canon_reg(mem.base)
                        if bcan in stack_reg_offs:
                            aoff = stack_reg_offs[bcan] + mem.disp
                            awidth = max((op.width or 64) // 8, 1)
                            min_off = min(min_off, aoff)
                            max_off = max(max_off, aoff + awidth)
                        elif bcan not in ("RBP", "EBP", "RSP", "ESP") \
                                and (mem.disp != 0 or mem.scale != 1):
                            indexed = True
                    if base_ptr or index_ptr:
                        if mem.index or mem.disp != 0 or mem.scale != 1:
                            indexed = True
                        elif (ops and op is ops[0]
                              and m not in ("cmp", "test", "push", "call",
                                            "jmp", "lea")):
                            indexed = True
                if m not in ("mov", "lea", "cmov", "push", "pop", "cmp", "test",
                             "nop", "ret", "retf", "call", "jmp", "ljmp", "leave") \
                        and not m.startswith(("j", "set", "nop")):
                    for op in ops:
                        if op.kind == "reg" and canon_reg(op.reg) in stack_regs:
                            indexed = True
                            break
                        if op.kind == "mem" and op.mem is not None:
                            if direct_stack_off(op.mem) is not None:
                                continue
                            bases = (canon_reg(op.mem.base) if op.mem.base else "",
                                     canon_reg(op.mem.index) if op.mem.index else "")
                            if (bases[0] in rsp_alias_regs
                                    and not op.mem.index):
                                continue
                            if bases[0] in stack_regs or bases[1] in stack_regs:
                                if op.mem.index or op.mem.disp != 0 or op.mem.scale != 1:
                                    indexed = True
                                    break

                # A stack address handed to a call or returned is an escape:
                # it has to live in the synthetic frame array, not a scalar.
                if m == "call":
                    copy_reg.clear()
                    call_args = {"RDI", "RSI", "RDX", "RCX", "R8", "R9"}
                    if (stack_regs & call_args) or any(
                            op.kind == "reg" and op.reg
                            and canon_reg(op.reg) in stack_regs
                            for op in ops):
                        indexed = True
                    for r in ("RAX", "RCX", "RDX", "RSI", "RDI",
                              "R8", "R9", "R10", "R11"):
                        stack_regs.discard(r)
                        rsp_alias_regs.discard(r)
                        stack_reg_offs.pop(r, None)
                if m.startswith("ret"):
                    if "RAX" in stack_regs:
                        indexed = True
                if m in ("cmp", "test"):
                    for op in ops:
                        if op.kind == "reg" and op.reg and canon_reg(op.reg) in stack_regs:
                            indexed = True
                            break

                # Advance stack-pointer provenance for data movement.
                if m == "lea" and len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "mem" and ops[1].mem is not None:
                    mem = ops[1].mem
                    dst_reg = canon_reg(ops[0].reg)
                    off = direct_stack_off(mem)
                    if off is not None and not mem.index:
                        stack_regs.add(dst_reg)
                        stack_reg_offs[dst_reg] = off
                        min_off = min(min_off, off)
                        max_off = max(max_off, off + 16)
                    elif off is not None or reg_is_stack(mem.base) or reg_is_stack(mem.index):
                        stack_regs.add(dst_reg)
                        aoff = off
                        if aoff is None and not mem.index and mem.base:
                            bcan = canon_reg(mem.base)
                            if bcan in stack_reg_offs:
                                aoff = stack_reg_offs[bcan] + mem.disp
                        if aoff is not None:
                            stack_reg_offs[dst_reg] = aoff
                            min_off = min(min_off, aoff)
                            max_off = max(max_off, aoff + 8)
                        else:
                            stack_reg_offs.pop(dst_reg, None)
                        indexed = True
                    else:
                        stack_regs.discard(dst_reg)
                        stack_reg_offs.pop(dst_reg, None)
                elif m in ("add", "sub") and len(ops) == 2 \
                        and ops[0].kind == "reg":
                    dst_reg = canon_reg(ops[0].reg)
                    if dst_reg not in ("RSP", "ESP"):
                        dst_stack = dst_reg in stack_regs
                        src_reg = (canon_reg(ops[1].reg)
                                   if ops[1].kind == "reg" and ops[1].reg
                                   else "")
                        src_stack = bool(src_reg) and reg_is_stack(src_reg)
                        if (dst_stack or src_stack) and ops[1].kind == "imm" \
                                and dst_stack and dst_reg in stack_reg_offs:
                            delta = ops[1].imm if m == "add" else -ops[1].imm
                            stack_reg_offs[dst_reg] += delta
                            aoff = stack_reg_offs[dst_reg]
                            min_off = min(min_off, aoff)
                            max_off = max(max_off, aoff + 8)
                        elif dst_stack or src_stack:
                            stack_regs.add(dst_reg)
                            stack_reg_offs.pop(dst_reg, None)
                            indexed = True
                        else:
                            stack_regs.discard(dst_reg)
                            stack_reg_offs.pop(dst_reg, None)
                elif m in ("shl", "shr", "sal", "sar", "rol", "ror") \
                        and len(ops) == 2 and ops[0].kind == "reg":
                    dst_reg = canon_reg(ops[0].reg)
                    if dst_reg in stack_regs:
                        stack_reg_offs.pop(dst_reg, None)
                        indexed = True
                elif m == "mov" and len(ops) == 2:
                    dst, src = ops[0], ops[1]
                    if dst.kind == "reg":
                        dst_reg = canon_reg(dst.reg)
                        if src.kind == "imm":
                            reg_imm[dst_reg] = src.imm
                        else:
                            reg_imm.pop(dst_reg, None)
                        if src.kind == "reg" and canon_reg(src.reg) in (
                                "RSP", "ESP"):
                            if dst_reg not in ("RSP", "ESP", "RBP", "EBP"):
                                rsp_alias_regs.add(dst_reg)
                        elif src.kind == "reg" and canon_reg(src.reg) in rsp_alias_regs:
                            if dst_reg not in ("RSP", "ESP", "RBP", "EBP"):
                                rsp_alias_regs.add(dst_reg)
                        else:
                            rsp_alias_regs.discard(dst_reg)
                        if src.kind == "reg" and reg_is_stack(src.reg):
                            stack_regs.add(dst_reg)
                            src_off = stack_reg_offs.get(canon_reg(src.reg))
                            if src_off is None and canon_reg(src.reg) in ("RSP", "ESP") \
                                    and rsp_rel is not None:
                                src_off = rsp_rel
                            if src_off is None and uses_fp \
                                    and canon_reg(src.reg) in ("RBP", "EBP"):
                                src_off = fp_off
                            if src_off is not None:
                                stack_reg_offs[dst_reg] = src_off
                                min_off = min(min_off, src_off)
                                max_off = max(max_off, src_off + 16)
                            else:
                                stack_reg_offs.pop(dst_reg, None)
                        elif src.kind == "mem" and src.mem is not None:
                            off = direct_stack_off(src.mem)
                            if off is not None and not src.mem.index and off in stack_slots:
                                stack_regs.add(dst_reg)
                                stack_reg_offs.pop(dst_reg, None)
                            else:
                                stack_regs.discard(dst_reg)
                                stack_reg_offs.pop(dst_reg, None)
                        else:
                            stack_regs.discard(dst_reg)
                            stack_reg_offs.pop(dst_reg, None)
                    elif dst.kind == "mem" and dst.mem is not None \
                            and src.kind == "reg" and reg_is_stack(src.reg):
                        off = direct_stack_off(dst.mem)
                        if off is not None and not dst.mem.index:
                            stack_slots.add(off)
                        else:
                            indexed = True
                elif m.startswith("cmov") and len(ops) == 2 and ops[0].kind == "reg":
                    dst_reg = canon_reg(ops[0].reg)
                    src_stack = False
                    if ops[1].kind == "reg":
                        src_stack = reg_is_stack(ops[1].reg)
                    elif ops[1].kind == "mem" and ops[1].mem is not None:
                        off = direct_stack_off(ops[1].mem)
                        src_stack = (off is not None and not ops[1].mem.index
                                     and off in stack_slots)
                    if src_stack or dst_reg in stack_regs:
                        stack_regs.add(dst_reg)
                        stack_reg_offs.pop(dst_reg, None)
                    else:
                        stack_reg_offs.pop(dst_reg, None)
        if not indexed:
            ranges = sorted(set(direct_ranges))
            for i, (a_off, a_w) in enumerate(ranges):
                for b_off, b_w in ranges[i + 1:]:
                    if b_off >= a_off + a_w:
                        break
                    if b_off != a_off:
                        if a_w == X87_WIDTH // 8 and b_off == a_off + 8:
                            continue
                        indexed = True
                        break
                if indexed:
                    break
        self._frame_uses_fp = uses_fp
        self._frame_fp_off = fp_off
        self._pre_ld_stack_starts = ld_copy_starts
        if force_indexed:
            indexed = True
        if not indexed:
            return False, 0, 0
        if indexed and uses_fp:
            min_off = min(min_off, -(max(frame_alloc, 0) + 128))
        origin = min(min_off, -max(frame_alloc, 0))
        if origin == 0:
            origin = -8
        size = max(-origin, max_off - origin, fp_pos_alloc - origin, 8)
        size = (size + 7) & ~7
        return True, origin, size

    def _is_frame_address(self, e: Optional[Expr]) -> bool:
        if e is None:
            return False
        for n in walk_expr(e):
            if isinstance(n, Var) and (n.key == "frame:base"
                                      or (n.key.startswith("stk:")
                                          and not n.is_param)):
                return True
        return False

    def _frame_ptr_expr(self, off: int) -> Expr:
        idx = off - self._frame_array_origin
        base = self._frame_base_obj
        if idx == 0:
            return base
        if idx > 0:
            return self._simplify(Binary("+", base, Const(idx, 64), 64))
        return self._simplify(Binary("-", base, Const(-idx, 64), 64))

    def _frame_address_expr(self, mem: MemRef) -> Expr:
        """Address of an indexed stack access inside the synthetic frame array."""
        if mem.base in ("RBP", "EBP"):
            off_const = mem.disp + self.fp_off
        else:
            off_const = (self.rsp_rel or 0) + mem.disp
        idx = self._read_reg(mem.index, 64)
        if mem.scale != 1:
            idx = self._simplify(Binary("*", idx, Const(mem.scale, 64), 64))
        rel = off_const - self._frame_array_origin
        offset = idx
        if rel > 0:
            offset = self._simplify(Binary("+", offset, Const(rel, 64), 64))
        elif rel < 0:
            offset = self._simplify(Binary("-", offset, Const(-rel, 64), 64))
        return self._simplify(Binary("+", self._frame_base_obj, offset, 64))

    def _rsp_block_states(self, cfg: CFG) -> Dict[int, Tuple[Optional[int], bool]]:
        """Abstract stack-pointer offset and validity at each block entry."""
        entry_ids = set(b.id for b in cfg.blocks.values() if not b.pred)
        root = getattr(cfg, "entry_block", None)
        if root is not None:
            entry_ids.add(root if isinstance(root, int) else root.id)
        in_states: Dict[int, Tuple[Optional[int], bool]] = {}
        out_states: Dict[int, Tuple[Optional[int], bool]] = {}
        changed = True
        rounds = 0
        while changed and rounds < max(4, len(cfg.blocks) * 4):
            changed = False
            rounds += 1
            for va in cfg.order:
                blk = cfg.blocks[va]
                if blk.id in entry_ids:
                    cur_val, cur_ok = 0, True
                else:
                    known = [out_states[p] for p in blk.pred
                             if p in out_states]
                    if not known:
                        continue
                    vals = [st[0] for st in known]
                    val = vals[0] if all(v == vals[0] for v in vals) else None
                    valid = (all(st[1] for st in known)
                             and all(v == vals[0] for v in vals)
                             and vals[0] is not None)
                    cur_val, cur_ok = val, valid
                in_states[blk.id] = (cur_val, cur_ok and cur_val is not None)
                for insn in blk.insns:
                    m = insn.mnem
                    ops = insn.ops
                    if m in ("push", "pop"):
                        op = ops[0] if ops else None
                        reg = (op.reg or "").upper() if (
                            op is not None and op.kind == "reg") else ""
                        frame_save = reg in ("RBP", "EBP") and self._rbp_frame
                        if reg in ("RSP", "ESP"):
                            cur_val, cur_ok = None, False
                        elif m == "push" and not frame_save:
                            if cur_val is not None:
                                cur_val -= self.bits // 8
                        elif m == "pop" and not frame_save:
                            if cur_val is not None:
                                cur_val += self.bits // 8
                        continue
                    if m == "leave":
                        cur_val = 0
                        continue
                    if m == "lea" and len(ops) == 2:
                        a, b = ops
                        if (a.kind == "reg" and a.reg in ("RSP", "ESP")):
                            if (b.kind == "mem" and b.mem
                                    and b.mem.base in ("RSP", "ESP")
                                    and not b.mem.index
                                    and cur_val is not None):
                                cur_val += b.mem.disp
                            else:
                                cur_val, cur_ok = None, False
                            continue
                    if m == "mov" and len(ops) == 2:
                        a, b = ops
                        if a.kind == "reg" and a.reg in ("RSP", "ESP") \
                                and b.kind == "reg" \
                                and b.reg in ("RBP", "EBP") \
                                and self._rbp_frame:
                            fp = getattr(self, "_frame_fp_off", None)
                            if fp is not None and cur_ok:
                                cur_val = fp
                            else:
                                cur_val, cur_ok = None, False
                            continue
                        if (a.kind == "reg" and a.reg in ("RSP", "ESP")
                                and not (b.kind == "reg"
                                         and b.reg in ("RSP", "ESP"))):
                            cur_val, cur_ok = None, False
                            continue
                    if m in ("sub", "add") and len(ops) == 2:
                        a, b = ops
                        if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                            if b.kind == "imm" and cur_val is not None:
                                cur_val += -b.imm if m == "sub" else b.imm
                            elif b.kind == "reg":
                                cur_val, cur_ok = None, False
                            continue
                    if m in ("and", "or", "xor") and len(ops) == 2:
                        a = ops[0]
                        if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                            cur_val, cur_ok = None, False
                state = (cur_val, cur_ok and cur_val is not None)
                old = out_states.get(blk.id)
                if old != state:
                    out_states[blk.id] = state
                    changed = True
        for va in cfg.order:
            bid = cfg.blocks[va].id
            in_states.setdefault(bid, (None, False))
        return in_states

    def _prescan_x87_stack_slots(self, cfg: CFG) -> None:
        """Mark stack slots touched by 80-bit x87 memory operands up front.

        A qword load of the low half of a long double can be lifted before the
        matching fld/fstp proves the slot is 80-bit. Marking the slot before
        lifting keeps the earlier load as a bit reinterpretation instead of a
        reference to a long double variable, which is not valid C in integer
        expressions.
        """
        if not self.x87_enabled or not cfg.order:
            return
        blocks = {blk.id: blk for blk in cfg.blocks.values()}
        entry = cfg.entry_block
        if entry is None:
            return
        work: List[Tuple[int, Optional[int], Optional[int]]] = [(entry, 0, None)]
        seen: set = set()
        slots: Set[int] = set()
        steps = 0
        while work and steps < 512:
            bid, rd, rb = work.pop()
            state = (bid, rd, rb)
            if state in seen:
                continue
            seen.add(state)
            steps += 1
            blk = blocks.get(bid)
            if blk is None:
                continue
            rd_cur, rb_cur = rd, rb
            for ins in blk.insns:
                m = (ins.mnem or "").lower()
                ops = ins.ops
                for op in ops:
                    if op.kind != "mem" or op.mem is None:
                        continue
                    if m not in X87_MEM_READ and m not in X87_MEM_WRITE:
                        continue
                    w = op.width or op.mem.width or 0
                    if w < 80:
                        continue
                    mem = op.mem
                    off = None
                    if mem.base in ("RBP", "EBP") and rb_cur is not None:
                        off = rb_cur + mem.disp
                    elif mem.base in ("RSP", "ESP") and rd_cur is not None:
                        off = rd_cur + mem.disp
                    if off is not None:
                        slots.add(off)
                if m == "push":
                    reg = canon_reg(ops[0].reg) if ops and ops[0].kind == "reg" else ""
                    frame_save = (reg in ("RBP", "EBP") and self._rbp_frame
                                  and not self._rbp_mutated)
                    if frame_save:
                        pass
                    elif reg in ("RSP", "ESP"):
                        rd_cur = None
                    elif rd_cur is not None:
                        rd_cur -= 8
                elif m == "pop":
                    reg = canon_reg(ops[0].reg) if ops and ops[0].kind == "reg" else ""
                    if reg in ("RSP", "ESP"):
                        rd_cur = None
                    elif reg in ("RBP", "EBP") and self._rbp_frame:
                        pass
                    elif rd_cur is not None:
                        rd_cur += 8
                elif m == "leave":
                    rd_cur, rb_cur = 0, None
                elif m == "lea" and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "mem" and ops[1].mem:
                    dst = canon_reg(ops[0].reg)
                    mem = ops[1].mem
                    if dst in ("RBP", "EBP") and mem.base in ("RSP", "ESP") \
                            and not mem.index:
                        rb_cur = None if rd_cur is None else rd_cur + mem.disp
                    elif dst in ("RSP", "ESP"):
                        if mem.base in ("RSP", "ESP") and not mem.index \
                                and rd_cur is not None:
                            rd_cur += mem.disp
                        else:
                            rd_cur = None
                elif m == "mov" and len(ops) == 2 and ops[0].kind == "reg":
                    dst = canon_reg(ops[0].reg)
                    if dst in ("RBP", "EBP") and ops[1].kind == "reg" \
                            and canon_reg(ops[1].reg) in ("RSP", "ESP"):
                        rb_cur = rd_cur
                    elif dst in ("RSP", "ESP"):
                        if ops[1].kind == "reg" \
                                and canon_reg(ops[1].reg) in ("RBP", "EBP"):
                            rd_cur = rb_cur
                        else:
                            rd_cur = None
                elif m in ("sub", "add") and len(ops) == 2 \
                        and ops[0].kind == "reg" \
                        and canon_reg(ops[0].reg) in ("RSP", "ESP"):
                    if ops[1].kind == "imm" and rd_cur is not None:
                        rd_cur += -ops[1].imm if m == "sub" else ops[1].imm
                    elif ops[1].kind == "reg":
                        rd_cur = None
                elif m in ("and", "or", "xor") and len(ops) == 2 \
                        and ops[0].kind == "reg" \
                        and canon_reg(ops[0].reg) in ("RSP", "ESP"):
                    rd_cur = None
            for succ in blk.succ:
                if succ in blocks:
                    work.append((succ, rd_cur, rb_cur))
        for off in slots:
            key = f"stk:{off}"
            var = self.stackvars.get(key)
            if var is None:
                var = Var(key=key, name=f"v_{abs(off):x}", width=X87_WIDTH)
                self.stackvars[key] = var
            else:
                var.width = max(var.width, X87_WIDTH)
            self._fp_slot_keys.add(key)

    def _pass(self, cfg: CFG) -> Dict[int, LiftedBlock]:
        """One pass over the blocks in address order, carrying flags and registers."""
        self.regs = {}
        self.unmodeled = []
        self.cmp = None
        self.cmp_width = None
        self.carry = None
        self.overflow = None
        self._cmp_kind: Optional[str] = None
        self.mul_flags = False
        self.nxt_cc = ""
        self.x87: List[Optional[Expr]] = []
        self._x87_comp: List[bool] = []
        self._x87_unknown: set = set()
        self._x87_pin_deliveries: Dict[int, List[List[bool]]] = {}
        self._pending_x87_candidate: Optional[Expr] = None
        self.x87_ok = True
        self.cmp_fp = False
        self._x87_failed_pins: set = set()
        self._x87_plan(cfg)
        self.df = False
        self.uses_fp = bool(getattr(self, "_frame_uses_fp", False))
        self._wb_seq = 0
        self._tmp_seq = 0
        self._ret_rdx_map = {}
        self._ret_xmm0_map = {}
        self._ret_xmm1_map = {}
        self._ret_xmm0_written = {}
        self._ret_rax_map = {}
        self.cdq_form = None
        self.rsp_rel = 0
        self._body_rsp_rel: Optional[int] = None
        self.frame_size = 0
        self.fp_off = getattr(self, "_frame_fp_off", 0)
        self._rbp_mutated = False
        rsp_in = self._rsp_block_states(cfg)
        self.params_used = set()
        self.float_params: Dict[int, int] = {}
        self.vector_params: Dict[int, int] = {}
        self._stack_access = {}
        self._stack_arg_offsets = set()
        self._stack_arg_slots: Dict[int, int] = {}
        self._stack_arg_rel: Dict[int, int] = {}
        self._ld_stack_starts: Set[int] = set(
            getattr(self, "_pre_ld_stack_starts", ()))
        self._stack_alias_inits = []
        self._stack_sub_offsets = set()
        self._stack_param_widths = {}
        self._stack_param_fp = {}
        self._stack_fp = {}
        self._fp_slot_keys = set()
        self._stack_note = ""
        self._stack_alias: Dict[str, int] = {}
        self._rsp_valid = True
        self._insn_pos = 0
        self._push_slots: Dict[int, Expr] = {}
        self._push_src: Dict[int, Optional[str]] = {}
        self._win_stack_vals = {}
        self._pair_exprs: Dict[int, Tuple[Var, Var]] = {}
        self._pair_var_src: Dict[str, Tuple[Var, Var]] = {}
        self._xmm_arg_active: Set[str] = set()
        self._call_ret_kind: Dict[int, Tuple[str, int]] = {}
        self._sysv_probe_active = set()
        self._sysv_stack_active = set()
        self._ret_ld_active = set()
        self._skip: Set[int] = set()
        self.x87_sw: Optional[Expr] = None
        self.stackvars = {}
        self.xmm_params: Dict[str, Var] = {}
        self._prescan_x87_stack_slots(cfg)
        self._ret128_tmp: Optional[Var] = None
        self.fp_ret_width: Optional[int] = None
        self._x87_return = False
        self._x87_write_at = -1
        self._write_at: Dict[str, int] = {}
        self._canary_clobbered = set()
        self._xmm0_width = 128
        self._xmm_reg_widths: Dict[str, int] = {}
        self._cur_addr = 0
        self._arg_written = set()
        self._in_prologue = True
        self._last_write: Dict[str, int] = self._scan_first_writes(cfg)
        self._seed_assigns: List[Stmt] = []
        self._xmm_seeded: Set[str] = set()
        incoming = self._incoming_arg_info()
        for reg in self.abi.float_args:
            if reg in self._fp_known:
                continue
            if reg not in incoming and self._first_xmm_read_pos(reg) is None:
                continue
            w = self._xmm_scalar_width(reg)
            if w in (32, 64, 128):
                self._fp_known[reg] = w
        for reg, w in self._fp_known.items():
            if reg.startswith("XMM"):
                self._xmm_reg_widths[canon_reg(reg)] = w
        arg_order = {r: i for i, r in enumerate(self._arg_regs)}
        fp_arg_regs = {r for r in self.abi.float_args if r in self._fp_known}
        for reg in sorted(self.materialize | fp_arg_regs,
                          key=lambda r: (arg_order.get(r, 99), r)):
            idx = self._xmm_arg_index(reg) if reg.startswith("XMM") else None
            if idx is not None and reg in self._fp_known:
                width = self._fp_known[reg]
                if width == 128:
                    self.params_used.add(idx)
                    param = Var(key=f"argf:{idx}", name=f"a{idx + 1}",
                                width=128, is_param=True)
                    self.vector_params[idx] = 128
                else:
                    param = self._float_param(idx, width)
                self.xmm_params[reg] = param
                self.regs[reg] = param
                if reg in self.materialize:
                    self._xmm_var(reg)
                continue
            if reg not in self.materialize:
                continue
            var = self._reg_var(reg)
            self.regs[reg] = var
            if reg in self._arg_regs and reg != "RAX" \
                    and (reg in incoming or self._reads_before_write(reg)):
                idx = self._arg_slot.get(reg)
                if idx is None or idx >= self.abi.capacity:
                    continue
                self.params_used.add(idx)
                self._seed_assigns.append(Assign(
                    dst=var, src=Var(key=f"arg:{idx}", name=f"a{idx + 1}",
                                     width=64, is_param=True)))
        if getattr(self, "is_variadic", False):
            # A variadic caller only sets AL when XMM argument registers are
            # live.  Saving them unconditionally is equivalent for valid calls
            # and avoids depending on the captured AL value after prologue.
            self.regs["RAX"] = Const(1, 64)
        if self.abi.name == "sysv":
            for reg, slot in self._arg_slot.items():
                if reg.startswith("XMM"):
                    width = self._fp_known.get(reg, 64)
                    if width == 128:
                        self.vector_params[slot] = 128
                        continue
                    self.float_params.setdefault(
                        slot, width if width in (32, 64) else 64)
        self._xmm_arg_active = set(self.xmm_params)

        lifted: Dict[int, LiftedBlock] = {}
        self._lifted_blocks = lifted
        flags_out: Dict[int, Tuple] = {}
        out_state: Dict[int, Dict[str, Expr]] = {}
        active_out: Dict[int, Set[str]] = {}
        entry_active = set(self._xmm_arg_active)
        x87_out: Dict[int, List[Optional[Expr]]] = {}
        x87_comp_out: Dict[int, List[bool]] = {}
        write_out: Dict[int, Dict[str, int]] = {}
        x87_write_out: Dict[int, int] = {}
        rsp_out: Dict[int, Optional[int]] = {}
        rsp_valid_out: Dict[int, bool] = {}
        push_out: Dict[int, Dict[int, Expr]] = {}
        win_out: Dict[int, Dict[str, Expr]] = {}
        self._block_by_id = cfg.id_map
        prev = None
        for va in cfg.order:
            blk = cfg.blocks[va]
            if len(blk.pred) == 1 and blk.pred[0] in push_out:
                self._push_slots = dict(push_out[blk.pred[0]])
            else:
                self._push_slots = {}
            if len(blk.pred) == 1 and blk.pred[0] in win_out:
                self._win_stack_vals = dict(win_out[blk.pred[0]])
            elif blk.pred:
                self._win_stack_vals = self._merge_win_stack_vals(blk, win_out)
            else:
                self._win_stack_vals = {}
            rsp_state = rsp_in.get(blk.id, (None, False))
            self.rsp_rel = rsp_state[0]
            self._rsp_valid = bool(rsp_state[1])
            if prev is not None:
                single = (blk.pred == [prev.id])
                fallthrough = (prev.end == blk.start
                               and prev.term in FALLTHROUGH_TERMS)
                if not single or not fallthrough:
                    self.x87_sw = None
                if not single:
                    keep = set(self._arg_regs) | set(self.materialize)
                    self.regs = {
                        r: v for r, v in self.regs.items()
                        if r in keep
                        and isinstance(v, (Const, Var, Global, Unary, Binary,
                                           Cast, Select, AddrOf))
                        and not isinstance(v, Call)
                    }
                    if not fallthrough:
                        agreed = self._flags_agreed(blk, flags_out)
                        self.cmp, self.carry, self.overflow, \
                            self.cmp_width, self.cmp_fp = agreed
                self._carry_state(blk, out_state, fallthrough)
                self._x87_carry(blk, x87_out, x87_comp_out, single)
            if not blk.pred:
                self._xmm_arg_active = set(entry_active)
            elif len(blk.pred) == 1:
                self._xmm_arg_active = set(active_out.get(blk.pred[0], ()))
            else:
                common = None
                for p in blk.pred:
                    if p not in active_out:
                        continue
                    aset = active_out[p]
                    common = set(aset) if common is None else (common & aset)
                self._xmm_arg_active = common or set()
            if not blk.pred:
                self._write_at = {}
                self._x87_write_at = -1
            elif len(blk.pred) == 1:
                pred = blk.pred[0]
                self._write_at = dict(write_out.get(pred, {}))
                self._x87_write_at = x87_write_out.get(pred, -1)
            else:
                merged: Dict[str, int] = {}
                for pred in blk.pred:
                    for reg, addr in write_out.get(pred, {}).items():
                        if addr > merged.get(reg, -1):
                            merged[reg] = addr
                self._write_at = merged
                self._x87_write_at = max(
                    (x87_write_out.get(pred, -1) for pred in blk.pred),
                    default=-1)
            if self.cmp is None and len(blk.pred) == 1:
                self._borrow_pred_flags(blk)
            self.uses_fp = bool(getattr(self, "_frame_uses_fp", False))
            self.fp_off = getattr(self, "_frame_fp_off", 0)
            self._pending_x87_candidate = None
            lifted[blk.id] = self._lift_block(blk)
            if self._pending_x87_candidate is not None:
                ret_stmt = None
                for st in reversed(lifted[blk.id].stmts):
                    if isinstance(st, Return):
                        ret_stmt = st
                        break
                if not hasattr(self, "_pending_x87_returns") or \
                        self._pending_x87_returns is None:
                    self._pending_x87_returns = []
                self._pending_x87_returns.append(
                    (blk.id, ret_stmt, self._pending_x87_candidate))
            self._x87_pin_exit(lifted[blk.id], blk)
            flags_out[blk.id] = (self.cmp, self.carry, self.overflow,
                                 self.cmp_width, self.cmp_fp)
            out_state[blk.id] = dict(self.regs)
            active_out[blk.id] = set(self._xmm_arg_active)
            x87_out[blk.id] = list(self.x87)
            x87_comp_out[blk.id] = list(self._x87_comp)
            write_out[blk.id] = dict(self._write_at)
            x87_write_out[blk.id] = self._x87_write_at
            rsp_out[blk.id] = self.rsp_rel
            rsp_valid_out[blk.id] = self._rsp_valid
            push_out[blk.id] = dict(self._push_slots)
            win_out[blk.id] = dict(self._win_stack_vals)
            prev = blk
        self._resolve_x87_returns(cfg, lifted)
        if self._seed_assigns and lifted and cfg.entry_block in lifted:
            first = lifted[cfg.entry_block]
            first.stmts[:0] = self._seed_assigns
        return lifted

    def _resolve_x87_returns(self, cfg: CFG,
                             lifted: Dict[int, LiftedBlock]) -> None:
        pending = getattr(self, "_pending_x87_returns", None)
        if not pending:
            return
        by_id = {b.id: b for b in cfg.blocks.values()}
        cache: Dict[int, Optional[List[bool]]] = {}

        def comp_at(bid: int, seen: set) -> Optional[List[bool]]:
            if bid in cache:
                return cache[bid]
            if bid in seen or bid not in by_id:
                return None
            seen = set(seen)
            seen.add(bid)
            dels = self._x87_pin_deliveries.get(bid)
            if dels:
                depth = max((len(x) for x in dels), default=0)
                out = [all(len(x) > i and x[i] for x in dels)
                       for i in range(depth)]
                cache[bid] = out
                return out
            preds = by_id[bid].pred
            if len(preds) == 1:
                out = comp_at(preds[0], seen)
                cache[bid] = out
                return out
            return None

        self._pending_x87_returns = []
        for bid, stmt, top in pending:
            comps = comp_at(bid, set())
            if comps and comps[0]:
                if stmt is not None:
                    stmt.value = top
                self._x87_return = True

    def _x87_carry(self, blk: Block, x87_out: Dict[int, List[Optional[Expr]]],
                   x87_comp_out: Dict[int, List[bool]], single: bool) -> None:
        """
        Carry the x87 register stack across a block boundary.

        The stack is part of the machine state, but unlike the integer registers
        it has no fixed names: a value pushed in one block is read by faddp in
        the next one. A single predecessor hands its stack over verbatim. With
        two or more predecessors the depth may differ per path, so the slots are
        kept but their values become unknown -- an instruction that reads one of
        them then prints as unmodeled instead of computing with a value from the
        wrong path.
        """
        if not self.x87_enabled:
            return
        preds = blk.pred
        depth = self._x87_pin_depth.get(blk.id)
        if depth is not None:
            self.x87 = [self._st_var(i) for i in range(depth)]
            comps = [x87_comp_out.get(p) for p in preds]
            if preds and all(c is not None for c in comps):
                self._x87_comp = [
                    all(len(c) > i and c[i] for c in comps)
                    for i in range(depth)]
            else:
                self._x87_comp = [False] * depth
                self._x87_unknown.add(blk.id)
            return
        if len(preds) == 1:
            state = x87_out.get(preds[0])
            if state is not None:
                self.x87 = list(state)
                comp = x87_comp_out.get(preds[0], [])
                self._x87_comp = (list(comp) + [False] * len(self.x87))[:len(self.x87)]
                if preds[0] in self._x87_unknown:
                    self._x87_unknown.add(blk.id)
                return
        self.x87 = [None] * len(self.x87)
        self._x87_comp = [False] * len(self.x87)

    def _carry_state(self, blk: Block, out_state: Dict[int, Dict[str, Expr]],
                     fallthrough: bool) -> None:
        """
        Adopt the exit state of a unique predecessor.

        Address order is not control-flow order: a jcc target that sits after
        the fall-through block is lifted later, and by then the running register
        state belongs to the other path. Every value the branch computed was
        thrown away with it, so the target read a fresh uninitialised register --
        a * b + 100 came out as rax + 100.
        """
        if not blk.pred:
            return
        known = [out_state[p] for p in blk.pred if p in out_state]
        if not known:
            return
        if len(known) == 1:
            base: Dict[str, Expr] = dict(known[0])
            for r in sorted(self.materialize):
                if r not in base:
                    old = self.regs.get(r)
                    if old is not None:
                        base[r] = old
        else:
            base = {}
            keys = {r for st in known for r in st}
            for r in sorted(keys):
                vals = [st.get(r) for st in known]
                if all(v is not None for v in vals) and all(v == vals[0] for v in vals[1:]):
                    base[r] = vals[0]
            for r in sorted(self.materialize):
                if r not in base:
                    base[r] = self._reg_var(r)
        for r in self._arg_regs:
            if r in base or r == "RAX":
                continue
            idx = self._arg_slot.get(r)
            if idx is not None and idx < self.abi.capacity:
                base[r] = self._param(idx)
        self.regs = base

    WRITES_FIRST = frozenset({
        "mov", "movzx", "movzxw", "movsx", "movsxd", "movsbq", "movswq", "movslq",
        "movzbq", "movzwq", "movzbl", "movzwl", "lea", "add", "sub", "adc", "sbb",
        "and", "or", "xor", "imul", "mul", "shl", "shr", "sar", "sal", "rol",
        "ror", "rcl", "rcr", "inc", "dec", "neg", "not", "pop", "bswap", "xchg",
        "cmovae", "cmova", "cmovb", "cmovbe", "cmove", "cmovg", "cmovge",
        "cmovl", "cmovle", "cmovne", "cmovs", "cmovns", "sete", "setne",
        "div", "idiv", "cdq", "cqo", "cdqe", "cwde",
    })

    READ_MODIFY = frozenset({
        "add", "sub", "adc", "sbb", "and", "or", "xor", "shl", "shr", "sar",
        "sal", "rol", "ror", "rcl", "rcr", "inc", "dec", "neg", "not", "imul",
        "xchg", "xadd", "bts", "btr", "btc", "bswap", "shld", "shrd",
        "cmpxchg",
    })

    @staticmethod
    def _reads_same_reg(ops, reg: str) -> bool:
        """True when a later operand aliases the first register.

        movsxd rsi, esi reads and writes RSI; treating the destination as
        write-only drops the incoming parameter and leaves rsi = 0. lea rdi,
        [rdi + rdi*2] reads RDI through its memory operand too.
        """
        first_hi8 = bool(ops and ops[0].kind == "reg" and ops[0].hi8)
        for j, other in enumerate(ops):
            if j and other.kind == "reg" and canon_reg(other.reg) == reg:
                if other.hi8 != first_hi8:
                    continue
                return True
            if j and other.kind == "mem" and other.mem is not None:
                for part in (other.mem.base, other.mem.index):
                    if part and canon_reg(part) == reg:
                        return True
        return False

    @staticmethod
    def _op_writes_dest(m: str, ops) -> bool:
        """True when operand zero is a destination that is overwritten."""
        if not ops or ops[0].kind != "reg":
            return False
        if m in CMP_MNEMS or m in JCC_MNEMS:
            return False
        if m in ("test", "push", "call", "jmp", "ljmp", "ret", "retf", "iret",
                 "iretq", "nop", "endbr64", "endbr32", "ucomisd", "comisd",
                 "ucomiss", "comiss", "bt", "cmp", "leave", "hlt", "ud2",
                 "int3", "syscall", "pcmpistri", "pcmpistrm", "pcmpestri",
                 "pcmpestrm", "maskmovdqu"):
            return False
        return True

    def _is_empty_target(self, addr: Optional[int]) -> bool:
        """True for a local function whose body is only prologue markers and ret.

        Such a call target preserves every register, including xmm0 and rax,
        so callers must treat the call as a no-op rather than a clobber.
        """
        if addr is None:
            return False
        cache = getattr(self, "_empty_target_cache", None)
        if cache is None:
            cache = {}
            self._empty_target_cache = cache
        if addr in cache:
            return cache[addr]
        ok = False
        if addr not in self.image.imports and addr not in self.image.plt_imports \
                and self.image.is_executable(addr):
            declared = self.image.symbol_sizes.get(addr, 0)
            limit = declared if declared > 0 else 24
            va = addr
            steps = 0
            while va < addr + limit and steps < 24:
                ins = self.dis.decode_one(va)
                if ins is None or ins.is_data:
                    break
                m = (ins.mnem or "").lower()
                if m in ("ret", "retf"):
                    ok = True
                    break
                if m in ("endbr64", "endbr32", "nop"):
                    va = ins.end
                    steps += 1
                    continue
                break
        cache[addr] = ok
        return ok

    def _call_arg_regs(self, insn: Insn) -> Set[str]:
        """ABI registers a direct call consumes as arguments.

        A call implicitly reads its argument registers even when no explicit
        operand mentions them. Resolve a local target signature when known
        so a pass-through argument is not hidden from incoming-argument
        analysis, without treating every call as reading all ABI registers.
        """
        if not insn.ops or insn.ops[0].kind != "imm":
            return set()
        if getattr(self, "_sysv_sig_cache", None) is None:
            return set()
        target = self._probe_local_target(insn.ops[0].imm)
        if target is None:
            return set()
        if self._target_has_call(target):
            # Recursive target probing over complex code can over-count
            # pass-through registers; only trust small call-free leaves here.
            return set()
        if self.abi.name == "sysv":
            sig = self._probe_sysv_target_args(target)
            if sig is None:
                return set()
            n_int, widths, _stack, _order = sig
            out = set(self.abi.int_args[:min(n_int, len(self.abi.int_args))])
            out.update(self.abi.float_args[:min(len(widths),
                                                len(self.abi.float_args))])
            return out
        if getattr(self, "_target_sig_cache", None) is None:
            return set()
        sig = self._probe_target_arg_sig(target)
        if sig is None:
            return set()
        out: Set[str] = set()
        for i, entry in enumerate(sig):
            if entry is None:
                continue
            cat = entry[0]
            if cat == "I" and i < len(self.abi.int_args):
                out.add(self.abi.int_args[i])
            elif cat == "F" and i < len(self.abi.float_args):
                out.add(self.abi.float_args[i])
        return out

    def _target_has_call(self, addr: int) -> bool:
        """Cheaply reject complex call targets for implicit argument reads."""
        cache = getattr(self, "_target_call_cache", None)
        if cache is None:
            cache = {}
            self._target_call_cache = cache
        hit = cache.get(addr)
        if hit is not None:
            return hit
        size = self.image.symbol_sizes.get(addr, 0)
        limit = addr + (size if 0 < size <= 4096 else 256)
        va = addr
        out = False
        for _ in range(128):
            if va >= limit:
                break
            ins = self.dis.decode_one(va)
            if ins is None:
                break
            m = (ins.mnem or "").lower()
            if m == "call":
                out = True
                break
            if m == "jmp" and (not ins.ops or ins.ops[0].kind != "imm"):
                out = True
                break
            if m in ("ret", "retf", "iret", "iretq"):
                break
            va = ins.end or (va + 1)
        cache[addr] = out
        return out

    def _insn_reads_writes(self, insn: Insn) -> Tuple[Set[str], Set[str]]:
        """Canonical registers read and written by one instruction."""
        m = (insn.mnem or "").lower()
        ops = insn.ops
        reads: Set[str] = set()
        writes: Set[str] = set()
        if self._is_xmm_self_move(insn):
            return reads, writes
        for op in ops:
            if op.kind == "mem" and op.mem is not None:
                for part in (op.mem.base, op.mem.index):
                    if part:
                        reads.add(canon_reg(part))
        if m == "pop" or (m == "push"
                          and insn.addr in self._alignment_push_addrs()):
            return reads, writes
        single = m in ("mul", "imul", "div", "idiv") and len(ops) == 1
        if single and m in ("mul", "imul"):
            # Byte mul/imul writes AX only and leaves RDX untouched.
            mul_regs = ("RAX",) if ops and ops[0].width == 8 else ("RAX", "RDX")
            reads.add("RAX")
            writes.update(mul_regs)
        elif single and m in ("div", "idiv"):
            # div/idiv r/m8 divides AX by the byte operand; only r/m16+
            # consumes the DX:AX / EDX:EAX / RDX:RAX high half.
            div_regs = ("RAX",) if ops and ops[0].width == 8 else ("RAX", "RDX")
            reads.update(div_regs)
            writes.update(div_regs)
        elif m in ("cdq", "cqo"):
            reads.add("RAX")
            writes.add("RDX")
        elif m in ("cdqe", "cwde"):
            reads.add("RAX")
            writes.add("RAX")
        zero_same = {
            "xor", "sub", "pxor", "xorps", "xorpd", "pandn",
            "psubb", "psubw", "psubd", "psubq", "psubss", "psubsd",
            "psubps", "psubpd",
        }
        if m in ("pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm"):
            for op in ops[:2]:
                if op.kind == "reg":
                    reads.add(canon_reg(op.reg))
            if m in ("pcmpestri", "pcmpestrm"):
                reads.add("RAX")
                reads.add("RDX")
            if m in ("pcmpistri", "pcmpestri"):
                writes.add("RCX")
            else:
                writes.add("XMM0")
            return reads, writes
        if m == "maskmovdqu":
            for op in ops[:2]:
                if op.kind == "reg":
                    reads.add(canon_reg(op.reg))
            reads.add("RDI")
            return reads, writes
        has_dest = self._op_writes_dest(m, ops) and not single
        cleared_reg: Optional[str] = None
        for i, op in enumerate(ops):
            if op.kind != "reg":
                continue
            r = canon_reg(op.reg)
            if i == 0 and has_dest:
                same = self._reads_same_reg(ops, r)
                cleared = m in zero_same and same
                if (m in ("and", "or") and len(ops) == 2
                        and ops[1].kind == "imm"):
                    wmask = (1 << min(ops[0].width or 64, 64)) - 1
                    imm = ops[1].imm & wmask
                    if (m == "and" and imm == 0) \
                            or (m == "or" and imm == wmask):
                        cleared = True
                fp_rmw = m in self.FP_ARITH or m in self.FP_MINMAX
                xmm_rmw = (r.startswith("XMM") and (
                    m in self.FP_ARITH or m in self.FP_MINMAX
                    or m in self.FP_BITWISE or m in self.SSE_COMPARE
                    or m in self.PACKED_BIN or m in self.PACKED_SHIFT
                    or m in self.PACKED_IMM_BIN
                    or m in self.PACKED_INSERT))
                rmw = m in self.READ_MODIFY \
                    and not (m == "imul" and len(ops) >= 3)
                if not cleared and (rmw or fp_rmw or xmm_rmw or same
                                    or m.startswith("cmov")
                                    or m in ("xchg", "xadd", "cmpxchg")):
                    reads.add(r)
                writes.add(r)
                if cleared:
                    cleared_reg = r
            else:
                if cleared_reg is None or r != cleared_reg:
                    reads.add(r)
        if m == "call":
            if ops and ops[0].kind == "imm":
                target = self._probe_local_target(ops[0].imm)
                if target is not None and self._is_empty_target(target):
                    return reads, writes
            reads.update(self._call_arg_regs(insn))
            for r in list(self.abi.int_args) + list(self.abi.float_args):
                writes.add(canon_reg(r))
        return reads, writes

    def _incoming_arg_info(self) -> Dict[str, int]:
        """Argument registers read on a path before being definitely written.

        The value is the earliest ordered instruction index of such a read.
        This is a must-defined forward data flow over basic blocks, so a write
        on one branch does not hide an incoming argument read at the join.
        """
        cache = getattr(self, "_incoming_cache", None)
        if cache is not None:
            return cache
        cfg = getattr(self, "_cfg", None)
        if cfg is None or cfg.entry_block is None or not cfg.id_map:
            self._incoming_cache = {}
            return {}
        ordered = self._ordered_insns()
        pos_of_addr = {ins.addr: n for n, ins in enumerate(ordered)}
        first_reads: Dict[int, Set[str]] = {}
        first_pos: Dict[int, Dict[str, int]] = {}
        block_defs: Dict[int, Set[str]] = {}
        for bid, blk in cfg.id_map.items():
            local_def: Set[str] = set()
            fr: Set[str] = set()
            fp: Dict[str, int] = {}
            wdefs: Set[str] = set()
            for ins in blk.insns:
                rds, wrs = self._insn_reads_writes(ins)
                p = pos_of_addr.get(ins.addr, ins.addr)
                for r in rds:
                    if r not in local_def:
                        fr.add(r)
                        if r not in fp:
                            fp[r] = p
                local_def |= wrs
                wdefs |= wrs
            first_reads[bid] = fr
            first_pos[bid] = fp
            block_defs[bid] = wdefs
        in_def: Dict[int, Set[str]] = {cfg.entry_block: set()}
        queue = [cfg.entry_block]
        queued = {cfg.entry_block}
        steps = 0
        while queue and steps < 512:
            bid = queue.pop(0)
            queued.discard(bid)
            steps += 1
            blk = cfg.id_map.get(bid)
            if blk is None:
                continue
            out = set(in_def[bid]) | block_defs.get(bid, set())
            for succ in blk.succ:
                if succ == cfg.entry_block:
                    continue
                old = in_def.get(succ)
                newd = set(out) if old is None else (old & out)
                if old is None or newd != old:
                    in_def[succ] = newd
                    if succ not in queued:
                        queue.append(succ)
                        queued.add(succ)
        out_info: Dict[str, int] = {}
        for bid, fr in first_reads.items():
            defined = in_def.get(bid, set())
            for r in fr:
                if r in defined:
                    continue
                p = first_pos[bid].get(r, 0)
                if r not in out_info or p < out_info[r]:
                    out_info[r] = p
        self._incoming_cache = out_info
        return out_info

    def _reads_first(self, blk: Block) -> Set[str]:
        """Registers the block reads before writing them."""
        out: Set[str] = set()
        written: Set[str] = set()
        for insn in blk.insns:
            m = (insn.mnem or "").lower()
            if m in ("ret", "retf", "iret", "iretq"):
                if "RAX" not in written:
                    out.add("RAX")
                continue
            single = (m in ("mul", "imul", "div", "idiv") and len(insn.ops) == 1)
            for op in insn.ops:
                if op.kind == "mem" and getattr(op, "mem", None) is not None:
                    mem = op.mem
                    for part in (mem.base, mem.index):
                        if not part:
                            continue
                        r = canon_reg(part)
                        if r in ("RIP", "EIP", "RSP", "ESP"):
                            continue
                        if r in ("RBP", "EBP") and self._rbp_frame:
                            continue
                        if r not in written:
                            out.add(r)
            for i, op in enumerate(insn.ops):
                if op.kind != "reg":
                    continue
                r = canon_reg(op.reg)
                if (i == 0 and not single
                        and (m in self.WRITES_FIRST or m.startswith("set"))):
                    same = self._reads_same_reg(insn.ops, r)
                    zeroing = m in ("xor", "sub") and same
                    xmm_rmw = (r.startswith("XMM") and (
                        m in self.FP_ARITH or m in self.FP_MINMAX
                        or m in self.FP_BITWISE or m in self.SSE_COMPARE
                        or m in self.PACKED_BIN or m in self.PACKED_SHIFT
                        or m in self.PACKED_IMM_BIN
                        or m in self.PACKED_INSERT))
                    rmw = (m in self.READ_MODIFY
                           and not (m == "imul" and len(insn.ops) >= 3)
                           or same or xmm_rmw) and not zeroing
                    if rmw and r not in written:
                        out.add(r)
                    written.add(r)
                elif r not in written:
                    out.add(r)
            if single and m in ("mul", "imul"):
                mul_regs = ("RAX",) if insn.ops and insn.ops[0].width == 8 \
                    else ("RAX", "RDX")
                if "RAX" not in written:
                    out.add("RAX")
                written.update(mul_regs)
            elif single and m in ("div", "idiv"):
                div_regs = ("RAX",) if insn.ops and insn.ops[0].width == 8 \
                    else ("RAX", "RDX")
                for r in div_regs:
                    if r not in written:
                        out.add(r)
                written.update(div_regs)
            elif m in ("cdq", "cqo"):
                if "RAX" not in written:
                    out.add("RAX")
                written.add("RDX")
            elif m in ("cdqe", "cwde"):
                if "RAX" not in written:
                    out.add("RAX")
                written.add("RAX")
            if m == "call":
                for r in self._call_arg_regs(insn):
                    if r not in written:
                        out.add(r)
                written.update(self._call_arg_regs(insn))
                written.add("RAX")
        return out

    def _ordered_insns(self) -> List[Insn]:
        """Instructions in control-flow order from the entry block.

        Raw address order can place a cold conditional arm before the loop
        header it belongs to. A register read by the header then appears to
        be overwritten first by the cold arm (Win64 clang puts a path that
        writes cl before the entry target), hiding a live incoming argument.
        """
        cache = getattr(self, "_ordered_cache", None)
        if cache is not None:
            return cache
        cfg = getattr(self, "_cfg", None)
        if cfg is None or cfg.entry_block is None:
            return self.fn.insns
        out: List[Insn] = []
        seen: Set[int] = set()
        stack = [cfg.entry_block]
        while stack:
            bid = stack.pop()
            if bid in seen:
                continue
            seen.add(bid)
            blk = cfg.id_map.get(bid) if getattr(cfg, "id_map", None) else None
            if blk is None:
                continue
            out.extend(blk.insns)
            for succ in reversed(list(blk.succ)):
                if succ not in seen:
                    stack.append(succ)
        if not out:
            return self.fn.insns
        self._ordered_cache = out
        return out

    def _first_read_pos(self, reg: str, limit: Optional[int] = None) -> Optional[int]:
        """Index of the instruction that first reads reg before writing it.

        A mnemonic outside NON_WRITE_FIRST writes its first operand, which is
        why movq rsi, xmm0 must not count as a read of rsi even though
        movq is missing from WRITES_FIRST. limit truncates the scan to a
        prologue window, which is all the raw-ABI vote is allowed to see.
        """
        insns = self.fn.insns[:limit] if limit is not None else self._ordered_insns()
        for n, insn in enumerate(insns):
            m = (insn.mnem or "").lower()
            ops = insn.ops
            if m == "pop" or (m == "push"
                              and insn.addr in self._alignment_push_addrs()):
                continue
            single_imul = m == "imul" and len(ops) == 1
            single_mul = m in ("mul", "imul") and len(ops) == 1
            if single_mul:
                if reg == "RAX":
                    return n
                if reg == "RDX" and ops[0].width != 8:
                    return None
            elif m in ("div", "idiv") and len(ops) == 1:
                if reg == "RAX":
                    return n
                if reg == "RDX" and ops[0].width != 8:
                    return n
            elif m in ("cdq", "cqo"):
                if reg == "RAX":
                    return n
                if reg == "RDX":
                    return None
            elif m in ("cdqe", "cwde") and reg == "RAX":
                return n
            elif m == "call" and reg in self._call_arg_regs(insn):
                return n
            for op in ops:
                if op.kind == "mem" and op.mem is not None:
                    mem = op.mem
                    if ((mem.base and canon_reg(mem.base) == reg)
                            or (mem.index and canon_reg(mem.index) == reg)):
                        return n
            for i, op in enumerate(ops):
                if op.kind != "reg" or canon_reg(op.reg) != reg:
                    continue
                if i == 0 and not single_imul and m not in self.NON_WRITE_FIRST:
                    same = self._reads_same_reg(ops, reg)
                    rmw = m in self.READ_MODIFY \
                        and not (m == "imul" and len(ops) >= 3)
                    cleared = (m in ("xor", "sub") and same)
                    if (m in ("and", "or") and len(ops) == 2
                            and ops[1].kind == "imm"):
                        wmask = (1 << min(ops[0].width or 64, 64)) - 1
                        imm = ops[1].imm & wmask
                        if (m == "and" and imm == 0) \
                                or (m == "or" and imm == wmask):
                            cleared = True
                    if (rmw or same) and not cleared:
                        return n
                    return None
                return n
        return None

    def _reads_before_write(self, reg: str) -> bool:
        """Does the function read reg before any instruction writes it?"""
        if reg in self._incoming_arg_info():
            return True
        return self._first_read_pos(reg) is not None

    def _abi_evidence(self) -> Dict[str, int]:
        """Stack furniture that hints at a convention, beyond argument reads.

        Win64 stores incoming arguments to [rsp+8..0x20] (home space),
        reserves shadow space with one sub rsp, 0x20..0x80, and reads its
        first stack argument at [rbp+0x30]; SysV reads it at [rbp+0x10].
        Only the prologue is considered. rsp-relative offsets are compared
        against the entry stack pointer by subtracting the frame size seen so
        far, so a local frame no longer hides the stack arguments, while
        rbp-relative reads keep their fixed offsets and accept every
        argument slot above the return address, not just the first one.
        """
        ev = {"home": 0, "shadow": 0, "sysv_stack": 0, "win_stack": 0}
        win_args = {"RCX", "RDX", "R8", "R9"}
        rsp_delta = 0
        for insn in self.fn.insns[:16]:
            m = (insn.mnem or "").lower()
            ops = insn.ops
            if (m == "sub" and len(ops) == 2 and ops[0].kind == "reg"
                    and canon_reg(ops[0].reg) == "RSP" and ops[1].kind == "imm"):
                if 0x20 <= ops[1].imm <= 0x80:
                    ev["shadow"] += 1
                rsp_delta += ops[1].imm
            elif (m == "add" and len(ops) == 2 and ops[0].kind == "reg"
                    and canon_reg(ops[0].reg) == "RSP" and ops[1].kind == "imm"):
                rsp_delta -= ops[1].imm
            if m not in ("mov", "movaps", "movups", "movapd", "movupd") or len(ops) != 2:
                continue
            dst, src = ops
            if dst.kind == "mem" and src.kind == "reg" and canon_reg(src.reg) in win_args:
                mem = dst.mem
                disp = mem.disp if mem else 0
                if (mem and mem.base in ("RSP", "ESP") and not mem.index
                        and 8 <= disp < 0x28):
                    ev["home"] += 1
            if dst.kind == "reg" and src.kind == "mem":
                mem = src.mem
                disp = mem.disp if mem else 0
                if mem and not mem.index and mem.base in ("RBP", "EBP"):
                    if 0x10 <= disp < 0x30:
                        ev["sysv_stack"] += 1
                    elif disp >= 0x30:
                        ev["win_stack"] += 1
                elif mem and not mem.index and mem.base in ("RSP", "ESP"):
                    entry_disp = disp - rsp_delta
                    if entry_disp == 8 and rsp_delta:
                        ev["sysv_stack"] += 1
                    elif entry_disp >= 0x28:
                        ev["win_stack"] += 1
        return ev

    def _detect_abi(self):
        """Vote on the convention when the container does not carry one."""
        first = {r: self._first_read_pos(r, limit=16)
                 for r in set(WIN64.int_args) | set(SYSV.int_args)}
        ev = self._abi_evidence()
        sysv, win = score(first, ev)
        self._abi_debug = (
            f"sysv={sysv} win64={win} -> {'sysv' if sysv > win else 'win64'}; "
            f"rdi={first.get('RDI')} rsi={first.get('RSI')} "
            f"rcx={first.get('RCX')} r8={first.get('R8')} r9={first.get('R9')}; "
            f"home={ev['home']} shadow={ev['shadow']} "
            f"sysv_stack={ev['sysv_stack']} win_stack={ev['win_stack']}")
        return SYSV if sysv > win else WIN64

    @staticmethod
    def _is_xmm_self_move(insn: Insn) -> bool:
        """True for a compiler-inserted full-width XMM self move."""
        m = (insn.mnem or "").lower()
        ops = insn.ops
        if m not in ("movq", "movaps", "movups", "movapd", "movupd",
                     "movdqa", "movdqu", "lddqu", "movntdqa"):
            return False
        return (len(ops) == 2 and ops[0].kind == "reg" and ops[1].kind == "reg"
                and ops[0].reg.startswith("XMM") and ops[1].reg.startswith("XMM")
                and canon_reg(ops[0].reg) == canon_reg(ops[1].reg))

    def _first_xmm_read_pos(self, reg: str) -> Optional[int]:
        """Index of the first instruction that reads reg instead of writing it."""
        rmw_prefixes = (
            "padd", "psub", "pmul", "pand", "por", "pxor", "pcmpeq",
            "pcmpgt", "psll", "psrl", "psra", "pavg", "pmin", "pmax",
            "unpck", "punpck", "blend", "pblend", "palign", "pack",
            "psign", "phadd", "phsub",
            "andn", "andp", "andps", "andpd", "orp", "orps", "orpd",
            "xorp", "xorps", "xorpd", "add", "sub", "mul", "min", "max",
        )
        zero_same = {
            "pxor", "xorps", "xorpd", "pandn",
            "psubb", "psubw", "psubd", "psubq", "psubss", "psubsd",
            "psubps", "psubpd",
        }
        for n, insn in enumerate(self.fn.insns):
            if self._is_xmm_self_move(insn):
                continue
            m = (insn.mnem or "").lower()
            if m == "call" or m in ("ret", "retf", "iret", "iretq"):
                return None
            if m in ("pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm"):
                for op in insn.ops[:2]:
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        return n
                if m in ("pcmpistrm", "pcmpestrm") and reg == "XMM0":
                    return None
                continue
            for i, op in enumerate(insn.ops):
                if op.kind != "reg" or canon_reg(op.reg) != reg:
                    continue
                if i == 0:
                    same = self._reads_same_reg(insn.ops, reg)
                    if same and m in zero_same:
                        return None
                    scalar_rmw = (m in self.FP_COMPARE or m in self.FP_ARITH
                                  or m in self.FP_MINMAX or m == "pinsrw"
                                  or m in self.SSE_COMPARE)
                    simd_rmw = (m.startswith(rmw_prefixes)
                                or m in ("shufps", "shufpd"))
                    if not (same or scalar_rmw or simd_rmw):
                        return None
                return n
        return None

    def _bitwise_xmm_width(self, m: str, insn: Insn) -> int:
        """Scalar width of a packed-bitwise op, preferring memory-mask shape.

        GCC -Os uses andps/xorps/orps for double sign and absolute-value
        masks as well as float ones.  A RIP-relative mask whose upper 32 bits
        are nonzero is a 64-bit scalar mask; the 4-byte float masks are zero
        extended to the same 16-byte slot.
        """
        if m in ("xorpd", "andpd", "orpd", "andnpd"):
            return 64
        if m not in ("xorps", "andps", "orps", "andnps"):
            return 0
        for op in insn.ops:
            if op.kind != "mem" or op.mem is None:
                continue
            addr = self._mem_absolute(op.mem, insn)
            if addr is None:
                continue
            raw = self.image.read(addr, 8)
            if raw and len(raw) >= 8 and any(raw[4:8]):
                return 64
        # Masks are often loaded into a register first (GCC -Os hoists the
        # 64-bit abs/sign constant with movsd and then reuses it through
        # andps/orps).  Follow the source register's reaching definition.
        for op in insn.ops[1:]:
            if op.kind != "reg" or not op.reg:
                continue
            src = canon_reg(op.reg)
            if not src.startswith("XMM"):
                continue
            for prev in reversed(self.fn.insns):
                if prev.addr >= insn.addr:
                    continue
                pops = prev.ops
                if not pops or pops[0].kind != "reg" \
                        or canon_reg(pops[0].reg) != src:
                    continue
                pm = (prev.mnem or "").lower()
                if pm in ("movsd", "movaps", "movapd", "movups",
                          "movupd") and len(pops) > 1 \
                        and pops[1].kind == "mem" and pops[1].mem is not None:
                    addr = self._mem_absolute(pops[1].mem, prev)
                    if addr is not None:
                        raw = self.image.read(addr, 8)
                        if raw and len(raw) >= 8 and any(raw[4:8]):
                            return 64
                break
        return 32

    def _xmm_call_clobbered(self) -> Set[int]:
        """Instruction addresses whose XMM operands are call results.

        A call clobbers every XMM register along the paths that take it.  A
        later scalar use is only evidence for the incoming argument when some
        path can reach it without crossing a call; uses in the same block
        after a call or in blocks dominated by a call block are return-value
        uses, not parameter-width evidence.
        """
        cfg = getattr(self, "_cfg", None)
        fn = getattr(self, "fn", None)
        if cfg is None or fn is None:
            return set()
        cache = getattr(self, "_xmm_clobber_cache", None)
        key = (id(cfg), id(fn))
        if cache is not None and cache[0] == key:
            return cache[1]
        blocks = list(cfg.blocks.values())
        by_id = {b.id: b for b in blocks}
        has_call = {
            b.id: any((ins.mnem or "").lower().startswith("call")
                      for ins in b.insns)
            for b in blocks}
        dom: Dict[int, Set[int]] = {
            b.id: ({b.id} if not b.pred else
                   {b.id} | set(by_id.keys()))
            for b in blocks}
        entry = cfg.entry_block
        if entry in dom:
            dom[entry] = {entry}
        for _ in range(len(blocks) + 2):
            changed = False
            for b in blocks:
                if b.id == entry or not b.pred:
                    continue
                preds = [p for p in b.pred if p in by_id]
                if not preds:
                    new = {b.id}
                else:
                    inter = set(dom[preds[0]])
                    for p in preds[1:]:
                        inter &= dom[p]
                    new = inter | {b.id}
                if new != dom[b.id]:
                    dom[b.id] = new
                    changed = True
            if not changed:
                break
        clobbered: Set[int] = set()
        for b in blocks:
            strict = [d for d in dom.get(b.id, ())
                      if d != b.id and has_call.get(d, False)]
            seen_call = bool(strict)
            for ins in b.insns:
                if seen_call:
                    clobbered.add(ins.addr)
                if (ins.mnem or "").lower().startswith("call"):
                    seen_call = True
        self._xmm_clobber_cache = (key, clobbered)
        return clobbered

    def _xmm_written_before(self, addr: int, reg: str,
                            except_addr: Optional[int] = None) -> bool:
        """Whether an earlier instruction explicitly overwrote reg.

        A packed instruction on a reused XMM register says nothing about the
        incoming argument's width once an earlier instruction has replaced
        that register.  Compilers routinely reuse XMM1/XMM3 for arithmetic
        after copying the incoming scalar into another register.
        """
        compare_ops = {"comiss", "comisd", "ucomiss", "ucomisd",
                       "ptest", "cmpss", "cmpsd"} | self.SSE_COMPARE
        for ins in self.fn.insns:
            if ins.addr >= addr:
                break
            if except_addr is not None and ins.addr == except_addr:
                continue
            if not ins.ops or ins.ops[0].kind != "reg":
                continue
            if canon_reg(ins.ops[0].reg) != reg:
                continue
            m = (ins.mnem or "").lower()
            if m in compare_ops or m.startswith("j"):
                continue
            return True
        return False

    def _packed_float_tail_arg(self, insn: Insn) -> bool:
        """True when unpcklps packs scalar params for a single-XMM tail target."""
        if getattr(self, "fn", None) is None:
            return False
        insns = list(self.fn.insns)
        idx = -1
        for i, cur in enumerate(insns):
            if cur.addr == insn.addr:
                idx = i
                break
        if idx < 0:
            return False
        for nxt in insns[idx + 1:]:
            m = (nxt.mnem or "").lower()
            if m in ("endbr64", "endbr32", "nop"):
                continue
            if m != "jmp" or not nxt.ops or nxt.ops[0].kind != "imm":
                return False
            probe = self._probe_local_target(nxt.ops[0].imm)
            if probe is None:
                return False
            sig = self._probe_sysv_target_args(probe)
            return bool(sig is not None and len(sig[1]) == 1
                        and sig[1][0] in (32, 64))
        return False

    def _direct_call_fp_width(self, insn: Insn, reg: str) -> int:
        """Floating argument width a direct SysV call takes in one XMM reg."""
        if self.abi.name != "sysv" or not insn.ops \
                or insn.ops[0].kind != "imm":
            return 0
        probe = self._probe_local_target(insn.ops[0].imm)
        if probe is None:
            return 0
        sig = self._probe_sysv_target_args(probe)
        if sig is None:
            return 0
        widths = sig[1]
        if not reg.startswith("XMM"):
            return 0
        try:
            idx = int(reg[3:])
        except ValueError:
            return 0
        if 0 <= idx < len(widths) and widths[idx] in (32, 64, 128):
            return widths[idx]
        return 0

    def _xmm_scalar_width(self, reg: str, seen: Optional[Set[str]] = None,
                          defined_at: Optional[int] = None) -> int:
        """Infer the scalar lane width (32/64) of an incoming XMM argument."""
        if seen is None:
            seen = set()
        if reg in seen:
            return 0
        seen.add(reg)
        soft_width = 0
        scalar_width = 0
        copy_width = 0
        move_hint = False
        clobbered = self._xmm_call_clobbered()
        aggregate_ret = self._classify_struct_ret_insns(self.fn.insns) in (
            "sse2", "sse_int")

        def record_scalar(w: int) -> None:
            nonlocal scalar_width
            if w in (32, 64) and not scalar_width:
                scalar_width = w

        def wb(addr: int) -> bool:
            return self._xmm_written_before(addr, reg, defined_at)

        for insn in self.fn.insns:
            m = (insn.mnem or "").lower()
            ops = insn.ops
            if defined_at is not None and insn.addr <= defined_at:
                continue
            if insn.addr in clobbered:
                continue
            if wb(insn.addr):
                break
            if m.startswith("call"):
                w = self._direct_call_fp_width(insn, reg)
                if w in (32, 64, 128):
                    return w
                continue
            # Packed SSE instructions consume the full 128-bit XMM argument.
            # A pure movmskps/movmskpd probe is bit-exact as a vector too, so
            # integer sign-bit wrappers keep the unmodified XMM register.
            if m in ("pxor", "xorps", "xorpd") \
                    and len(ops) >= 2 and ops[0].kind == "reg" \
                    and ops[1].kind == "reg" \
                    and canon_reg(ops[0].reg) == canon_reg(ops[1].reg):
                continue
            if m in ("movmskps", "movmskpd", "pmovmskb", "pxor", "pand",
                     "por", "pandn"):
                for op in ops:
                    if op.kind == "reg" and canon_reg(op.reg) == reg \
                            and not wb(insn.addr):
                        return 128
                continue
            if m in self.SSE_COMPARE_SCALAR:
                w = 32 if m.endswith("ss") else 64
                for op in ops:
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        return w
                continue
            if aggregate_ret and m in ("unpcklps", "unpcklpd"):
                if any(op.kind == "reg" and canon_reg(op.reg) == reg
                       for op in ops):
                    record_scalar(32 if m == "unpcklps" else 64)
                    continue
            if m == "unpcklps" and self._packed_float_tail_arg(insn):
                if any(op.kind == "reg" and canon_reg(op.reg) == reg
                       for op in ops):
                    record_scalar(32)
                    continue
            if m in ("unpcklps", "unpcklpd", "movlhps"):
                if any(op.kind == "reg" and canon_reg(op.reg) == reg
                       for op in ops):
                    record_scalar(32 if m == "unpcklps" else 64)
                    continue
            if m in ("movlps", "movlpd", "movhps", "movhpd"):
                if any(op.kind == "reg" and canon_reg(op.reg) == reg
                       for op in ops):
                    return 128
                continue
            if m in ("pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm",
                     "maskmovdqu", "movntps", "movntpd", "movntdq",
                     "extractps"):
                if any(op.kind == "reg" and canon_reg(op.reg) == reg
                       for op in ops):
                    return 128
                continue
            if (m in self.PACKED_UNARY or m in self.PACKED_SHIFT
                    or (m in self.PACKED_BIN
                        and m not in ("andnps", "andnpd")
                        and m not in self.SSE_COMPARE_SCALAR)
                    or m in self.PACKED_IMM_BIN
                    or m in self.PACKED_UNARY_IMM or m in self.PACKED_EXTRACT
                    or m in self.PACKED_INSERT):
                if wb(insn.addr):
                    continue
                for op in ops:
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        return 128
                continue
            if m in ("movaps", "movups", "movapd", "movupd", "movdqa",
                     "movdqu", "lddqu", "movntdqa"):
                touches = any(op.kind == "reg" and canon_reg(op.reg) == reg
                              for op in ops)
                if not touches:
                    continue
                if len(ops) >= 2 and ops[0].kind == "reg" \
                        and canon_reg(ops[0].reg) == reg:
                    # Loading into reg or moving another register over it
                    # overwrites the incoming value; a self-move is a no-op.
                    if ops[1].kind == "reg" \
                            and canon_reg(ops[1].reg) == reg:
                        continue
                    break
                has_mem = any(op.kind == "mem" for op in ops)
                if has_mem and not wb(insn.addr):
                    return 128
                if m in ("movdqa", "movdqu", "lddqu") \
                        and not wb(insn.addr):
                    move_hint = True
                if len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg" \
                        and canon_reg(ops[1].reg) == reg:
                    dst = canon_reg(ops[0].reg)
                    if dst.startswith("XMM") and dst != reg:
                        w = self._xmm_scalar_width(
                            dst, set(seen), defined_at=insn.addr)
                        if w == 128:
                            return 128
                        if w in (32, 64) and not copy_width:
                            copy_width = w
                continue
            if m in ("cvtsd2ss", "cvtss2sd"):
                src_w = 64 if m == "cvtsd2ss" else 32
                if len(ops) > 1 and ops[1].kind == "reg" and canon_reg(ops[1].reg) == reg:
                    return src_w
                if ops and ops[0].kind == "reg" and canon_reg(ops[0].reg) == reg:
                    if len(ops) > 1 and ops[1].kind == "reg" \
                            and canon_reg(ops[1].reg) == reg:
                        return src_w
                continue
            if m in ("cvtsd2si", "cvttsd2si", "cvtss2si", "cvttss2si"):
                for op in ops:
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        return 64 if "sd" in m else 32
                continue
            if m in ("xorpd", "andpd", "orpd", "andnpd",
                     "xorps", "andps", "orps", "andnps"):
                # Only a destination operand defines the register's width; a
                # source-only use (for example andnps xmm0, xmm2) says nothing
                # about xmm0.  Legacy ps bitwise instructions are ambiguous
                # between float and double, so keep them as a soft fallback
                # while later sd/ss instructions can still prove the width.
                if not ops or ops[0].kind != "reg" \
                        or canon_reg(ops[0].reg) != reg:
                    continue
                if len(ops) > 1 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg" \
                        and canon_reg(ops[0].reg) == reg \
                        and canon_reg(ops[1].reg) == reg:
                    continue
                w = self._bitwise_xmm_width(m, insn)
                if m in ("xorpd", "andpd", "orpd", "andnpd"):
                    return 64
                if w == 64:
                    return 64
                soft_width = soft_width or 32
                continue
            if m in ("cvtsi2sd", "cvtsi2ss"):
                if ops and ops[0].kind == "reg" \
                        and canon_reg(ops[0].reg) == reg:
                    continue
                continue
            if m in ("movmskpd", "movmskps"):
                for op in ops:
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        return 64 if m == "movmskpd" else 32
                continue
            if m.endswith("sd") or m.endswith("ss") or m in ("movq", "movd"):
                w = 32 if m.endswith("ss") or m == "movd" else 64
                read_reg = False
                scalar_rmw = m in (
                    "addsd", "subsd", "mulsd", "divsd", "maxsd", "minsd",
                    "addss", "subss", "mulss", "divss", "maxss", "minss")
                for oi, op in enumerate(ops):
                    if op.kind == "reg" and canon_reg(op.reg) == reg:
                        if oi == 0 and m not in self.READ_MODIFY \
                                and not scalar_rmw \
                                and not self._reads_same_reg(ops, reg):
                            # Destination-only write through an overwritten
                            # lane does not describe the incoming argument.
                            continue
                        read_reg = True
                    elif op.kind == "mem" and op.mem is not None:
                        if (op.mem.base and canon_reg(op.mem.base) == reg) \
                                or (op.mem.index
                                    and canon_reg(op.mem.index) == reg):
                            read_reg = True
                if read_reg:
                    record_scalar(w)
                    if ops and ops[0].kind == "reg" \
                            and canon_reg(ops[0].reg) == reg:
                        break
                    continue
        if scalar_width:
            return scalar_width
        if copy_width:
            return copy_width
        for insn in self.fn.insns:
            m = (insn.mnem or "").lower()
            ops = insn.ops
            if defined_at is not None and insn.addr <= defined_at:
                continue
            if insn.addr in clobbered:
                continue
            if m.startswith("call"):
                continue
            if wb(insn.addr):
                break
            if m not in ("movapd", "movaps", "movupd", "movups", "movdqa",
                         "movdqu", "lddqu", "movntdqa"):
                continue
            if len(ops) != 2 or ops[0].kind != "reg" or ops[1].kind != "reg":
                continue
            dst, src = canon_reg(ops[0].reg), canon_reg(ops[1].reg)
            if src == reg and dst.startswith("XMM") and dst != reg:
                w = self._xmm_scalar_width(dst, seen, defined_at=insn.addr)
                if w in (32, 64, 128):
                    return w
                if aggregate_ret and dst == "XMM0":
                    return 64
                if m in ("movapd", "movupd", "movaps", "movups"):
                    return 64
            if dst == reg and src.startswith("XMM") and src != reg:
                w = self._xmm_scalar_width(src, seen)
                if w in (32, 64, 128):
                    return w
                if m in ("movapd", "movupd", "movaps", "movups"):
                    return 64
        if move_hint:
            return 128
        return soft_width

    def _assign_arg_slots(self) -> Dict[str, int]:
        """Map argument registers to parameter slots.

        Win64 numbers both register files by position, so the register's index
        is the slot. SysV keeps two independent sequences, so a signature like
        f(int a, double x) has to decide whether xmm0 is a1 or a2. The order
        in which the callee first reads incoming registers is the only
        evidence a stripped function offers, and it follows source order for
        ordinary code. Relative register order inside each class is preserved
        even when earlier arguments are unused.
        """
        incoming = self._incoming_arg_info()
        cfg = getattr(self, "_cfg", None)
        has_cfg = (cfg is not None and cfg.entry_block is not None
                   and bool(cfg.id_map))
        if has_cfg:
            # The CFG dataflow already distinguishes live-in reads from loop
            # scratch uses.  Falling back per-register to the address-order
            # scan resurrects an XMM register written before its loop use
            # (the loop body can sit at a lower address than its header).
            ints = [(incoming.get(r), r) for r in self.abi.int_args]
            floats = [(incoming.get(r), r) for r in self.abi.float_args]
        else:
            ints = [(self._first_read_pos(r), r)
                    for r in self.abi.int_args]
            floats = [(self._first_xmm_read_pos(r), r)
                      for r in self.abi.float_args]
        ints = [(pos, reg) for pos, reg in ints if pos is not None]
        floats = [(pos, reg) for pos, reg in floats if pos is not None]
        slots: Dict[str, int] = {}
        if self.abi.name == "win64":
            for _, reg in ints:
                slots[reg] = self.abi.int_args.index(reg)
            for _, reg in floats:
                slots[reg] = self.abi.float_args.index(reg)
            return slots
        if not ints and not floats:
            return slots
        if not ints or not floats:
            n_int = max((self.abi.int_args.index(reg) for _, reg in ints),
                        default=-1) + 1
            n_fp = max((self.abi.float_args.index(reg) for _, reg in floats),
                       default=-1) + 1
            for i in range(n_int):
                slots[self.abi.int_args[i]] = i
            for i in range(n_fp):
                slots[self.abi.float_args[i]] = i
            return slots
        int_pos = {self.abi.int_args.index(reg): pos for pos, reg in ints}
        float_pos = {self.abi.float_args.index(reg): pos
                     for pos, reg in floats}
        n_int = max(int_pos) + 1
        n_fp = max(float_pos) + 1

        def full_positions(posmap: Dict[int, int], count: int) -> Dict[int, float]:
            present = sorted(posmap)
            ordered = sorted(posmap.values())
            by_reg = [posmap[i] for i in present]
            if by_reg != ordered:
                # First-read order can invert within a class when a pass-through
                # argument is only consumed by a late call. Keep the class
                # clustered at its earliest read instead of stretching an early
                # register read past an unrelated float argument.
                base_pos = float(min(ordered))
                ordered = [base_pos + 0.01 * k for k in range(len(present))]
            base = {i: float(p) for i, p in zip(present, ordered)}
            out: Dict[int, float] = {}
            for i in range(count):
                if i in base:
                    out[i] = base[i]
                    continue
                lower = [j for j in present if j < i]
                higher = [j for j in present if j > i]
                if lower and higher:
                    lo, hi = max(lower), min(higher)
                    out[i] = base[lo] + (base[hi] - base[lo]) \
                        * (i - lo) / (hi - lo)
                elif lower:
                    lo = max(lower)
                    out[i] = base[lo] + 0.01 * (i - lo)
                elif higher:
                    hi = min(higher)
                    out[i] = base[hi] - 0.01 * (hi - i)
                else:
                    out[i] = 0.0
            return out

        ipos = full_positions(int_pos, n_int)
        fpos = full_positions(float_pos, n_fp)
        entries: List[Tuple[float, int, int, str]] = []
        for i in range(n_int):
            entries.append((ipos[i], 0, i, self.abi.int_args[i]))
        for i in range(n_fp):
            entries.append((fpos[i], 1, i, self.abi.float_args[i]))
        entries.sort(key=lambda e: (e[0], e[1], e[2]))
        for idx, (_p, _c, _i, reg) in enumerate(entries):
            slots[reg] = idx
        int_order = [self.abi.int_args[i] for i in range(n_int)]
        float_order = [self.abi.float_args[i] for i in range(n_fp)]
        for order in (int_order, float_order):
            occ = sorted(slots[r] for r in order)
            for reg, slot in zip(order, occ):
                slots[reg] = slot
        return slots

    def _merge_regs(self, cfg: CFG, lifted: Dict[int, LiftedBlock]) -> Set[str]:
        """Registers live into a merge point that may hold a computed value.

        Two paths that both compute a value have nowhere in common to keep it
        unless it lives in a variable; the alternative is that the merge reads an
        uninitialised local (abs() came out as return 0;). A live value can also
        be read further down a successor rather than in the merge block itself,
        so a plain read scan of the merge block misses preheader values that the
        body consumes (ELF GCC uses one for masked arguments).
        """
        blocks = list(cfg.blocks.values())
        use: Dict[int, Set[str]] = {}
        defs: Dict[int, Set[str]] = {}
        i128_any = any(getattr(self, "_i128_raw_evidence", (False, False)))
        for blk in blocks:
            lb = lifted.get(blk.id)
            use[blk.id] = self._reads_first(blk)
            if i128_any and blk.term in ("ret", "retf", "iret", "iretq"):
                use[blk.id].update(("RAX", "RDX"))
            defs[blk.id] = {canon_reg(r) for r in lb.writes} if lb else set()
        live_in = {blk.id: set(use[blk.id]) for blk in blocks}
        changed = True
        while changed:
            changed = False
            for blk in reversed(blocks):
                out: Set[str] = set()
                for succ in blk.succ:
                    out |= live_in.get(succ, set())
                new = use[blk.id] | (out - defs[blk.id])
                if new != live_in[blk.id]:
                    live_in[blk.id] = new
                    changed = True
        def_in = {blk.id: set() for blk in blocks}
        def_out = {blk.id: set() for blk in blocks}
        changed = True
        while changed:
            changed = False
            for blk in blocks:
                incoming: Set[str] = set()
                for pred in blk.pred:
                    incoming |= def_out.get(pred, set())
                outgoing = incoming | defs[blk.id]
                if incoming != def_in[blk.id] or outgoing != def_out[blk.id]:
                    def_in[blk.id] = incoming
                    def_out[blk.id] = outgoing
                    changed = True
        need: Set[str] = set()
        for blk in blocks:
            if len(blk.pred) > 1:
                need |= live_in.get(blk.id, set()) & def_in.get(blk.id, set())
        need -= {"RSP", "ESP", "RIP", "EIP"}
        if self._rbp_frame and not self._rbp_mutated:
            need -= {"RBP", "EBP"}
        return need

    def _borrow_pred_flags(self, blk: Block) -> None:
        """Reuse the flags of a single predecessor lifted later in address order.

        Compilers sink cold conditional arms to an address below the loop body,
        so a block can start with a second jcc that consumes the compare from
        its predecessor's taken branch. Address-order lifting has not visited
        that predecessor yet; rebuild its pending compare from the raw insns.
        Memory compares and materialized loop variables are allowed, and the
        register state of the block being lifted is left untouched.
        """
        blocks = getattr(self, "_block_by_id", None)
        if not blocks or len(blk.pred) != 1:
            return
        pred = blocks.get(blk.pred[0])
        if pred is None or len(pred.insns) < 2:
            return
        if (pred.insns[-1].mnem or "").lower() not in JCC_MNEMS:
            return
        for insn in reversed(pred.insns[:-1]):
            m = (insn.mnem or "").lower()
            if m in ("nop", "endbr64", "endbr32"):
                continue
            if m in CMP_MNEMS:
                for op in insn.ops:
                    regs = []
                    if op.kind == "reg" and op.reg:
                        regs.append(op.reg)
                    elif op.kind == "mem" and op.mem is not None:
                        regs.extend(r for r in (op.mem.base, op.mem.index) if r)
                    for reg in regs:
                        c = canon_reg(reg)
                        if c not in self._arg_regs and c not in self.materialize:
                            return
                saved = dict(self.regs)
                self._handle_cmp(insn)
                self.regs = saved
            return

    @staticmethod
    def _flags_agreed(blk: Block, flags_out: Dict[int, Tuple]):
        """Adopt the incoming flags if every predecessor ends with the same ones.

        The width travels with the operands: a block entered through a 64-bit
        sub must not be read at the width of a 32-bit compare left over from
        the block that happened to be lifted before it.
        """
        vals = [flags_out.get(p) for p in blk.pred]
        vals = [v for v in vals if v is not None and v[0] is not None]
        if not vals or len(vals) != len(blk.pred):
            return (None, None, None, None, False)
        first = vals[0]
        if all(v == first for v in vals[1:]):
            return first
        return (None, None, None, None, False)

    def _loop_carried(self, cfg: CFG, lifted: Dict[int, LiftedBlock]) -> Set[str]:
        """Registers both written and read inside a loop -- i.e. loop variables."""
        out: Set[str] = set()
        for tail, head in cfg.back_edges():
            loop = {head, tail}
            stack = [tail]
            while stack:
                b = stack.pop()
                for p in cfg.id_map[b].pred:
                    if p not in loop:
                        loop.add(p)
                        stack.append(p)
            w: Set[str] = set()
            r: Set[str] = set()
            for b in loop:
                lb = lifted.get(b)
                if lb:
                    w |= lb.writes
                    r |= lb.reads
            out |= (w & r)
        out -= {"RSP", "ESP", "RIP", "EIP"}
        if self._rbp_frame and not self._rbp_mutated:
            out -= {"RBP", "EBP"}
        return out

    def _xmm_var(self, reg: str) -> Var:
        """
        XMM registers are modelled as one 128-bit bucket each: scalar
        instructions read the low lane through a double/float view, packed
        instructions call a helper named after the instruction. Keeping a single
        storage object makes movaps/xorps/addsd agree about where the
        value lives.
        """
        key = f"vec:{reg}"
        var = self.regvars.get(key)
        if var is None:
            var = Var(key=key, name=reg.lower(), width=128)
            self.regvars[key] = var
            param = self.xmm_params.get(reg)
            if param is not None and reg not in self._xmm_seeded:
                width = self._fp_known.get(reg, 64)
                self._xmm_seeded.add(reg)
                if width == 128:
                    self._seed_assigns.append(Assign(
                        dst=var,
                        src=Call(target="br_v16_to_bits", args=[param],
                                 width=128)))
                else:
                    if width not in (32, 64):
                        width = 64
                    self._seed_assigns.append(Assign(
                        dst=Load(addr=AddrOf(target=var), width=width, fp=True),
                        src=param))
        self.regs[reg] = var
        return var

    def _xmm_write(self, dst: Var, reg: str, value: Expr) -> List[Stmt]:
        """Overwrite an XMM bucket after freezing anyone still reading it."""
        canon = canon_reg(reg)
        self._pair_var_src.pop(dst.key, None)
        if (canon in self.abi.float_args
                and (self._xmm_reg_widths.get(canon) in (32, 64)
                     or self._fp_known.get(canon) in (32, 64))):
            self._xmm_arg_active.add(canon)
        pre = self._snapshot_dependents(dst, canon)
        value, pre = self._protect_value(self._simplify(value), pre)
        return pre + [Assign(dst=dst, src=value)]

    def _sys_reg(self, key: str, name: str, width: int = 32) -> Var:
        """Control/status word the model must not invent a value for (mxcsr, x87 cw)."""
        var = self.regvars.get(key)
        if var is None:
            var = Var(key=key, name=name, width=width)
            self.regvars[key] = var
        return var

    def _reg_var(self, reg: str) -> Var:
        """Variable that stands for a register once it has to survive a merge point."""
        if reg.startswith("XMM"):
            return self._xmm_var(reg)
        key = f"r:{reg}"
        var = self.regvars.get(key)
        if var is None:
            var = Var(key=key, name=f"r_{reg.lower()}", width=64)
            self.regvars[key] = var
        return var

    def _xmm_width_map(self, lifted: Dict[int, LiftedBlock]) -> Dict[str, int]:
        """Best-effort scalar width per XMM register across the function."""
        widths: Dict[str, int] = {}
        for reg, param in getattr(self, "xmm_params", {}).items():
            name = getattr(param, "name", "")
            if name.startswith("a") and name[1:].isdigit():
                w = self.float_params.get(int(name[1:]) - 1)
                if w in (32, 64):
                    widths[reg] = w
        copy_m = {"movapd", "movaps", "movupd", "movups",
                  "movdqa", "movdqu", "lddqu", "movntdqa", "movq", "movd"}
        vec_regs: Set[str] = set()
        blks = list(lifted.values())
        for _ in range(3):
            for lb in blks:
                for insn in lb.block.insns:
                    ops = insn.ops
                    m = (insn.mnem or "").lower()
                    if m in ("pcmpistrm", "pcmpestrm"):
                        vec_regs.add("XMM0")
                        widths.pop("XMM0", None)
                        continue
                    if m in ("pcmpistri", "pcmpestri", "maskmovdqu"):
                        continue
                    if not ops or ops[0].kind != "reg":
                        continue
                    dst = canon_reg(ops[0].reg)
                    if not dst.startswith("XMM"):
                        continue
                    w = 0
                    if m.endswith("sd"):
                        w = 64
                    elif m.endswith("ss"):
                        w = 32
                    elif m in copy_m and len(ops) >= 2:
                        if m == "movq":
                            w = 64
                        elif m == "movd":
                            w = 32
                        elif ops[1].kind == "reg" \
                                and ops[1].reg \
                                and canon_reg(ops[1].reg).startswith("XMM"):
                            src = canon_reg(ops[1].reg)
                            if src in vec_regs:
                                vec_regs.add(dst)
                                widths.pop(dst, None)
                                continue
                            w = widths.get(src, 0)
                            if w == 0 and m in ("movapd", "movupd",
                                                "movaps", "movups"):
                                w = 64
                    elif m in Lifter.FP_BITWISE:
                        if len(ops) >= 2 and ops[1].kind == "reg" \
                                and canon_reg(ops[1].reg) == dst:
                            w = 0
                        elif len(ops) >= 2 and ops[1].kind == "reg":
                            w = widths.get(canon_reg(ops[1].reg), 0) \
                                or widths.get(dst, 0)
                        else:
                            w = widths.get(dst, 0)
                        if w == 0 and not (
                                len(ops) >= 2 and ops[1].kind == "reg"
                                and canon_reg(ops[1].reg) == dst):
                            if m in ("xorpd", "andpd", "orpd", "andnpd"):
                                w = 64
                            elif m in ("xorps", "andps", "orps", "andnps"):
                                w = self._bitwise_xmm_width(m, insn) or 32
                    if w in (32, 64):
                        widths[dst] = w
                        vec_regs.discard(dst)
                    elif dst in vec_regs:
                        widths.pop(dst, None)
        return widths

    def _ret_write_kind(self, insn: Insn,
                        xmm_widths: Optional[Dict[str, int]] = None):
        """Classify a write to RAX or scalar XMM0 for return-ABI inference."""
        if insn.addr in getattr(self, "_canary_addrs", ()):
            return None
        ops = insn.ops
        if not ops or ops[0].kind != "reg":
            return None
        r = canon_reg(ops[0].reg)
        m = (insn.mnem or "").lower()
        if m in ("push", "pop"):
            return None
        if r == "XMM0":
            if m in ("ucomisd", "ucomiss", "comisd", "comiss"):
                return None
            w = (xmm_widths or {}).get("XMM0", 0)
            if m in Lifter.FP_BITWISE:
                return ("F", w) if w in (32, 64) else None
            if m.endswith("sd"):
                return ("F", 64)
            if m.endswith("ss"):
                return ("F", 32)
            if m == "movq":
                return ("F", 64)
            if m == "movd":
                return ("F", 32)
            if m in ("movapd", "movaps", "movupd", "movups",
                     "movdqa", "movdqu", "lddqu", "movntdqa"):
                return ("F", w) if w in (32, 64) else ("O", 0)
            return ("O", 0)
        if r == "RAX":
            if m in ("cmp", "test", "bt", "push", "jmp", "call"):
                return None
            if m.startswith("j"):
                return None
            if m in ("mul", "div", "idiv", "lods", "lodsb", "lodsw", "lodsq"):
                return ("I", 0)
            if len(ops) == 1 and m in ("imul",):
                return ("I", 0)
            return ("I", 0)
        return None

    @staticmethod
    def _writes_reg_direct(insn: Insn, reg: str) -> bool:
        """True when the instruction has a register destination equal to reg."""
        ops = insn.ops
        if not ops or ops[0].kind != "reg":
            return False
        m = (insn.mnem or "").lower()
        if m in ("cmp", "test", "bt", "push", "pop", "jmp", "call", "ucomisd",
                 "ucomiss", "comisd", "comiss"):
            return False
        return canon_reg(ops[0].reg) == reg

    @staticmethod
    def _loop_components(lifted: Dict[int, LiftedBlock]) -> Dict[int, Set[int]]:
        """Map each block in a cycle to its strongly connected loop body."""
        adj: Dict[int, List[int]] = {}
        for bid, lb in lifted.items():
            adj[bid] = [s for s in lb.block.succ if s in lifted]
        reach: Dict[int, Set[int]] = {}
        for start in adj:
            seen: Set[int] = set()
            stack = list(adj[start])
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                stack.extend(adj.get(cur, ()))
            reach[start] = seen
        comps: Dict[int, Set[int]] = {}
        for bid in adj:
            if bid not in reach[bid]:
                continue
            comps[bid] = {bid} | {n for n in reach[bid] if bid in reach.get(n, ())}
        return comps

    def _comp_has_fp(self, comp: Set[int],
                     lifted: Dict[int, LiftedBlock],
                     xmm_widths: Dict[str, int]) -> bool:
        for bid in comp:
            for ins in lifted[bid].block.insns:
                if ins.addr in getattr(self, "_canary_addrs", ()):
                    continue
                wk = self._ret_write_kind(ins, xmm_widths)
                if wk is not None and wk[0] == "F":
                    return True
        return False

    def _comp_reads_before_write(self, comp: Set[int],
                                 lifted: Dict[int, LiftedBlock],
                                 reg: str) -> bool:
        """True when reg may be read in the loop before it is (re)defined."""
        for bid in comp:
            lb = lifted.get(bid)
            if lb is None:
                continue
            defined = False
            for ins in lb.block.insns:
                if ins.addr in getattr(self, "_canary_addrs", ()):
                    continue
                rds, wrs = self._insn_reads_writes(ins)
                if reg in rds and not defined:
                    return True
                if reg in wrs:
                    defined = True
        return False

    @staticmethod
    def _comp_stores_xmm0(comp: Set[int],
                          lifted: Dict[int, LiftedBlock]) -> bool:
        """True when a loop body stores the scalar XMM0 value to memory."""
        for bid in comp:
            lb = lifted.get(bid)
            if lb is None:
                continue
            for ins in lb.block.insns:
                ops = ins.ops
                if ops and ops[0].kind == "mem" and any(
                        o.kind == "reg" and canon_reg(o.reg) == "XMM0"
                        for o in ops[1:]):
                    return True
        return False

    def _has_explicit_rax_ret(self, lifted: Dict[int, LiftedBlock]) -> bool:
        """True when a ret block itself writes RAX before returning."""
        for lb in lifted.values():
            insns = lb.block.insns
            if not any((ins.mnem or "").lower() == "ret" for ins in insns):
                continue
            if any(self._writes_reg_direct(ins, "RAX")
                   and ins.addr not in self._canary_addrs
                   and not (ins.mnem or "").lower() == "call" for ins in insns):
                return True
        return False

    def _comp_tests_rax(self, comp: Set[int],
                        lifted: Dict[int, LiftedBlock]) -> bool:
        for bid in comp:
            for ins in lifted[bid].block.insns:
                if ins.addr in getattr(self, "_canary_addrs", ()):
                    continue
                lm = (ins.mnem or "").lower()
                if lm in ("cmp", "test", "bt") and any(
                        o.kind == "reg" and canon_reg(o.reg) == "RAX"
                        for o in ins.ops):
                    return True
        return False

    def _comp_exit_uses_rax(self, comp: Set[int],
                            lifted: Dict[int, LiftedBlock]) -> bool:
        """True when code after the loop explicitly reads RAX.

        If the loop counter feeds a computation or branch after the loop, it
        is live-out and must not be mistaken for pure induction bookkeeping.
        A bare ret does not read RAX explicitly; that ambiguous shape is
        handled separately by the FP-condition loop check.
        """
        seen: Set[int] = set()
        work: List[int] = []
        for bid in comp:
            lb = lifted.get(bid)
            if lb is None:
                continue
            for succ in lb.block.succ:
                if succ not in comp and succ in lifted and succ not in seen:
                    seen.add(succ)
                    work.append(succ)
        write_only = {
            "mov", "movzx", "movsx", "movsxd", "lea", "pop",
            "setne", "sete", "setl", "setg", "setle", "setge",
            "setb", "seta", "setbe", "setae",
        }
        while work:
            bid = work.pop()
            lb = lifted.get(bid)
            if lb is None:
                continue
            for ins in lb.block.insns:
                if ins.addr in getattr(self, "_canary_addrs", ()):
                    continue
                m = (ins.mnem or "").lower()
                ops = ins.ops
                if not ops:
                    continue
                if m == "xor" and len(ops) > 1 \
                        and ops[0].kind == "reg" and ops[1].kind == "reg" \
                        and canon_reg(ops[0].reg) == "RAX" \
                        and canon_reg(ops[1].reg) == "RAX":
                    continue
                for idx, o in enumerate(ops):
                    if idx == 0 and m in write_only:
                        continue
                    if o.kind == "reg" and canon_reg(o.reg) == "RAX":
                        return True
                for o in ops:
                    if o.kind == "mem" and o.mem is not None:
                        if canon_reg(o.mem.base or "") == "RAX" \
                                or canon_reg(o.mem.index or "") == "RAX":
                            return True
            for succ in lb.block.succ:
                if succ not in comp and succ in lifted and succ not in seen:
                    seen.add(succ)
                    work.append(succ)
        return False

    def _comp_rax_only_written(self, comp: Set[int],
                               lifted: Dict[int, LiftedBlock]) -> bool:
        """True when the loop updates RAX but never reads or tests it.

        A compiler does not keep an unused register-only counter in an
        optimized loop.  When RAX is incremented or decremented in a loop and
        no instruction in the loop consumes the value (no compare/test, no
        source operand, no address use, no flag-consuming branch directly
        after the update), the only observable destination for that value is
        the function return.  That makes the integer return ABI decisive even
        when the loop also updates XMM0 later in the body.
        """
        if self._comp_tests_rax(comp, lifted):
            return False
        wrote = False
        for bid in comp:
            lb = lifted.get(bid)
            if lb is None:
                continue
            insns = lb.block.insns
            for pos, ins in enumerate(insns):
                if ins.addr in getattr(self, "_canary_addrs", ()):
                    continue
                m = (ins.mnem or "").lower()
                ops = ins.ops
                if m == "call":
                    return False
                writes_rax = self._writes_reg_direct(ins, "RAX")
                if writes_rax:
                    wrote = True
                zero_self = (
                    m in ("xor", "sub") and len(ops) >= 2
                    and ops[0].kind == "reg" and ops[1].kind == "reg"
                    and canon_reg(ops[0].reg) == "RAX"
                    and canon_reg(ops[1].reg) == "RAX")
                if zero_self:
                    if writes_rax and pos + 1 < len(insns):
                        nm = (insns[pos + 1].mnem or "").lower()
                        if nm.startswith("j") and nm != "jmp":
                            return False
                    continue
                for idx, o in enumerate(ops):
                    if idx == 0 and writes_rax:
                        continue
                    if o.kind == "reg" and canon_reg(o.reg) == "RAX":
                        return False
                    if o.kind == "mem" and o.mem is not None:
                        if canon_reg(o.mem.base or "") == "RAX" \
                                or canon_reg(o.mem.index or "") == "RAX":
                            return False
                if writes_rax and pos + 1 < len(insns):
                    nm = (insns[pos + 1].mnem or "").lower()
                    if nm.startswith("j") and nm != "jmp":
                        return False
        return wrote

    def _comp_fp_branch_to_header(self, comp: Set[int],
                                  lifted: Dict[int, LiftedBlock]) -> bool:
        """True when an FP compare feeds a conditional loop backedge.

        Such a loop exits based on a floating-point value, so the integer
        induction register may itself be the return value (d2:
        do { x = x * 1.25 + 0.125; i++; } while (i < n && x < 10.0);
        return i;).  Skipping its RAX update would silently turn an int
        return into an XMM0 double return.
        """
        headers: Set[int] = set()
        for bid in comp:
            lb = lifted.get(bid)
            if lb is None:
                continue
            b = lb.block
            if b.start == self.fn.start or any(
                    p not in comp for p in b.pred):
                headers.add(bid)
        if not headers:
            return False
        flag_setters = {
            "cmp", "test", "bt", "comisd", "comiss", "ucomisd", "ucomiss",
            "add", "sub", "adc", "sbb", "and", "or", "xor", "shl", "sal",
            "shr", "sar", "imul", "mul", "neg", "inc", "dec",
        }
        fp_cmp = {"comisd", "comiss", "ucomisd", "ucomiss"}
        for bid in comp:
            lb = lifted.get(bid)
            if lb is None:
                continue
            insns = lb.block.insns
            if not insns:
                continue
            last_m = (insns[-1].mnem or "").lower()
            if not (last_m.startswith("j") and last_m != "jmp"):
                continue
            succs = lb.block.succ
            exits_comp = any(s not in comp for s in succs)
            enters_comp = any(s in comp for s in succs)
            if not (any(s in headers for s in succs)
                    or (exits_comp and enters_comp)):
                continue
            for ins in reversed(insns[:-1]):
                im = (ins.mnem or "").lower()
                if im in flag_setters:
                    if im in fp_cmp:
                        return True
                    break
        return False

    def _is_loop_counter_write(self, lb: LiftedBlock, pos: int,
                               loop_comps: Dict[int, Set[int]],
                               lifted: Dict[int, LiftedBlock],
                               xmm_widths: Dict[str, int],
                               writes_xmm0: Optional[Dict[int, bool]] = None,
                               pre_xmm: Optional[Dict[int, bool]] = None,
                               comp_fp: Optional[Dict[frozenset, bool]] = None,
                               comp_fp_cond: Optional[Dict[frozenset, bool]] = None,
                               store_fp_comp: Optional[Dict[frozenset, bool]] = None
                               ) -> bool:
        """True for an induction update whose value only feeds a loop test."""
        insns = lb.block.insns
        insn = insns[pos]
        m = (insn.mnem or "").lower()
        if m not in ("add", "sub", "inc", "dec", "mov", "movsxd", "movsx",
                     "movzx", "lea", "imul", "mul", "shl", "sal", "shr",
                     "sar", "and", "or", "xor"):
            return False
        ops = insn.ops
        if any(o.kind == "mem" for o in ops):
            return False
        if not self._writes_reg_direct(insn, "RAX"):
            return False
        cand_comps: List[Set[int]] = []
        comps_all = set(loop_comps)
        comp = loop_comps.get(lb.block.id)
        if comp:
            cand_comps.append(comp)
        else:
            # A preheader write only counts as loop induction setup when
            # some path already defines XMM0 inside the function.  Otherwise
            # XMM0 is just the incoming parameter; a loop that updates it in
            # place may be an integer-return counting loop.
            if writes_xmm0 is not None and lb.block.id in writes_xmm0:
                has_pre_xmm0 = writes_xmm0[lb.block.id]
            else:
                has_pre_xmm0 = any(
                    o.kind == "reg" and canon_reg(o.reg) == "XMM0"
                    for ins in lb.block.insns for o in ins.ops[:1])
            if not has_pre_xmm0 and pre_xmm is not None \
                    and lb.block.id in pre_xmm:
                has_pre_xmm0 = pre_xmm[lb.block.id]
            elif not has_pre_xmm0:
                seen: Set[int] = set()
                work = list(lb.block.pred)
                while work:
                    pid = work.pop()
                    if pid in seen or pid not in lifted or pid in comps_all:
                        continue
                    seen.add(pid)
                    pb = lifted[pid].block
                    if any(o.kind == "reg" and canon_reg(o.reg) == "XMM0"
                           for ins in pb.insns for o in ins.ops[:1]):
                        has_pre_xmm0 = True
                        break
                    work.extend(pb.pred)
            if has_pre_xmm0:
                for succ in lb.block.succ:
                    sc = loop_comps.get(succ)
                    if sc and sc not in cand_comps:
                        cand_comps.append(sc)
        for sc in cand_comps:
            key = frozenset(sc)
            ok = comp_fp.get(key) if comp_fp is not None else None
            if ok is None:
                ok = self._comp_tests_rax(sc, lifted) and \
                    self._comp_has_fp(sc, lifted, xmm_widths) and \
                    not self._comp_exit_uses_rax(sc, lifted)
                if comp_fp is not None:
                    comp_fp[key] = ok
            if not ok:
                continue
            fp_cond = comp_fp_cond.get(key) if comp_fp_cond is not None else None
            if fp_cond is None:
                fp_cond = self._comp_fp_branch_to_header(sc, lifted)
                if comp_fp_cond is not None:
                    comp_fp_cond[key] = fp_cond
            if not fp_cond:
                return True
            if store_fp_comp is not None and store_fp_comp.get(key, False):
                return True
        return False

    def _seed_inherited_xmm0(self, lifted: Dict[int, LiftedBlock],
                             entry_bid: int, width: int,
                             writes_xmm0: Dict[int, bool]) -> bool:
        """Materialize an incoming XMM0 argument for inherited returns.

        When a path reaches ret without writing XMM0, the ABI says it returns
        the incoming XMM0 value.  Its source must be the parameter slot already
        assigned to XMM0, not a newly invented trailing argument; otherwise
        the recovered signature shifts every later parameter and reads the
        wrong register.  Returns True when the entry seed was added.
        """
        if "XMM0" in self.xmm_params:
            return False
        slot = self._arg_slot.get("XMM0")
        if slot is None or slot >= self.abi.capacity:
            slot = self._fresh_param_slot()
            if slot >= self.abi.capacity:
                return False
            self._arg_slot["XMM0"] = slot
        block_writes: Dict[int, bool] = {}
        for bid, lb in lifted.items():
            has_call = any(
                (ins.mnem or "").lower().startswith("call")
                for ins in lb.block.insns) or any(
                isinstance(st, Return) and isinstance(st.value, Call)
                for st in lb.stmts)
            block_writes[bid] = bool(writes_xmm0.get(bid, False)) or has_call
        always_written: Dict[int, bool] = {
            bid: False for bid in lifted}
        for _ in range(len(lifted) + 2):
            changed = False
            for bid, lb in lifted.items():
                if not lb.block.pred:
                    val = block_writes.get(bid, False)
                else:
                    val = block_writes.get(bid, False) \
                        or all(always_written.get(p, False)
                               for p in lb.block.pred)
                if always_written[bid] != val:
                    always_written[bid] = val
                    changed = True
            if not changed:
                break
        inherited = any(
            not always_written.get(bid, False)
            for bid, lb in lifted.items()
            if any(isinstance(st, Return) for st in lb.stmts))
        if not inherited:
            return False
        param_var = self._float_param(slot, width)
        self.xmm_params["XMM0"] = param_var
        self._fp_known["XMM0"] = width
        self._xmm_reg_widths["XMM0"] = width
        self._xmm_seeded.add("XMM0")
        xmm_var = self._xmm_var("XMM0")
        entry_lb = lifted.get(entry_bid)
        if entry_lb is not None:
            seed = Assign(
                dst=Load(addr=AddrOf(target=xmm_var),
                         width=width, fp=True),
                src=param_var)
            entry_lb.stmts.insert(0, seed)
        return True

    def _fix_float_returns(self, lifted: Dict[int, LiftedBlock]) -> None:
        """
        Turn return <rax> into the xmm0 view when the function returns a float.

        The decision follows the last write to RAX or scalar XMM0 along the
        control-flow path reaching each ret block.  Looking only at the
        numerically largest instruction address is wrong: a cold side block
        can end after the ret address and still flow back through a merge block
        that writes RAX just before the ret.  A loop induction update in RAX
        (add eax, 1; cmp; jcc back) is not a return candidate: the loop can
        leave the real result in XMM0 while RAX still holds the counter.
        """
        if self.fp_ret_width == 128:
            return
        if self._classify_struct_ret_insns(self.fn.insns) in (
                "sse2", "sse_int"):
            return
        loop_comps = self._loop_components(lifted)
        xmm_widths = self._xmm_width_map(lifted)
        writes_xmm0: Dict[int, bool] = {}
        for bid, b in lifted.items():
            writes_xmm0[bid] = any(
                o.kind == "reg" and canon_reg(o.reg) == "XMM0"
                for ins in b.block.insns for o in ins.ops[:1])
        comp_bids: Set[int] = set()
        comp_fp: Dict[frozenset, bool] = {}
        comp_fp_cond: Dict[frozenset, bool] = {}
        for comp in loop_comps.values():
            comp_bids.update(comp)
            key = frozenset(comp)
            if key not in comp_fp:
                comp_fp[key] = (
                    self._comp_tests_rax(comp, lifted)
                    and self._comp_has_fp(comp, lifted, xmm_widths)
                    and not self._comp_exit_uses_rax(comp, lifted))
                comp_fp_cond[key] = self._comp_fp_branch_to_header(
                    comp, lifted)
        store_fp_comp: Dict[frozenset, bool] = {}
        has_rax_ret = self._has_explicit_rax_ret(lifted)
        if not has_rax_ret:
            for lb in lifted.values():
                insns = lb.block.insns
                if not any((ins.mnem or "").lower() == "ret"
                           for ins in insns):
                    continue
                if any(self._writes_reg_direct(ins, "RAX")
                       and ins.addr not in self._canary_addrs
                       for ins in insns):
                    has_rax_ret = True
                    break
                for pred in lb.block.pred:
                    if pred in comp_bids:
                        continue
                    plb = lifted.get(pred)
                    if plb is None:
                        continue
                    pred_fp = any(
                        self._ret_write_kind(ins, xmm_widths) is not None
                        and self._ret_write_kind(ins, xmm_widths)[0] == "F"
                        for ins in plb.block.insns)
                    if pred_fp:
                        continue
                    for ins in plb.block.insns:
                        if not self._writes_reg_direct(ins, "RAX") \
                                or ins.addr in self._canary_addrs:
                            continue
                        ops = ins.ops
                        m = (ins.mnem or "").lower()
                        zeroing = (
                            (m in ("mov", "xor", "sub")
                             and len(ops) >= 2 and ops[1].kind == "imm"
                             and ops[1].imm == 0)
                            or (m in ("xor", "sub") and len(ops) >= 2
                                and ops[0].kind == "reg"
                                and ops[1].kind == "reg"
                                and canon_reg(ops[0].reg)
                                == canon_reg(ops[1].reg)))
                        if not zeroing:
                            has_rax_ret = True
                            break
                    if has_rax_ret:
                        break
                if has_rax_ret:
                    break
        for comp in loop_comps.values():
            key = frozenset(comp)
            if key in store_fp_comp:
                continue
            store_fp_comp[key] = (
                bool(comp_fp.get(key, False))
                and self._comp_stores_xmm0(comp, lifted)
                and not has_rax_ret)
        # A loop whose integer accumulator in RAX is live across iterations
        # (read before written) while XMM0 is merely a per-iteration scratch
        # value (always written before any read) returns RAX.  Do not let the
        # later scratch XMM0 write at the end of the body masquerade as a
        # floating-point return value.
        int_ret_comp_bids: Set[int] = set()
        for comp in loop_comps.values():
            lb = lifted.get(next(iter(comp), -1))
            if lb is None:
                continue
            rax_carried = self._comp_reads_before_write(
                comp, lifted, "RAX")
            xmm0_carried = self._comp_reads_before_write(
                comp, lifted, "XMM0")
            strong_rax = False
            for bid in comp:
                lbi = lifted.get(bid)
                if lbi is None:
                    continue
                for ins in lbi.block.insns:
                    if ins.addr in getattr(self, "_canary_addrs", ()):
                        continue
                    if not self._writes_reg_direct(ins, "RAX"):
                        continue
                    m = (ins.mnem or "").lower()
                    ops = ins.ops
                    zeroing = (
                        (m in ("xor", "sub") and len(ops) >= 2
                         and ops[0].kind == "reg" and ops[1].kind == "reg"
                         and canon_reg(ops[0].reg) == "RAX"
                         and canon_reg(ops[1].reg) == "RAX")
                        or (m == "mov" and len(ops) >= 2
                            and ops[1].kind == "imm" and ops[1].imm == 0))
                    if not zeroing:
                        strong_rax = True
                        break
                if strong_rax:
                    break
            if rax_carried and strong_rax and not xmm0_carried:
                int_ret_comp_bids.update(comp)
        if int_ret_comp_bids:
            int_ret_blocks: Set[int] = set()
            skipped_fp_exit = False
            for bid, lb in lifted.items():
                if bid not in int_ret_comp_bids \
                        and not any(p in int_ret_comp_bids
                                   for p in lb.block.pred):
                    continue
                if bid not in int_ret_comp_bids:
                    # The loop exit may still materialise its floating
                    # result into XMM0 (e.g. movapd xmm0, xmm3) before ret.
                    exit_writes_fp = False
                    for ins in lb.block.insns:
                        wk = self._ret_write_kind(ins, xmm_widths)
                        if wk is not None and wk[0] == "F":
                            exit_writes_fp = True
                            break
                        for op in ins.ops[:1]:
                            if op.kind == "reg" \
                                    and canon_reg(op.reg) == "XMM0":
                                exit_writes_fp = True
                                break
                        if exit_writes_fp:
                            break
                    if exit_writes_fp:
                        skipped_fp_exit = True
                        continue
                int_ret_blocks.add(bid)
            if int_ret_blocks:
                for lb in lifted.values():
                    if lb.block.id not in int_ret_blocks:
                        continue
                    for i, stmt in enumerate(lb.stmts):
                        if not isinstance(stmt, Return):
                            continue
                        val = stmt.value
                        if val is None or self._is_rax_value(val) \
                                or (isinstance(val, Load) and val.fp
                                    and val.width in (32, 64)):
                            lb.stmts[i] = Return(self._reg_var("RAX"))
                if not skipped_fp_exit:
                    self.fp_ret_width = None
                    return
        pre_xmm: Dict[int, bool] = {}
        for bid, b in lifted.items():
            if bid in comp_bids:
                continue
            if writes_xmm0.get(bid):
                pre_xmm[bid] = True
                continue
            seen: Set[int] = set()
            work = list(b.block.pred)
            found = False
            while work:
                pid = work.pop()
                if pid in seen or pid not in lifted or pid in comp_bids:
                    continue
                seen.add(pid)
                if writes_xmm0.get(pid):
                    found = True
                    break
                work.extend(lifted[pid].block.pred)
            pre_xmm[bid] = found
        param_xmm_w = 0
        xp = getattr(self, "xmm_params", {}).get("XMM0")
        if xp is not None:
            name = getattr(xp, "name", "")
            if name.startswith("a") and name[1:].isdigit():
                pw = self.float_params.get(int(name[1:]) - 1)
                if pw in (32, 64):
                    param_xmm_w = pw
        force_int_fn = False
        seen_comps: Set[frozenset] = set()
        for comp in loop_comps.values():
            key = frozenset(comp)
            if key in seen_comps:
                continue
            seen_comps.add(key)
            if self._comp_rax_only_written(comp, lifted):
                force_int_fn = True
                break
        # A final RAX write used only as the address of a following store
        # (for example loading a global pointer, storing XMM0 through it,
        # then ret) is address bookkeeping, not the integer return value.
        ignore_rax_addr: Dict[int, Set[int]] = {}
        for bid, lb in lifted.items():
            insns = lb.block.insns
            last_write = -1
            for i, insn in enumerate(insns):
                m = (insn.mnem or "").lower()
                if (m == "call" and not self._call_is_noreturn(insn)) \
                        or self._writes_reg_direct(insn, "RAX"):
                    last_write = i
            if last_write < 0:
                continue
            # Only a helper-address load in the same block as the ret can
            # be bookkeeping for a following FP store; an address used by a
            # branch target or a call result may still be the live RAX value
            # of a later return block.
            if (insns[last_write].mnem or "").lower() == "call":
                continue
            if not insns or (insns[-1].mnem or "").lower() not in (
                    "ret", "retf", "iret", "iretq"):
                continue
            saw_addr = False
            other_read = False
            for insn in insns[last_write + 1:]:
                for o in insn.ops:
                    if o.kind == "reg" and canon_reg(o.reg) == "RAX":
                        other_read = True
                    elif o.kind == "mem" and o.mem is not None:
                        base = canon_reg(o.mem.base) if o.mem.base else ""
                        index = canon_reg(o.mem.index) if o.mem.index else ""
                        if base == "RAX" or index == "RAX":
                            saw_addr = True
            if saw_addr and not other_read:
                ignore_rax_addr[bid] = {insns[last_write].addr}
        local = {}
        local_strong_i: Dict[int, bool] = {}
        block_rax_write: Dict[int, bool] = {}
        last_rax_strong: Dict[int, bool] = {}
        block_has_ret: Dict[int, bool] = {}
        for bid, lb in lifted.items():
            kind = None
            strong_i = False
            saw_rax_write = False
            saw_strong_rax = False
            saw_ret = False
            ignored_rax = ignore_rax_addr.get(bid, set())
            for pos, insn in enumerate(lb.block.insns):
                m = (insn.mnem or "").lower()
                if m == "ret":
                    saw_ret = True
                if insn.addr in self._canary_addrs \
                        or insn.addr in ignored_rax:
                    continue
                if m == "call":
                    if self._call_is_noreturn(insn):
                        continue
                    saw_rax_write = True
                    saw_strong_rax = False
                elif self._writes_reg_direct(insn, "RAX"):
                    saw_rax_write = True
                    ops = insn.ops
                    zeroing = (
                        (m in ("xor", "sub") and len(ops) >= 2
                         and ops[0].kind == "reg"
                         and ops[1].kind == "reg"
                         and canon_reg(ops[0].reg) == "RAX"
                         and canon_reg(ops[1].reg) == "RAX")
                        or (m == "mov" and len(ops) >= 2
                            and ops[1].kind == "imm"
                            and ops[1].imm == 0))
                    saw_strong_rax = not zeroing
                if m == "call" and insn.addr in self._call_ret_kind:
                    kind = self._call_ret_kind[insn.addr]
                    strong_i = False
                    continue
                if self._is_loop_counter_write(
                        lb, pos, loop_comps, lifted, xmm_widths,
                        writes_xmm0, pre_xmm, comp_fp, comp_fp_cond,
                        store_fp_comp):
                    continue
                wk = self._ret_write_kind(insn, xmm_widths)
                if bid in int_ret_comp_bids and wk is not None \
                        and wk[0] == "F":
                    wk = None
                if wk is not None:
                    kind = wk
                    if wk[0] == "I":
                        ops = insn.ops
                        zeroing = (
                            (m in ("xor", "sub") and len(ops) >= 2
                             and ops[0].kind == "reg"
                             and ops[1].kind == "reg"
                             and canon_reg(ops[0].reg) == "RAX"
                             and canon_reg(ops[1].reg) == "RAX")
                            or (m == "mov" and len(ops) >= 2
                                and ops[1].kind == "imm"
                                and ops[1].imm == 0))
                        strong_i = not zeroing
                    else:
                        strong_i = False
            local[bid] = kind
            local_strong_i[bid] = strong_i
            block_rax_write[bid] = saw_rax_write
            last_rax_strong[bid] = saw_strong_rax
            block_has_ret[bid] = saw_ret
        entry_bid = next((bid for bid, lb in lifted.items()
                          if lb.block.start == self.fn.start), None)
        strong_reaches: Dict[int, bool] = {bid: False for bid in lifted}
        for _ in range(len(lifted) + 2):
            changed = False
            for bid, lb in lifted.items():
                lk = local.get(bid)
                if isinstance(lk, tuple) and lk[0] == "I":
                    st = bool(local_strong_i.get(bid))
                elif isinstance(lk, tuple) and lk[0] == "F":
                    st = False
                else:
                    entry_unset = (
                        entry_bid is not None and entry_bid != bid
                        and entry_bid in lb.block.pred
                        and not block_rax_write.get(entry_bid, False))
                    if entry_unset:
                        st = False
                    else:
                        st = any(strong_reaches.get(p, False)
                                 for p in lb.block.pred)
                if strong_reaches[bid] != st:
                    strong_reaches[bid] = st
                    changed = True
            if not changed:
                break
        block_tests_rax: Dict[int, bool] = {}
        for bid, lb in lifted.items():
            block_tests_rax[bid] = False
            for ins in lb.block.insns:
                m = (ins.mnem or "").lower()
                if m not in ("cmp", "test"):
                    continue
                if any(o.kind == "reg" and canon_reg(o.reg) == "RAX"
                       for o in ins.ops):
                    block_tests_rax[bid] = True
                    break
        entry_live_rax: Dict[int, bool] = {bid: False for bid in lifted}
        entry_rax_tested: Dict[int, bool] = {bid: False for bid in lifted}
        for _ in range(len(lifted) + 2):
            changed = False
            for bid, lb in lifted.items():
                preds = lb.block.pred
                if not preds:
                    val = (bid == entry_bid
                           and not block_has_ret.get(bid, False)
                           and block_rax_write.get(bid, False)
                           and last_rax_strong.get(bid, False))
                    tested = False
                elif block_rax_write.get(bid):
                    val = False
                    tested = False
                else:
                    val = any(entry_live_rax.get(p, False) for p in preds)
                    tested = bool(val) and (
                        block_tests_rax.get(bid, False)
                        or any(entry_rax_tested.get(p, False)
                               and entry_live_rax.get(p, False)
                               for p in preds))
                if entry_live_rax[bid] != val:
                    entry_live_rax[bid] = val
                    changed = True
                if entry_rax_tested[bid] != tested:
                    entry_rax_tested[bid] = tested
                    changed = True
            if not changed:
                break
        fp_write_block: Dict[int, bool] = {}
        for bid, lb in lifted.items():
            fp_write_block[bid] = False
            for ins in lb.block.insns:
                wk = self._ret_write_kind(ins, xmm_widths)
                if wk is not None and wk[0] == "F":
                    fp_write_block[bid] = True
                    break
        zero_fp_ret_blocks: Set[int] = set()
        for bid, lb in lifted.items():
            if bid in comp_bids or block_rax_write.get(bid, False):
                continue
            has_zero = False
            other_xmm = False
            for ins in lb.block.insns:
                m = (ins.mnem or "").lower()
                ops = ins.ops
                if m in ("pxor", "xorps", "xorpd", "xor") and len(ops) >= 2 \
                        and ops[0].kind == "reg" \
                        and canon_reg(ops[0].reg) == "XMM0" \
                        and ops[1].kind == "reg" \
                        and canon_reg(ops[1].reg) == "XMM0":
                    has_zero = True
                elif self._ret_write_kind(ins, xmm_widths) is not None \
                        or (ops and ops[0].kind == "reg"
                            and canon_reg(ops[0].reg) == "XMM0"):
                    other_xmm = True
            if not has_zero or other_xmm:
                continue
            succs = [s for s in lb.block.succ if s in lifted]
            if succs:
                ok = all(
                    not block_rax_write.get(s, False)
                    and any(isinstance(st, Return)
                            for st in lifted[s].stmts)
                    for s in succs)
            else:
                ok = not block_rax_write.get(bid, False) and any(
                    isinstance(st, Return) for st in lb.stmts)
            if ok:
                zero_fp_ret_blocks.add(bid)
                fp_write_block[bid] = True
        fp_live: Dict[int, bool] = {bid: False for bid in lifted}
        for _ in range(len(lifted) + 2):
            changed = False
            for bid, lb in lifted.items():
                preds = lb.block.pred
                if not preds:
                    val = (param_xmm_w in (32, 64)
                           or fp_write_block.get(bid, False))
                else:
                    val = fp_write_block.get(bid, False) or any(
                        fp_live.get(p, False) for p in preds)
                if fp_live[bid] != val:
                    fp_live[bid] = val
                    changed = True
            if not changed:
                break

        # Track whether the last XMM0 write is an unconsumed FP result.
        # A store from XMM0 marks the value as a loop residue candidate here;
        # explicit FP return paths (fp_explicit_ret below) still prove the
        # declared return ABI even when the same value was also stored.
        fp_pending_effect: Dict[int, Optional[bool]] = {}
        for bid, lb in lifted.items():
            saw_write = False
            consumed = False
            consumed_in = False
            for ins in lb.block.insns:
                wk = self._ret_write_kind(ins, xmm_widths)
                if wk is not None and wk[0] == "F":
                    saw_write = True
                    consumed = False
                ops = ins.ops
                if ops and ops[0].kind == "mem" and any(
                        o.kind == "reg" and canon_reg(o.reg) == "XMM0"
                        for o in ops[1:]):
                    if saw_write:
                        consumed = True
                    else:
                        consumed_in = True
            if saw_write:
                fp_pending_effect[bid] = not consumed
            elif consumed_in:
                fp_pending_effect[bid] = False
            else:
                fp_pending_effect[bid] = None
        fp_pending: Dict[int, bool] = {bid: False for bid in lifted}
        for _ in range(len(lifted) + 2):
            changed = False
            for bid, lb in lifted.items():
                eff = fp_pending_effect.get(bid)
                if eff is not None:
                    val = bool(eff)
                elif not lb.block.pred:
                    val = False
                else:
                    val = all(fp_pending.get(p, False)
                              for p in lb.block.pred)
                if fp_pending[bid] != val:
                    fp_pending[bid] = val
                    changed = True
            if not changed:
                break

        entry_rax_int: Dict[int, bool] = {
            bid: bool(entry_live_rax.get(bid, False))
                 and bool(entry_rax_tested.get(bid, False))
                 and not fp_write_block.get(bid, False)
                 and not fp_pending.get(bid, False)
            for bid in lifted}
        if force_int_fn:
            rax_var = self._reg_var("RAX")
            for lb in lifted.values():
                for i, s in enumerate(lb.stmts):
                    if not isinstance(s, Return):
                        continue
                    val = s.value
                    if isinstance(val, Call):
                        continue
                    if val is None or self._is_rax_value(val) \
                            or (isinstance(val, Load) and val.fp
                                and val.width in (32, 64)):
                        lb.stmts[i] = Return(rax_var)
            self.fp_ret_width = None
            return

        def join(vals):
            vals = [v for v in vals if v is not None]
            if not vals:
                return None
            if all(v == vals[0] for v in vals):
                return vals[0]
            return ("U", 0)

        if any(entry_rax_int.values()):
            rax_var = self._reg_var("RAX")
            for lb in lifted.values():
                if not entry_rax_int.get(lb.block.id, False):
                    continue
                for i, s in enumerate(lb.stmts):
                    if not isinstance(s, Return):
                        continue
                    val = s.value
                    if isinstance(val, Call):
                        continue
                    if val is None or self._is_rax_value(val) \
                            or (isinstance(val, Load) and val.fp
                                and val.width in (32, 64)):
                        lb.stmts[i] = Return(rax_var)

        explicit_fp_widths: List[int] = []
        call_fp_widths: List[int] = []
        for lb in lifted.values():
            for s in lb.stmts:
                if not isinstance(s, Return):
                    continue
                if isinstance(s.value, Load) and s.value.fp \
                        and s.value.width in (32, 64):
                    explicit_fp_widths.append(s.value.width)
                elif isinstance(s.value, Call) \
                        and getattr(s.value, "fp_width", 0) in (32, 64):
                    call_fp_widths.append(s.value.fp_width)
        evidence_fp = any(isinstance(k, tuple) and k[0] == "F"
                          for k in local.values()) \
            or bool(zero_fp_ret_blocks) \
            or bool(explicit_fp_widths) or bool(call_fp_widths)
        fp_width_choice = next(
            (k[1] for k in local.values()
             if isinstance(k, tuple) and k[0] == "F"
             and k[1] in (32, 64)), None)
        if explicit_fp_widths and len(set(explicit_fp_widths)) == 1:
            # The lifted return value already followed the actual CFG path;
            # prefer it over an intermediate block's write that is later
            # widened (for example movss pair then movq into XMM0).
            fp_width_choice = explicit_fp_widths[0]
        elif call_fp_widths and len(set(call_fp_widths)) == 1:
            # A tail/return call carries the callee's exact return width;
            # intermediate scalar setup in earlier blocks must not override it.
            fp_width_choice = call_fp_widths[0]
        elif fp_width_choice is None and explicit_fp_widths:
            fp_width_choice = explicit_fp_widths[0]
        elif fp_width_choice is None and call_fp_widths:
            fp_width_choice = call_fp_widths[0]
        elif fp_width_choice is None and zero_fp_ret_blocks:
            fp_width_choice = 64
        # A predecessor that writes XMM0 and falls into a ret block without
        # touching RAX proves the function returns a float.  Other paths of
        # the same function may end in a bare ret while RAX only carries a
        # loop counter; the XMM0 path still fixes the declared ABI.
        fp_explicit_ret = False
        for bid, lb in lifted.items():
            if not any(isinstance(s, Return) for s in lb.stmts):
                continue
            if block_rax_write.get(bid, False):
                continue
            if fp_write_block.get(bid, False):
                fp_explicit_ret = True
                break
            for p in lb.block.pred:
                if p in comp_bids:
                    continue
                if fp_write_block.get(p, False) \
                        and not block_rax_write.get(p, False):
                    fp_explicit_ret = True
                    break
            if fp_explicit_ret:
                break
        if fp_explicit_ret and not has_rax_ret and not force_int_fn \
                and not self._x87_return:
            width = fp_width_choice if fp_width_choice in (32, 64) \
                else (param_xmm_w if param_xmm_w in (32, 64) else None)
            if width in (32, 64):
                target = self._xmm_var("XMM0")
                if param_xmm_w not in (32, 64) and entry_bid is not None:
                    # Some return paths reach ret without writing XMM0 at
                    # all: they return the incoming floating argument.  It
                    # was invisible to instruction-local parameter scans.
                    if self._seed_inherited_xmm0(
                            lifted, entry_bid, width, writes_xmm0):
                        param_xmm_w = width
                for lb in lifted.values():
                    for i, s in enumerate(lb.stmts):
                        if not isinstance(s, Return):
                            continue
                        if isinstance(s.value, Call):
                            if getattr(s.value, "fp_width", 0) not in (32, 64):
                                s.value.fp_width = width
                            continue
                        if s.value is None or self._is_rax_value(s.value) \
                                or (isinstance(s.value, Load) \
                                    and s.value.fp) \
                                or (isinstance(s.value, Var) \
                                    and not s.value.is_param):
                            lb.stmts[i] = Return(Load(
                                addr=AddrOf(target=target),
                                width=width, fp=True))
                self.fp_ret_width = width
                return
        seed_f = ("F", param_xmm_w) if param_xmm_w and evidence_fp \
            and not self._x87_return else None
        entry_bid = next((bid for bid, lb in lifted.items()
                          if lb.block.start == self.fn.start), None)
        entry = {bid: None for bid in lifted}
        for _ in range(len(lifted) + 2):
            changed = False
            for bid, lb in lifted.items():
                preds = lb.block.pred
                if not preds:
                    st = seed_f if bid == entry_bid else None
                else:
                    st = join([local.get(p) if local.get(p) is not None
                               else entry.get(p) for p in preds])
                if entry[bid] != st:
                    entry[bid] = st
                    changed = True
            if not changed:
                break

        # An entry shortcut that merges directly with the loop return block
        # gives that ret a conflicting integer/floating state on purpose.
        # Prefer the integer view for the whole function so the shortcut
        # cannot read a stale XMM0.
        early_conflict = False
        if entry_bid is not None:
            for bid, lb in lifted.items():
                if entry_bid not in lb.block.pred:
                    continue
                if not any(isinstance(s, Return) for s in lb.stmts):
                    continue
                st = local.get(bid)
                if st is None:
                    st = entry.get(bid)
                store_fp_ret = any(
                    p in loop_comps
                    and store_fp_comp.get(frozenset(loop_comps[p]), False)
                    for p in lb.block.pred)
                if isinstance(st, tuple) and st[0] == "U" \
                        and len(lb.block.pred) > 1 \
                        and block_rax_write.get(entry_bid, False) \
                        and not fp_write_block.get(entry_bid, False) \
                        and not fp_pending.get(bid, False) \
                        and not store_fp_ret:
                    early_conflict = True
                    break
        if early_conflict:
            rax_var = self._reg_var("RAX")
            for lb in lifted.values():
                for i, s in enumerate(lb.stmts):
                    if not isinstance(s, Return):
                        continue
                    val = s.value
                    if isinstance(val, Call):
                        continue
                    if val is None or self._is_rax_value(val) \
                            or (isinstance(val, Load) and val.fp
                                and val.width in (32, 64)):
                        lb.stmts[i] = Return(rax_var)
            self.fp_ret_width = None
            return

        rewrote_width = None
        for lb in lifted.values():
            if entry_rax_int.get(lb.block.id, False):
                continue
            st = local.get(lb.block.id)
            if st is None:
                st = entry.get(lb.block.id)
            is_fp_state = isinstance(st, tuple) and st[0] == "F"
            ignored_rax = ignore_rax_addr.get(lb.block.id, set())
            has_return_write = any(
                o.kind == "reg" and canon_reg(o.reg) in ("RAX", "XMM0")
                and ins.addr not in ignored_rax
                and ins.addr not in self._canary_addrs
                for ins in lb.block.insns for o in ins.ops[:1])
            entry_fp_shortcut = (
                entry_bid is not None and entry_bid in lb.block.pred
                and not block_rax_write.get(entry_bid, False)
                and param_xmm_w in (32, 64))
            bare_ret = local.get(lb.block.id) is None \
                and not has_return_write \
                and not strong_reaches.get(lb.block.id, False) \
                and not entry_rax_int.get(lb.block.id, False) \
                and fp_live.get(lb.block.id, False) \
                and any(isinstance(s, Return) for s in lb.stmts)
            addr_ret = bool(ignored_rax) and not self._x87_return \
                and local.get(lb.block.id) is None \
                and fp_live.get(lb.block.id, False) \
                and any(isinstance(s, Return) for s in lb.stmts)
            bare_state = st is None or (
                isinstance(st, tuple) and st[0] == "U")
            if not is_fp_state and not addr_ret and not (
                    bare_ret and (
                        entry_fp_shortcut
                        or (bare_state and evidence_fp
                            and fp_width_choice in (32, 64)))):
                continue
            if addr_ret and not is_fp_state:
                width = param_xmm_w if param_xmm_w in (32, 64) \
                    else fp_width_choice
            else:
                width = st[1] if is_fp_state and st[1] in (32, 64) \
                    else (param_xmm_w if entry_fp_shortcut
                          else fp_width_choice)
            if width not in (32, 64):
                continue
            target = self._xmm_var("XMM0")
            changed_block = False
            for i, s in enumerate(lb.stmts):
                if not isinstance(s, Return):
                    continue
                val = s.value
                if isinstance(val, Call):
                    if getattr(val, "fp_width", 0) not in (32, 64) \
                            and width in (32, 64):
                        val.fp_width = width
                        changed_block = True
                    continue
                if val is None or self._is_rax_value(val) \
                        or (isinstance(val, Var) and val.key.startswith("stk:")):
                    lb.stmts[i] = Return(Load(addr=AddrOf(target=target),
                                              width=width, fp=True))
                    changed_block = True
                elif isinstance(val, Load) and val.fp:
                    if val.width not in (32, 64):
                        val.width = width
                        changed_block = True
                    continue
            if changed_block:
                rewrote_width = width
        if rewrote_width is None and (explicit_fp_widths or call_fp_widths):
            rewrote_width = (explicit_fp_widths or call_fp_widths)[0]
        if rewrote_width is not None:
            self.fp_ret_width = rewrote_width
            if entry_bid is not None:
                self._seed_inherited_xmm0(
                    lifted, entry_bid, rewrote_width, writes_xmm0)
            target = self._xmm_var("XMM0")
            for lb in lifted.values():
                if entry_rax_int.get(lb.block.id, False):
                    continue
                for i, s in enumerate(lb.stmts):
                    if isinstance(s, Return) and s.value is not None \
                            and self._is_rax_value(s.value):
                        lb.stmts[i] = Return(Load(
                            addr=AddrOf(target=target),
                            width=rewrote_width, fp=True))

    @staticmethod
    def _expr_walk(e: Optional[Expr]):
        """Yield an expression and all of its sub-expressions."""
        if e is None:
            return
        stack = [e]
        while stack:
            cur = stack.pop()
            if cur is None:
                continue
            yield cur
            if isinstance(cur, Binary):
                stack.extend((cur.left, cur.right))
            elif isinstance(cur, Unary):
                stack.append(cur.arg)
            elif isinstance(cur, Cast):
                stack.append(cur.arg)
            elif isinstance(cur, Load):
                stack.append(cur.addr)
            elif isinstance(cur, AddrOf):
                stack.append(cur.target)
            elif isinstance(cur, Select):
                stack.extend((cur.cond, cur.a, cur.b))
            elif isinstance(cur, Call):
                stack.extend(cur.args)
                if cur.target_expr is not None:
                    stack.append(cur.target_expr)
                stack.extend(cur.refs)

    @classmethod
    def _expr_contains(cls, root: Optional[Expr], needle: Optional[Expr]) -> bool:
        if root is None or needle is None:
            return False
        for node in cls._expr_walk(root):
            if node == needle:
                return True
        return False

    @classmethod
    def _expr_has_binop(cls, e: Optional[Expr], ops) -> bool:
        for node in cls._expr_walk(e):
            if isinstance(node, Binary) and node.op in ops:
                return True
        return False

    @classmethod
    def _expr_has_call(cls, e: Optional[Expr], prefix: str) -> bool:
        for node in cls._expr_walk(e):
            if isinstance(node, Call) and node.target.startswith(prefix):
                return True
        return False

    @staticmethod
    def _strip_casts(e: Optional[Expr]) -> Optional[Expr]:
        while isinstance(e, Cast) and not getattr(e, "fp", False):
            e = e.arg
        return e

    @classmethod
    def _is_simple_i128_half(cls, e: Optional[Expr]) -> bool:
        e = cls._strip_casts(e)
        if isinstance(e, (Var, Const, Load, Global, AddrOf)):
            return True
        if isinstance(e, Binary) and e.op in ("+", "-") \
                and (isinstance(e.right, Const)
                     and cls._is_simple_i128_half(e.left)):
            return True
        return False

    @classmethod
    def _is_divmod_pair(cls, lo: Optional[Expr], hi: Optional[Expr]) -> bool:
        lo = cls._strip_casts(lo)
        hi = cls._strip_casts(hi)
        if not (isinstance(lo, Binary) and isinstance(hi, Binary)):
            return False
        if {lo.op, hi.op} != {"/", "%"}:
            return False
        a = cls._strip_casts(lo.left)
        b = cls._strip_casts(lo.right)
        c = cls._strip_casts(hi.left)
        d = cls._strip_casts(hi.right)
        return (a == c and b == d) or (a == d and b == c)

    def _is_i128_pair(self, lo: Optional[Expr], hi: Optional[Expr],
                      raw_strong: bool, raw_ret_pair: bool) -> bool:
        """Whether RAX=lo and RDX=hi look like one returned 128-bit integer."""
        if lo is None or hi is None:
            return False
        if not (raw_strong or raw_ret_pair):
            return False
        if isinstance(hi, Var) and hi.key.startswith("reg:"):
            return False
        same_simple = (hi == lo and self._is_simple_i128_half(hi))
        if hi == lo and not same_simple:
            return False
        if not same_simple and self._expr_contains(lo, hi):
            return False
        if self._is_divmod_pair(lo, hi):
            return False
        if self._expr_has_call(hi, "__mulhi_"):
            return True
        # 128-bit add/sub/neg carry chains put an unsigned comparison in RDX.
        if self._expr_has_binop(hi, ("+", "-")):
            for node in self._expr_walk(hi):
                if isinstance(node, Binary) and node.op in ("<", ">", "<=", ">="):
                    if not getattr(node, "fp", False):
                        return True
        # Bitwise 128-bit operations mirror the same operation on both halves.
        lo_t = self._strip_casts(lo)
        hi_t = self._strip_casts(hi)
        if isinstance(lo_t, Binary) and isinstance(hi_t, Binary) \
                and lo_t.op == hi_t.op and lo_t.op in ("|", "&", "^"):
            return True
        if isinstance(lo_t, Unary) and isinstance(hi_t, Unary) \
                and lo_t.op == hi_t.op and lo_t.op in ("~", "-"):
            return True
        if isinstance(lo_t, Select) and isinstance(hi_t, Select):
            return True
        if raw_strong and (self._expr_has_binop(lo, ("<<", ">>"))
                           or self._expr_has_binop(hi, ("<<", ">>"))):
            return True
        if self._is_simple_i128_half(lo) and self._is_simple_i128_half(hi):
            return True
        if raw_ret_pair:
            # Two independent computed halves loaded into RAX:RDX without a
            # call between them (for example returning a 16-byte integer
            # aggregate).  Reject unresolved physical-register placeholders
            # and calls, whose caller-saved outputs are not one value.
            bad = False
            for node in list(self._expr_walk(lo)) + list(self._expr_walk(hi)):
                if isinstance(node, Call) and (
                        node.addr or getattr(node, "site", 0)
                        or getattr(node, "indirect", False)
                        or getattr(node, "target_expr", None) is not None):
                    bad = True
                    break
                if isinstance(node, Var) and node.key.startswith("reg:"):
                    bad = True
                    break
            if not bad:
                return True
        return False

    @staticmethod
    def _half_used_as_address(target: Optional[Expr],
                              lifted: Dict[int, "LiftedBlock"]) -> bool:
        """True when target is dereferenced or taken as an address.

        A dead reload into RDX before a lock instruction can leave a pointer
        copy as the apparent high half of a 128-bit return.  Such a copy is
        used as a memory base, unlike a genuine high limb returned in RDX.
        """
        if target is None:
            return False

        def has_target(e: Optional[Expr]) -> bool:
            return e is not None and any(n == target for n in walk_expr(e))

        def expr_uses_address(e: Optional[Expr]) -> bool:
            for node in walk_expr(e):
                if isinstance(node, Load) and has_target(node.addr):
                    return True
                if isinstance(node, AddrOf) and has_target(node.target):
                    return True
            return False

        def walk_obj(obj) -> bool:
            if obj is None:
                return False
            if isinstance(obj, Expr):
                return expr_uses_address(obj)
            if is_dataclass(obj):
                for f in fields(obj):
                    if walk_obj(getattr(obj, f.name)):
                        return True
                return False
            if isinstance(obj, (list, tuple)):
                return any(walk_obj(item) for item in obj)
            return False

        for lb in lifted.values():
            if walk_obj(lb.stmts):
                return True
        return False

    @staticmethod
    def _ins_is_atomic_mem(ins: Insn, m: str) -> bool:
        """True for an atomic read-modify-write with a memory destination."""
        ops = ins.ops
        return bool(ops and ops[0].kind == "mem"
                    and m in ("xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b",
                              "xchg"))

    def _i128_raw_scan(self, cfg: CFG) -> Tuple[bool, bool]:
        """Cheap instruction-level evidence for a 128-bit return pair."""
        strong = False
        ret_pair = False
        saw_cmpxchg16b = False
        wr: Dict[int, Tuple[bool, bool]] = {}
        tail_store_map: Dict[int, bool] = {}
        for blk in cfg.blocks.values():
            wr_rax = wr_rdx = False
            blk_tail = False
            for ins in blk.insns:
                m = self._mnem(ins)
                ops = ins.ops
                if m == "call":
                    # Caller-saved RAX/RDX writes before a call do not survive
                    # into the return value unless the call itself is 128-bit.
                    wr_rax = wr_rdx = False
                    blk_tail = False
                    if ops and ops[0].kind == "imm":
                        tgt = ops[0].imm
                        nm = self.image.name_at(tgt) or ""
                        if not nm:
                            nm = self._import_raw_name(tgt) or ""
                        base = nm[:-4] if nm.endswith("@plt") else nm
                        if base in HELPER_RET128:
                            strong = True
                        else:
                            pa = self._probe_local_target(tgt)
                            if pa is None and base:
                                pa = self._local_defined_symbol_addr(base)
                            if pa is not None \
                                    and self._probe_target_ret_128(pa):
                                strong = True
                    continue
                if m in ("adc", "sbb") and ops and ops[0].kind == "reg":
                    if canon_reg(ops[0].reg) in ("RAX", "RDX"):
                        strong = True
                elif m == "mul":
                    if not (ops and ops[0].width == 8):
                        strong = True
                elif m == "imul" and len(ops) == 1:
                    if not (ops and ops[0].width == 8):
                        strong = True
                elif m == "jmp" and ops and ops[0].kind == "imm":
                    tgt = ops[0].imm
                    nm = self.image.name_at(tgt) or ""
                    if not nm:
                        nm = self._import_raw_name(tgt) or ""
                    base = nm[:-4] if nm.endswith("@plt") else nm
                    if base in HELPER_RET128:
                        strong = True
                    else:
                        pa = self._probe_local_target(tgt)
                        if pa is None and base:
                            pa = self._local_defined_symbol_addr(base)
                        if pa is not None \
                                and self._probe_target_ret_128(pa):
                            strong = True
                single_div = (m in ("div", "idiv") and len(ops) == 1
                              and bool(ops) and ops[0].width != 8)
                reads = set(self._operand_read_regs(ops))
                if ops and ops[0].kind == "reg" and m in self.READ_MODIFY:
                    reads.add(canon_reg(ops[0].reg))
                if m in ("pcmpestri", "pcmpestrm"):
                    reads.add("RAX")
                    reads.add("RDX")
                elif m == "maskmovdqu":
                    reads.add("RDI")
                implicit_pair = m == "cmpxchg16b" and bool(ops) \
                    and ops[0].kind == "mem"
                if implicit_pair:
                    saw_cmpxchg16b = True
                insn_writes = self._insn_reads_writes(ins)[1]
                writes_rdx = "RDX" in insn_writes or implicit_pair
                reads_rdx_copy = (
                    m in ("mov", "movzx", "movsx", "movsxd")
                    and len(ops) == 2
                    and ops[0].kind == "reg" and ops[1].kind == "reg"
                    and ops[0].reg and ops[1].reg
                    and canon_reg(ops[1].reg) == "RDX"
                    and canon_reg(ops[0].reg) in
                        ("RBX", "RBP", "R12", "R13", "R14", "R15"))
                if "RDX" in reads and not writes_rdx \
                        and not reads_rdx_copy:
                    wr_rdx = False
                    blk_tail = False
                elif wr_rdx and not writes_rdx \
                        and self._ins_is_atomic_mem(ins, m):
                    blk_tail = True
                if "fs:" in (ins.op_str or "").lower() \
                        and ("RDX" in reads or writes_rdx):
                    # Stack canary comparison reuses RDX as scratch; it is
                    # not the high half of a 128-bit return value.
                    wr_rdx = False
                    blk_tail = False
                if "RAX" in insn_writes or implicit_pair:
                    wr_rax = True
                if writes_rdx and "fs:" not in (ins.op_str or "").lower():
                    wr_rdx = True
                    blk_tail = False
                if single_div:
                    wr_rdx = False
                    blk_tail = False
            wr[blk.id] = (wr_rax, wr_rdx)
            tail_store_map[blk.id] = blk_tail
        tail_store = False
        for blk in cfg.blocks.values():
            if blk.term in ("ret", "retf", "iret", "iretq"):
                if all(wr.get(blk.id, (False, False))):
                    ret_pair = True
                    if tail_store_map.get(blk.id) or any(
                            tail_store_map.get(p) for p in blk.pred):
                        tail_store = True
                elif blk.pred:
                    # O0 emits small branch arms that both load RAX:RDX and
                    # jump to an epilogue block containing only ret/pop.
                    if any(all(wr.get(p, (False, False))) for p in blk.pred):
                        ret_pair = True
                        if tail_store_map.get(blk.id) or any(
                                tail_store_map.get(p) for p in blk.pred):
                            tail_store = True
        self._i128_rdx_tail_atomic = tail_store
        self._has_cmpxchg16b = saw_cmpxchg16b
        return strong, ret_pair

    def _call_uses_rdx_after(self, insn: Insn) -> bool:
        """Whether code after a call consumes RDX before overwriting it."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return False
        start = -1
        for i, cur in enumerate(blk.insns):
            if cur.addr == insn.addr:
                start = i
                break
        if start < 0:
            return False
        rmw = {"add", "sub", "adc", "sbb", "and", "or", "xor", "shl", "shr",
               "sar", "sal", "rol", "ror", "rcl", "rcr", "inc", "dec",
               "neg", "not", "imul", "xadd"}
        for cur in blk.insns[start + 1:]:
            m = self._mnem(cur)
            ops = cur.ops
            if m in ("ret", "retf", "iret", "iretq", "jmp", "ljmp"):
                return False
            if m.startswith("j"):
                return False
            if m == "call":
                return False
            if m in ("cmp", "test", "bt", "push"):
                if any(canon_reg(r) == "RDX"
                       for r in self._operand_read_regs(ops)):
                    return True
                continue
            if ops and ops[0].kind == "reg":
                dst = canon_reg(ops[0].reg)
                if dst == "RDX":
                    if m in rmw:
                        return True
                    return False
                if any(canon_reg(r) == "RDX"
                       for r in self._operand_read_regs(ops[1:])):
                    return True
            elif any(canon_reg(r) == "RDX"
                     for r in self._operand_read_regs(ops)):
                return True
        return False

    def _local_defined_symbol_addr(self, name: str) -> Optional[int]:
        """Executable VA of a symbol defined in this image (not an import)."""
        if not name:
            return None
        base = name[:-4] if name.endswith("@plt") else name
        for table in (self.image.symbols, self.image.exports):
            for va, nm in table.items():
                if nm == base and self.image.is_executable(va):
                    return va
        return None

    def _probe_target_ret_128(self, addr: Optional[int]) -> bool:
        """Lightweight 128-bit return probe for a local direct call target."""
        if addr is None:
            return False
        addr = self._probe_code_addr(addr)
        cache = getattr(self, "_ret128_cache", None)
        if cache is not None and addr in cache:
            return cache[addr]
        active = getattr(self, "_ret128_probe_active", None)
        if active is None:
            active = set()
            self._ret128_probe_active = active
        if addr in active:
            return False
        active.add(addr)
        try:
            return self._probe_target_ret_128_inner(addr)
        finally:
            active.discard(addr)

    def _probe_target_ret_128_inner(self, addr: int) -> bool:
        cache = getattr(self, "_ret128_cache", None)
        size = self.image.symbol_sizes.get(addr, 0)
        had_size = 0 < size <= 8192
        if not had_size:
            size = 512
        end = addr + size
        va = addr
        saw_rax = saw_rdx = False
        strong = False
        rdx_written = False
        rdx_consumed = False
        steps = 0
        while va < end and steps < 1024:
            ins = self.dis.decode_one(va)
            if ins is None:
                break
            steps += 1
            m = self._mnem(ins)
            ops = ins.ops
            if m in ("call", "jmp") and ops and ops[0].kind == "imm":
                tgt = ops[0].imm
                nm = self.image.name_at(tgt) or ""
                if not nm:
                    nm = self._import_raw_name(tgt) or ""
                base = nm[:-4] if nm.endswith("@plt") else nm
                if base in HELPER_RET128:
                    strong = True
                else:
                    pa = self._probe_local_target(tgt)
                    if pa is None and base:
                        pa = self._local_defined_symbol_addr(base)
                    if pa is not None and pa != addr \
                            and self._probe_target_ret_128(pa):
                        strong = True
            single_div = (m in ("div", "idiv") and len(ops) == 1
                          and bool(ops) and ops[0].width != 8)
            # Calls clobber argument registers but are handled through the
            # target-return probe above rather than as a direct write here.
            insn_writes = set() if m == "call" \
                else self._insn_reads_writes(ins)[1]
            writes_rdx = "RDX" in insn_writes
            reads = set(self._operand_read_regs(ops))
            if ops and ops[0].kind == "reg" and m in self.READ_MODIFY:
                reads.add(canon_reg(ops[0].reg))
            if "RDX" in reads and rdx_written and not writes_rdx:
                rdx_consumed = True
            if "RAX" in insn_writes:
                saw_rax = True
            if writes_rdx:
                saw_rdx = True
                rdx_written = True
                rdx_consumed = False
            if "fs:" in (ins.op_str or "").lower() \
                    and ("RDX" in reads or writes_rdx):
                # Stack canary comparison reuses RDX as scratch, not as the
                # high half of a 128-bit return value.
                rdx_consumed = True
            if single_div:
                # div/idiv leaves the remainder in RDX, not a return high half.
                rdx_consumed = True
            va = ins.end
            if not had_size and m in ("ret", "retf", "iret", "iretq"):
                break
        out = bool(strong or (saw_rax and saw_rdx and not rdx_consumed))
        if cache is not None:
            cache[addr] = out
        return out

    @staticmethod
    def _expr_has_unresolved_rdx(e: Optional[Expr]) -> bool:
        if e is None:
            return False
        for node in Lifter._expr_walk(e):
            if isinstance(node, Var) and node.key == "reg:RDX":
                return True
        return False

    @classmethod
    def _replace_expr_var(cls, e: Optional[Expr], old: Var,
                          new: Expr) -> Optional[Expr]:
        if e is None:
            return None
        if isinstance(e, Var):
            return new if e.key == old.key else e
        if not is_dataclass(e):
            return e
        updates = {}
        for f in fields(e):
            value = getattr(e, f.name)
            if isinstance(value, Expr) or value is None:
                nv = cls._replace_expr_var(value, old, new)
            elif isinstance(value, list):
                nv = [cls._replace_expr_var(x, old, new)
                      if isinstance(x, (Expr, type(None))) else x
                      for x in value]
            else:
                nv = value
            if nv is not value:
                updates[f.name] = nv
        return replace(e, **updates) if updates else e

    def _incoming_rdx_param(self) -> Optional[Expr]:
        """Argument variable that holds the incoming SysV RDX value."""
        if self.abi.name != "sysv" or "RDX" not in self.abi.int_args:
            return None
        incoming = self._incoming_arg_info()
        if "RDX" not in incoming and "RDX" not in self._arg_slot:
            return None
        slot = self._arg_slot.get("RDX")
        if slot is None:
            slot = self.abi.int_args.index("RDX")
            if slot >= self.abi.capacity:
                return None
            self._arg_slot["RDX"] = slot
        if slot >= self.abi.capacity:
            return None
        self.params_used.add(slot)
        return self._param(slot)

    def _fix_int128_returns(self, lifted: Dict[int, LiftedBlock]) -> None:
        """Rewrite SysV RAX:RDX return pairs as unsigned __int128."""
        if self.abi.name != "sysv":
            return
        if self.fp_ret_width is not None or self._x87_return:
            return
        raw_strong, raw_ret_pair = getattr(self, "_i128_raw_evidence",
                                           (False, False))
        rets = []
        any_wide = False
        for bid, lb in lifted.items():
            for st in lb.stmts:
                if isinstance(st, Return) and st.value is not None:
                    if isinstance(st.value, Call) \
                            and getattr(st.value, "abi_struct", ""):
                        return
                    if isinstance(st.value, StructMake):
                        return
                    rets.append((bid, st))
                    if (getattr(st.value, "width", 0) or 0) >= 128:
                        any_wide = True
        if not rets:
            return
        rdx_param = self._incoming_rdx_param()
        pairs = []
        for bid, st in rets:
            hi = self._ret_rdx_map.get(bid)
            if hi is not None and rdx_param is not None \
                    and self._expr_has_unresolved_rdx(hi):
                old = Var(key="reg:RDX", name="rdx", width=64)
                hi = self._replace_expr_var(hi, old, rdx_param)
            if hi is None and not any_wide and rdx_param is not None:
                hi = rdx_param
            pairs.append((bid, st, hi))
        if not any_wide:
            def resolved_halves(bid, st, hi):
                stmts = lifted[bid].stmts if bid in lifted else []

                def resolve(e):
                    cur = self._strip_casts(e)
                    for _ in range(8):
                        nxt = self._var_assignment_source(cur, stmts)
                        nxt = self._strip_casts(nxt)
                        if nxt == cur:
                            break
                        cur = nxt
                    return cur

                return resolve(st.value), resolve(hi)

            strong_found = False

            def accept_pair(bid, st, hi, lo: Optional[Expr], h: Optional[Expr]) -> bool:
                if not self._is_i128_pair(lo, h, raw_strong, raw_ret_pair):
                    return False
                if raw_ret_pair and not raw_strong \
                        and getattr(self, "_i128_rdx_tail_atomic", False):
                    raw_hi = self._ret_rdx_map.get(bid)
                    if self._half_used_as_address(h, lifted) \
                            or self._half_used_as_address(
                                self._strip_casts(raw_hi), lifted):
                        return False
                if raw_ret_pair and not raw_strong \
                        and getattr(self, "_has_cmpxchg16b", False):
                    lo_t = self._strip_casts(lo)
                    hi_t = self._strip_casts(h)
                    if not (isinstance(lo_t, Select)
                            and isinstance(hi_t, Select)):
                        return False
                return True

            for bid, st, hi in pairs:
                lo, h = resolved_halves(bid, st, hi)
                if h is not None and accept_pair(bid, st, hi, lo, h):
                    strong_found = True
                    break
            for bid, st, hi in pairs:
                lo, h = resolved_halves(bid, st, hi)
                if h is None:
                    return
                ok = accept_pair(bid, st, hi, lo, h)
                if not ok and strong_found \
                        and self._is_simple_i128_half(h):
                    # Another return edge proved the 128-bit type; this arm
                    # leaves the high half untouched (e.g. xor low, keep high).
                    ok = True
                if not ok:
                    return
            for bid, st, hi in pairs:
                st.value = self._simplify(self._concat128(hi, st.value))
            return
        for bid, st, hi in pairs:
            if (getattr(st.value, "width", 0) or 0) >= 128:
                continue
            if hi is None and isinstance(st.value, Const) \
                    and st.value.value == 0:
                hi = Const(0, 64)
            if hi is None:
                continue
            st.value = self._simplify(self._concat128(hi, st.value))

    def _fix_vector_returns(self, lifted: Dict[int, LiftedBlock]) -> None:
        """Recognise a 128-bit vector result returned in XMM0.

        A return path is accepted only when its last value write is a full
        width vector write to XMM0 (or it passes the incoming XMM0 vector
        argument through untouched).  Every path to every ret block must
        agree, so scalar/pointer returns are left to the scalar pass.
        """
        already_vec = self.fp_ret_width == 128
        if (self.fp_ret_width is not None and not already_vec) \
                or self._x87_return:
            return
        if self._classify_struct_ret_insns(self.fn.insns) in ("sse2", "sse_int"):
            return
        width_map = self._xmm_width_map(lifted)

        def eff_width(reg: str) -> int:
            return width_map.get(reg) or self._fp_known.get(reg) or 0

        once = {"pinsrw"} | self.SSE_COMPARE_SCALAR
        partial_vec = {"movlps", "movlpd", "movhps", "movhpd"}
        vec_arg = any(w == 128 for w in self._fp_known.values()) \
            or any(w == 128 for w in getattr(self, "vector_params", {}).values()) \
            or any(w == 128 for w in getattr(self, "xmm_params", {}).values()) \
            or self.fp_ret_width == 128
        scalar_like = {"andnps", "andnpd"} | self.SSE_COMPARE_SCALAR
        vec_ops = ((set(self.PACKED_BIN) | set(self.PACKED_UNARY)
                    | set(self.PACKED_SHIFT) | set(self.PACKED_IMM_BIN)
                    | set(self.PACKED_UNARY_IMM)
                    | {"movaps", "movups", "movapd", "movupd",
                       "movdqa", "movdqu", "lddqu", "movntdqa",
                       "pcmpistrm", "pcmpestrm"}) - once - scalar_like)
        block_kind: Dict[int, str] = {}
        ret_blocks: List[int] = []
        # A tail-jump block (or any other block whose lifted statements
        # already contain a Return without ending in a ret instruction) is
        # an additional return path.  Rewriting only the blocks that end in
        # ret would leave that path with its scalar/aggregate C return type
        # while the function signature becomes br_v16, which does not
        # compile; in that case decline the vector-return rewrite entirely.
        if not already_vec:
            for lb in lifted.values():
                if any(isinstance(st, Return) for st in lb.stmts) \
                        and not any((ins.mnem or "").lower() in
                                    ("ret", "retf", "iret", "iretq")
                                    for ins in lb.block.insns):
                    return
        for bid, lb in lifted.items():
            insns = lb.block.insns
            vec_i = scalar_i = rax_i = call_i = -1
            vec_strong = False
            has_ret = False
            stri_seen = -1
            rax_after_stri = False
            for i, ins in enumerate(insns):
                if ins.addr in getattr(self, "_canary_addrs", ()):
                    continue
                m = self._mnem(ins)
                if m in ("ret", "retf", "iret", "iretq"):
                    has_ret = True
                    continue
                if m in ("pcmpistri", "pcmpestri"):
                    stri_seen = i
                    rax_after_stri = False
                if m == "call":
                    if self._call_is_noreturn(ins):
                        continue
                    if ins.ops and ins.ops[0].kind == "imm":
                        tgt = self._probe_local_target(ins.ops[0].imm)
                        if tgt is not None \
                                and self._probe_target_ret_fp(tgt) == 128 \
                                and self._probe_target_ret_struct(tgt) not in (
                                    "sse2", "sse_int"):
                            vec_i, scalar_i = i, -1
                            vec_strong = True
                            call_i = -1
                            continue
                    call_i = i
                    continue
                if m in ("pcmpistri", "pcmpestri"):
                    continue
                dst = ""
                if ins.ops and ins.ops[0].kind == "reg" and ins.ops[0].reg:
                    dst = canon_reg(ins.ops[0].reg)
                if m in ("pcmpistrm", "pcmpestrm"):
                    # GCC -O0 emits a dead shadow pcmp*strm after the
                    # pcmp*stri whose ECX index was moved into RAX.  That
                    # vector write must not replace the integer return.
                    if stri_seen >= 0 and rax_after_stri:
                        continue
                    dst = "XMM0"
                if dst == "XMM0":
                    full_vec = m in vec_ops
                    if m in partial_vec and m in ("movlps", "movlpd") \
                            and not vec_arg:
                        full_vec = False
                    if full_vec and m in ("movaps", "movups", "movapd",
                                          "movupd", "movdqa", "movdqu", "lddqu", "movntdqa"):
                        dst_w = eff_width("XMM0")
                        src_w = 0
                        if len(ins.ops) > 1 and ins.ops[1].kind == "reg" \
                                and ins.ops[1].reg.startswith("XMM"):
                            src_w = eff_width(canon_reg(ins.ops[1].reg))
                        if dst_w in (32, 64) or src_w in (32, 64):
                            full_vec = False
                    if full_vec:
                        zero_same = (
                            m in ("xorps", "xorpd", "pxor")
                            and len(ins.ops) >= 2
                            and ins.ops[1].kind == "reg"
                            and canon_reg(ins.ops[1].reg) == "XMM0")
                        vec_i, scalar_i = i, -1
                        vec_strong = not zero_same
                    else:
                        scalar_i, vec_i = i, -1
                        vec_strong = False
                elif dst in ("RAX", "EAX", "AX", "AL") \
                        and m not in ("cmp", "test", "jmp"):
                    rax_i = i
                    if stri_seen >= 0:
                        rax_after_stri = True
            if has_ret:
                ret_blocks.append(bid)
            last = max(vec_i, scalar_i, rax_i, call_i)
            if last < 0:
                block_kind[bid] = "none"
            elif last == vec_i:
                block_kind[bid] = "vector" if vec_strong else "zero"
            elif last == scalar_i:
                block_kind[bid] = "scalar"
            elif last == call_i:
                block_kind[bid] = "unknown"
            else:
                block_kind[bid] = "rax"
        if not ret_blocks:
            return
        memo: Dict[int, Tuple[bool, bool, bool]] = {}

        def prove(bid: int, visiting: Set[int]) -> Tuple[bool, bool, bool]:
            if bid in memo:
                return memo[bid]
            if bid in visiting:
                return (False, False, False)
            visiting.add(bid)
            kind = block_kind.get(bid, "none")
            if kind == "vector":
                res = (True, False, True)
            elif kind == "zero":
                res = (True, False, False)
            elif kind in ("scalar", "rax", "unknown"):
                res = (False, False, False)
            else:
                blk = lifted[bid].block
                if not blk.pred:
                    res = (True, True, False)
                else:
                    ok_all = True
                    incoming = False
                    wrote = False
                    for pid in blk.pred:
                        if pid not in lifted:
                            ok_all = False
                            break
                        ok, inc, wr = prove(pid, visiting)
                        if not ok:
                            ok_all = False
                            break
                        incoming = incoming or inc
                        wrote = wrote or wr
                    res = (ok_all, incoming, wrote) if ok_all \
                        else (False, False, False)
            visiting.discard(bid)
            memo[bid] = res
            return res

        need_incoming = False
        saw_vector = False
        for bid in ret_blocks:
            ok, inc, wr = prove(bid, set())
            if not ok:
                return
            need_incoming = need_incoming or inc
            saw_vector = saw_vector or wr
        existing_vec = (self._fp_known.get("XMM0") == 128
                        and "XMM0" in self.xmm_params)
        if not saw_vector and not existing_vec:
            return
        if need_incoming:
            slot = self._arg_slot.get("XMM0")
            if slot is None or slot >= self.abi.capacity:
                return
            old = self.xmm_params.get("XMM0")
            if old is None or getattr(old, "width", 0) != 128:
                self.float_params.pop(slot, None)
                param = Var(key=f"argf:{slot}", name=f"a{slot + 1}",
                            width=128, is_param=True)
                self.params_used.add(slot)
                self.vector_params[slot] = 128
                self.xmm_params["XMM0"] = param
                self._fp_known["XMM0"] = 128
                self._xmm_reg_widths["XMM0"] = 128
                xmm_var_seed = self._xmm_var("XMM0")
                entry = lifted.get(self.fn.start)
                if entry is None:
                    entry = next((lb for lb in lifted.values()
                                  if lb.block.start == self.fn.start), None)
                if entry is None:
                    return
                entry.stmts.insert(0, Assign(
                    dst=xmm_var_seed,
                    src=Call(target="br_v16_to_bits", args=[param],
                             width=128)))
                self._xmm_seeded.add("XMM0")
            elif "XMM0" not in self._xmm_seeded:
                pass
        xmm_var = self._xmm_var("XMM0")
        value: Expr = Call(target="br_v16_from_bits", args=[xmm_var],
                           width=128)
        for bid in ret_blocks:
            lb = lifted.get(bid)
            if lb is None:
                continue
            for i, st in enumerate(lb.stmts):
                if isinstance(st, Return):
                    lb.stmts[i] = Return(value)
        self.fp_ret_width = 128

    @staticmethod
    def _is_rax_value(e: Expr) -> bool:
        """True when e is the integer return register rather than a value."""
        if isinstance(e, Var):
            return (e.key in ("r:RAX", "reg:RAX")
                    or e.key.startswith("wb:RAX:")
                    or e.name in ("rax", "r_rax"))
        if isinstance(e, Cast):
            return not getattr(e, "fp", False)
        return False

    def _last_return(self, lifted: Dict[int, LiftedBlock]) -> Optional[Expr]:
        """Value of the last return in the function, or None."""
        for bid in sorted(lifted, reverse=True):
            for s in reversed(lifted[bid].stmts):
                if isinstance(s, Return):
                    return s.value
        return None

    def _update_stack_alias(self, insn: Insn) -> None:
        """Track register copies of RSP/RBP with a constant offset.

        GCC at -O0 often copies RSP into a scratch register and writes
        outgoing stack arguments through it as [reg+0x20]/[reg+0x28].  Keeping
        the offset lets the lifter lower those accesses to ordinary stack
        slots instead of treating the whole frame as an escaped array.
        """
        if self._frame_array_size:
            return
        m = (insn.mnem or "").lower()
        ops = insn.ops
        if m == "call":
            self._stack_alias.clear()
            return
        if m in ("jmp", "ret", "retf", "iret", "iretq") or m.startswith("j"):
            return
        if m == "mov" and len(ops) == 2 and ops[0].kind == "reg" \
                and ops[1].kind == "reg":
            dst = canon_reg(ops[0].reg)
            src = canon_reg(ops[1].reg)
            if dst not in ("RSP", "ESP", "RBP", "EBP"):
                if src in ("RSP", "ESP") and self.rsp_rel is not None:
                    self._stack_alias[dst] = self.rsp_rel
                elif src in ("RBP", "EBP") and self.uses_fp:
                    self._stack_alias[dst] = self.fp_off
                else:
                    self._stack_alias.pop(dst, None)
            return
        if m == "lea" and len(ops) == 2 and ops[0].kind == "reg" \
                and ops[1].kind == "mem" and ops[1].mem is not None \
                and not ops[1].mem.index:
            mem = ops[1].mem
            dst = canon_reg(ops[0].reg)
            off = None
            if mem.base in ("RSP", "ESP") and self.rsp_rel is not None:
                off = self.rsp_rel + mem.disp
            elif mem.base in ("RBP", "EBP") and self.uses_fp:
                off = self.fp_off + mem.disp
            if off is not None and dst not in ("RSP", "ESP", "RBP", "EBP"):
                self._stack_alias[dst] = off
            else:
                self._stack_alias.pop(dst, None)
            return
        if m in ("add", "sub") and len(ops) == 2 and ops[0].kind == "reg" \
                and ops[1].kind == "imm":
            dst = canon_reg(ops[0].reg)
            if dst in self._stack_alias:
                self._stack_alias[dst] += (ops[1].imm if m == "add"
                                           else -ops[1].imm)
            return
        if m in ("mul", "imul", "div", "idiv"):
            self._stack_alias.pop("RAX", None)
            self._stack_alias.pop("RDX", None)
            if len(ops) == 1:
                return
        if ops and ops[0].kind == "reg" and m not in self.NON_WRITE_FIRST:
            dst = canon_reg(ops[0].reg)
            if dst not in ("RSP", "ESP", "RBP", "EBP"):
                self._stack_alias.pop(dst, None)

    def _lift_block(self, blk: Block) -> LiftedBlock:
        """Turn one basic block into lifted statements plus its terminator."""
        lb = LiftedBlock(block=blk)
        self._stack_alias = {}
        prev_insn: Optional[Insn] = None
        last_idx = len(blk.insns) - 1
        table = blk.jump_table
        subject: Optional[Expr] = None
        dispatch: Set[int] = set()
        table_start = 0
        if table is not None:
            table_start = table.index_addr or table.load_addr
            dispatch = self._switch_dispatch_addrs(blk, table)
        self._x87_pin(lb)
        self._cur_block = blk
        self._cur_idx = -1
        forward_cc = [""] * len(blk.insns)
        cc_state = ""
        for i in range(len(blk.insns) - 1, -1, -1):
            forward_cc[i] = cc_state
            im = self._mnem(blk.insns[i])
            if im in JCC_MNEMS:
                cc_state = im
            elif im in FLAG_WRITE_MNEMS or im in CMP_MNEMS:
                cc_state = ""
        for idx, insn in enumerate(blk.insns):
            self._cur_idx = idx
            if prev_insn is not None:
                self._update_stack_alias(prev_insn)
            prev_insn = insn
            if insn.addr in self._skip:
                continue
            if (idx & 0x3F) == 0:
                heartbeat("lift", "%s @ 0x%x" % (self.fn.name, insn.addr))
                if self.deadline is not None \
                        and time.monotonic() > self.deadline:
                    raise TimeoutError(
                        f"time budget exhausted while lifting {self.fn.name} "
                        f"at 0x{insn.addr:x}")
            self._cur_addr = insn.addr
            self._insn_pos += 1
            self._pending = []
            self._record_regs(insn, lb)
            m = self._mnem(insn)
            if self._in_prologue and m not in (
                    "endbr64", "endbr32", "nop", "push"):
                frame_setup = (
                    m == "mov" and len(insn.ops) == 2
                    and insn.ops[0].kind == "reg" and insn.ops[1].kind == "reg"
                    and {canon_reg(insn.ops[0].reg), canon_reg(insn.ops[1].reg)}
                    == {"RBP", "RSP"})
                stack_alloc = (
                    m == "sub" and len(insn.ops) == 2
                    and insn.ops[0].kind == "reg"
                    and canon_reg(insn.ops[0].reg) == "RSP"
                    and insn.ops[1].kind == "imm")
                if not (frame_setup or stack_alloc):
                    if self._body_rsp_rel is None and self.rsp_rel is not None:
                        self._body_rsp_rel = self.rsp_rel
                    self._in_prologue = False
            self._unsigned_cmp = None
            self._last_arith = None
            self.mul_flags = False
            if table is not None:
                if insn.addr == table_start:
                    subject = self.regs.get(table.index_reg)
                    side_effects = [
                        i for i in blk.insns
                        if table_start <= i.addr < table.jmp_addr
                        and i.addr not in dispatch
                    ]
                    if side_effects and subject is not None:
                        tmp = self._new_temp_var(32)
                        lb.stmts.append(Assign(
                            dst=tmp,
                            src=Cast(arg=self._simplify(subject),
                                     width=32, signed=False)))
                        subject = tmp
                if (table.jmp_addr != table_start
                        and insn.addr in dispatch
                        and insn.addr != table.jmp_addr):
                    continue
            nxt_is_jcc = (
                (idx < last_idx and self._mnem(blk.insns[idx + 1]) in JCC_MNEMS)
                or (idx == last_idx and blk.term == "jcc")
            )
            nxt_cc = ""
            if nxt_is_jcc:
                if idx < last_idx and self._mnem(blk.insns[idx + 1]) in JCC_MNEMS:
                    nxt_cc = self._mnem(blk.insns[idx + 1])
                elif blk.term == "jcc":
                    nxt_cc = self._mnem(insn)
            self.nxt_cc = forward_cc[idx]

            if self._handle_frame(insn):
                if self._pending:
                    lb.stmts.extend(self._pending)
                    self._pending = []
                continue

            if m == "std":
                self.df = True
                continue
            if m == "cld":
                self.df = False
                continue

            if m == "hlt":
                lb.stmts.append(CallStmt(call=Call(
                    target="br_fastfail", args=[Const(0x0d, 32)],
                    width=64, addr=0, site=insn.addr)))
                continue

            if m in X87_CMP_SW and self.x87_enabled and self._sahf_follows(blk, idx):
                got = self._x87_compare(insn, sw=True)
                if got is not None:
                    self._skip |= {blk.insns[idx + 1].addr, blk.insns[idx + 2].addr}
                    lb.stmts.extend(self._pending + got)
                    self._pending = []
                    continue

            if m in X87_MNEMS and self.x87_enabled:
                x87_stmts = self._handle_x87(insn)
                if x87_stmts is not None:
                    lb.stmts.extend(self._pending + x87_stmts)
                    self._pending = []
                    continue

            if m in JCC_MNEMS:
                lb.cond = self._build_condition(insn)
                if not lb.cond:
                    lb.stmts.append(AsmHint(text=self._note_unmodeled(insn)))
                continue

            if m in ("jmp", "ljmp"):
                if table is not None:
                    self._handle_switch(table, subject, lb.stmts)
                elif not self._handle_jmp(insn, lb.stmts):
                    lb.stmts.append(AsmHint(text=self._note_unmodeled(insn)))
                continue

            if m in ("ret", "retf", "iret", "iretq"):
                if insn.ops and insn.ops[0].kind == "imm":
                    lb.stmts.append(Return(Const(insn.ops[0].imm)))
                else:
                    expr = self._return_value()
                    if not self._ends_noreturn(lb.stmts):
                        rdx_v = self.regs.get("RDX")
                        if "RDX" in self._canary_clobbered:
                            rdx_v = None
                        self._ret_rdx_map[lb.block.id] = (
                            self._simplify(rdx_v) if rdx_v is not None else None)
                        self._ret_xmm0_map[lb.block.id] = self._capture_xmm_ret("XMM0")
                        self._ret_xmm1_map[lb.block.id] = self._capture_xmm_ret("XMM1")
                        self._ret_xmm0_written[lb.block.id] = (
                            self._write_at.get("XMM0", -1) > 0)
                        rax_v = self.regs.get("RAX")
                        if "RAX" in self._canary_clobbered:
                            rax_v = None
                        self._ret_rax_map[lb.block.id] = (
                            self._simplify(rax_v) if rax_v is not None else None)
                        lb.stmts.append(Return(self._simplify(expr) if expr else None))
                continue

            if m == "call":
                self._handle_call(insn, lb.stmts)
                continue

            if m in CMP_MNEMS:
                self._handle_cmp(insn)
                if self._pending:
                    lb.stmts.extend(self._pending)
                    self._pending = []
                continue

            if m in STACK_MNEMS or m in IGNORE_MNEMS:
                continue

            if m.startswith("j"):
                continue

            before = {r: id(v) for r, v in self.regs.items()}
            if (m == "sub" and len(insn.ops) >= 2
                    and (nxt_cc[1:] if nxt_cc.startswith("j") else nxt_cc)
                    in ("a", "ae", "b", "be")):
                self._unsigned_cmp = (
                    self._read_operand(insn.ops[0], insn),
                    self._read_operand(insn.ops[1], insn),
                )
            self._shld_flags_done = False
            self._shift_flags_done = False
            out = self._handle_compute(insn)
            if self._pending:
                out = self._pending + out
                self._pending = []
            changed = [r for r, v in self.regs.items() if before.get(r) != id(v)]
            out.extend(self._spill_registers(changed, []))

            if m in FLAG_WRITE_MNEMS:
                if m in ("adc", "sbb", "xadd"):
                    # The handler produced CF/OF/ZF from the actual operands;
                    # unlike two-operand add/sub, adc/sbb consume an incoming
                    # carry and xadd also writes the old destination to src.
                    pass
                elif m in ("rol", "ror", "rcl", "rcr"):
                    # Rotates only update CF/OF (and leave ZF/SF/PF alone).
                    pass
                elif m in ("shld", "shrd") and self._shld_flags_done:
                    # The handler already built the conditional flags:
                    # count 0 preserves the old compare, other counts use
                    # the double-shift result.
                    pass
                elif m in ("shl", "sal", "shr", "sar") \
                        and self._shift_flags_done:
                    # Variable-count shifts build conditional CF/OF/ZF/SF/PF
                    # in the handler because count zero leaves all flags alone.
                    pass
                elif m in ("imul", "mul") and self.mul_flags:
                    self.cmp = None
                elif m in ZF_MNEMS and insn.ops and insn.ops[0].kind == "reg":
                    dst = insn.ops[0]
                    if nxt_is_jcc:
                        self._writeback_flags_result(dst, out, nxt_cc)
                    elif m != "sub":
                        val = self.regs.get(dst.reg)
                        self.cmp_width = dst.width or 64
                        self.cmp = (val, Const(0, dst.width or 64)) if val is not None else None
                else:
                    self.cmp = None
                    if m not in ("shld", "shrd", "shl", "sal", "shr", "sar") \
                            and m not in ZF_MNEMS:
                        self.overflow = None
                    if m in ZF_MNEMS and insn.ops:
                        dst_expr = self._read_operand(insn.ops[0], insn)
                        if isinstance(dst_expr, (Load, Var, Global)):
                            self.cmp_width = dst_expr.width or 64
                            self.cmp_fp = False
                            self.cmp = (dst_expr, Const(0, dst_expr.width or 64))
                self._cmp_kind = None

            if self._pending:
                out.extend(self._pending)
                self._pending = []
            lb.stmts.extend(out)

        lb.stmts = self._cleanup(lb.stmts)
        return lb

    def _writeback_flags_result(self, dst: Operand, out: List[Stmt], cc: str = "") -> None:
        """
        Materialise the result of an arithmetic instruction that is immediately
        consumed by a jcc, e.g. sub r10, 1; je. Without this the decrement
        only exists inside the folded predicate and the printed condition
        refers to a value that was never updated.

        Unsigned relational branches are the exception. sub eax, 5; ja tests
        the borrow as well as the zero flag, so rewriting it as
        (x - 5) > 0 is wrong for every x < 5; keep the original operands
        and render x > 5 instead.
        """
        width = dst.width or 64
        self.cmp_width = width
        new = self.regs.get(dst.reg)
        inner = new
        while isinstance(inner, Cast):
            inner = inner.arg
        cc = cc[1:] if cc.startswith("j") else cc
        if cc in ("a", "ae", "b", "be"):
            if self._last_arith is not None and self._last_arith[0] == "sub":
                self.cmp = (self._last_arith[1], self._last_arith[2])
                return
            original = inner if isinstance(inner, Binary) else None
            if original is None and isinstance(new, Var):
                for prior in reversed(out):
                    if (isinstance(prior, Assign) and prior.dst == new
                            and isinstance(prior.src, Binary) and prior.src.op == "-"):
                        original = prior.src
                        break
            if original is not None and original.op == "-":
                self.cmp = (original.left, original.right)
                return
        if isinstance(new, Binary) and new.op in ("+", "-") and isinstance(new.left, Var):
            var = new.left
            if var.is_param or var.key.startswith(("stk:", "frame:", "arg:", "argf:")):
                self._wb_seq += 1
                self._tmp_seq += 1
                var = Var(key=f"wb:{dst.reg}:{self._wb_seq}",
                          name=f"t{self._tmp_seq}", width=width)
            else:
                # The predicate may read operands of this arithmetic operation
                # (carry/overflow and their aliases).  Materialising the result
                # back into an existing variable such as an -O0 spill slot
                # would otherwise make those expressions read the new value.
                self.cmp = None
                out.extend(self._snapshot_dependents(var, dst.reg))
            out.append(Assign(dst=var, src=self._simplify(new)))
            self.regs[dst.reg] = var
            self.cmp = (var, Const(0, width))
            return
        self.cmp = (new, Const(0, width)) if new is not None else None

    NON_WRITE_FIRST = {"cmp", "test", "push", "jmp", "call", "bt", "ucomiss", "ucomisd",
                       "div", "idiv", "mul", "pcmpistri", "pcmpistrm",
                       "pcmpestri", "pcmpestrm", "maskmovdqu"}

    def _record_regs(self, insn: Insn, lb: LiftedBlock) -> None:
        """Record which registers a block writes and reads."""
        if not insn.ops:
            return
        m = (insn.mnem or "").lower()
        if m in ("pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm"):
            if m in ("pcmpestri", "pcmpestrm"):
                lb.reads.add("RAX")
                lb.reads.add("RDX")
            if m in ("pcmpistri", "pcmpestri"):
                lb.writes.add("RCX")
            if m in ("pcmpistrm", "pcmpestrm"):
                lb.writes.add("XMM0")
        elif m == "maskmovdqu":
            lb.reads.add("RDI")
        if m == "call":
            for r in self._call_arg_regs(insn):
                lb.reads.add(r)
            for r in list(self.abi.int_args) + list(self.abi.float_args):
                lb.writes.add(canon_reg(r))
            lb.writes.add("RAX")
        for i, op in enumerate(insn.ops):
            if op.kind == "mem" and op.mem is not None:
                for part in (op.mem.base, op.mem.index):
                    if not part:
                        continue
                    r = canon_reg(part)
                    if r in ("RIP", "EIP", "RSP", "ESP"):
                        continue
                    if r in ("RBP", "EBP") and self._rbp_frame:
                        continue
                    lb.reads.add(r)
                continue
            if op.kind != "reg" or not op.reg:
                continue
            if i == 0 and insn.mnem not in self.NON_WRITE_FIRST \
                    and not (insn.mnem == "imul" and len(insn.ops) == 1):
                lb.writes.add(op.reg)
            lb.reads.add(op.reg)

    def _handle_frame(self, insn: Insn) -> bool:
        """Stack bookkeeping: push, pop, leave, sub rsp and frame pointer setup."""
        m = insn.mnem
        if m in ("push", "pop"):
            op = insn.ops[0] if insn.ops else None
            reg = (op.reg or "").upper() if op is not None and op.kind == "reg" else ""
            frame_save = (reg in ("RBP", "EBP") and self._rbp_frame
                          and not self._rbp_mutated)
            if m == "push" and reg in ("RSP", "ESP"):
                self.rsp_rel = None
                self._rsp_valid = False
                self._push_slots.clear()
                return True
            if m == "pop" and reg in ("RSP", "ESP"):
                self.rsp_rel = None
                self._rsp_valid = False
                self._push_slots.clear()
                return True
            if m == "push" and not frame_save and self.rsp_rel is not None:
                saved = (reg in ("RBX", "RBP", "R12", "R13", "R14", "R15")
                         and (self._in_prologue
                              or self.regs.get(reg) is None))
                value = (None if saved else
                         self._read_operand(op, insn) if op is not None else None)
                src_key: Optional[str] = None
                if (op is not None and op.kind == "mem" and op.mem is not None
                        and op.mem.width == 64):
                    if isinstance(value, Var) and value.key.startswith("stk:"):
                        src_key = value.key
                        value = Load(addr=AddrOf(target=value), width=64, fp=False)
                    elif (isinstance(value, Load)
                          and isinstance(value.addr, AddrOf)
                          and isinstance(value.addr.target, Var)
                          and value.addr.target.key.startswith("stk:")):
                        src_key = value.addr.target.key
                self.rsp_rel -= self.bits // 8
                if value is not None:
                    tmp = self._new_temp_var(64)
                    self._pending.append(
                        Assign(dst=tmp, src=self._simplify(value)))
                    self._push_slots[self.rsp_rel] = tmp
                    self._push_src[self.rsp_rel] = src_key
                else:
                    self._push_src.pop(self.rsp_rel, None)
            elif m == "pop" and not frame_save and self.rsp_rel is not None:
                self.rsp_rel += self.bits // 8
                self._push_slots.clear()
            elif m == "pop" and frame_save:
                self.uses_fp = False
            return True
        if m == "leave":
            self.rsp_rel = 0
            self.uses_fp = False
            self._push_slots.clear()
            return True
        if m == "lea" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                if (b.kind == "mem" and b.mem
                        and b.mem.base in ("RSP", "ESP")
                        and not b.mem.index and self.rsp_rel is not None):
                    self.rsp_rel += b.mem.disp
                else:
                    self.rsp_rel = None
                    self._rsp_valid = False
                    self._push_slots.clear()
                return True
            if a.kind == "reg" and a.reg in ("RBP", "EBP") and b.kind == "mem":
                mem = b.mem
                if mem and mem.base in ("RSP", "ESP") and not mem.index:
                    if getattr(self, "_frame_uses_fp", False):
                        self.fp_off = getattr(self, "_frame_fp_off", 0)
                        self.uses_fp = True
                    else:
                        self.fp_off = (self.rsp_rel or 0) + mem.disp
                        self.uses_fp = True
                    return True
            return False
        if m == "mov" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg in ("RSP", "ESP"):
                if b.kind == "reg" and b.reg in ("RBP", "EBP") \
                        and self.uses_fp and not self._rbp_mutated:
                    self.rsp_rel = self.fp_off
                    self._push_slots.clear()
                    return True
                if not (b.kind == "reg" and b.reg in ("RSP", "ESP")):
                    self.rsp_rel = None
                    self._rsp_valid = False
                    self._push_slots.clear()
                    return True
        if m == "mov" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and b.kind == "reg" and a.reg == "RBP" and b.reg == "RSP":
                if getattr(self, "_frame_uses_fp", False):
                    self.fp_off = getattr(self, "_frame_fp_off", 0)
                    self.uses_fp = True
                else:
                    self.fp_off = self.rsp_rel or 0
                    self.uses_fp = True
                return True
            if a.kind == "reg" and b.kind == "mem":
                mem = b.mem
                if mem and (mem.base in ("ESP", "RSP")
                            or (mem.base in ("RBP", "EBP") and self.uses_fp)):
                    if mem.disp >= 2 * (self.bits // 8):
                        self._get_stack_var(mem, mem.width, is_read=True)
                return False
            if a.kind == "mem" and b.kind == "reg":
                return False
        if m == "sub" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg == "RSP" and b.kind == "imm":
                if self.rsp_rel is not None:
                    self.rsp_rel -= b.imm
                    self.frame_size = max(self.frame_size, -self.rsp_rel)
                return True
            if a.kind == "reg" and a.reg == "RSP" and b.kind == "reg":
                self.rsp_rel = None
                self._rsp_valid = False
                self._push_slots.clear()
                return True
        if m == "add" and len(insn.ops) == 2:
            a, b = insn.ops
            if a.kind == "reg" and a.reg == "RSP" and b.kind == "imm":
                if self.rsp_rel is not None:
                    self.rsp_rel += b.imm
                self._push_slots.clear()
                return True
            if a.kind == "reg" and a.reg == "RSP" and b.kind == "reg":
                self.rsp_rel = None
                self._rsp_valid = False
                self._push_slots.clear()
                return True
        if m in ("and", "or", "xor") and len(insn.ops) == 2:
            a = insn.ops[0]
            if a.kind == "reg" and a.reg == "RSP":
                self.rsp_rel = None
                self._rsp_valid = False
                self._push_slots.clear()
                return True
        return False

    def _as_width(self, e: Expr, w: int, signed: bool) -> Expr:
        """
        View an expression through the operand width of the comparison. A 32-bit
        cmp ignores the upper half of the register, so a1 >= a2 on the
        64-bit parameters is wrong whenever the high bits differ.
        """
        if w > 64:
            if isinstance(e, Const):
                mask = (1 << w) - 1
                v = e.value & mask
                if signed and v >> (w - 1):
                    v -= 1 << w
                return Const(v, w)
            if isinstance(e, Cast) and e.width == w and bool(e.signed) == bool(signed):
                return e
            if not signed and getattr(e, "width", None) == w:
                return e
            return Cast(arg=e, width=w, signed=signed)
        if w >= 64 or w <= 0:
            if not signed:
                if w == 64 and (getattr(e, "width", None) or 64) < 64:
                    return Cast(arg=e, width=64, signed=False)
                return e
            if isinstance(e, Const):
                v = e.value
                if v >= 1 << 63:
                    v -= 1 << 64
                return Const(v, 64)
            if isinstance(e, Cast) and e.width >= 64 and e.signed:
                return e
            return Cast(arg=e, width=64, signed=True)
        if isinstance(e, Const):
            mask = (1 << w) - 1
            v = e.value & mask
            if signed and v >> (w - 1):
                v -= 1 << w
            return Const(v, w)
        if isinstance(e, Cast) and e.width == w and bool(e.signed) == bool(signed):
            return e
        if not signed and getattr(e, "width", None) == w:
            return e
        return Cast(arg=e, width=w, signed=signed)

    @staticmethod
    def _widen(e: Expr, w: int, signed: bool) -> Expr:
        """Cast to a wider type, unless the expression is already that wide."""
        if (getattr(e, "width", None) or 0) == w:
            return e
        return Cast(arg=e, width=w, signed=signed)

    def _concat128(self, hi: Expr, lo: Expr) -> Expr:
        """Combine two 64-bit halves into an unsigned 128-bit value."""
        high = Cast(arg=self._simplify(hi), width=128, signed=False)
        low = Cast(arg=self._simplify(lo), width=128, signed=False)
        return Binary("|", Binary("<<", high, Const(64, 128), 128), low, 128)

    def _zero_flag_condition(self) -> Optional[Expr]:
        """ZF as a 0/1 predicate from the pending compare/subtraction pair."""
        if self.cmp is None or self.cmp_fp:
            return None
        a, b = self.cmp
        if a is None or b is None:
            return None
        w = self.cmp_width or getattr(a, "width", 64) or 64
        ua = self._as_width(self._simplify(a), w, False)
        ub = self._as_width(self._simplify(b), w, False)
        if ua is None or ub is None:
            return None
        if w == 64:
            ua = (self._simplify(Cast(arg=ua, width=64, signed=False))
                  if isinstance(ua, Cast) and ua.signed
                  and (ua.width or 0) >= 64 else ua)
            ub = (self._simplify(Cast(arg=ub, width=64, signed=False))
                  if isinstance(ub, Cast) and ub.signed
                  and (ub.width or 0) >= 64 else ub)
        if w < 64:
            if not (isinstance(ua, Cast) and ua.width == w and not ua.signed):
                ua = self._simplify(Cast(arg=ua, width=w, signed=False))
            if not (isinstance(ub, Cast) and ub.width == w and not ub.signed):
                ub = self._simplify(Cast(arg=ub, width=w, signed=False))
        return self._simplify(Binary("==", ua, ub, w))

    def _sign_flag_condition(self) -> Optional[Expr]:
        """SF as a 0/1 predicate: sign bit of the compare/subtraction result."""
        if self.cmp is None or self.cmp_fp:
            return None
        a, b = self.cmp
        if a is None or b is None:
            return None
        w = self.cmp_width or getattr(a, "width", 64) or 64
        if w < 2 or w > 128:
            return None
        ua = self._as_width(self._simplify(a), w, False)
        ub = self._as_width(self._simplify(b), w, False)
        if ua is None or ub is None:
            return None
        diff = self._simplify(Binary("-", ua, ub, w))
        signed_diff = Cast(arg=diff, width=w, signed=True)
        top = Const(1 << (w - 1), w)
        return self._simplify(Binary(
            "!=", Binary("&", signed_diff, top, w), Const(0, w), w))

    def _signed_rel_condition(self, kind: str) -> Optional[Expr]:
        """JL/JG/JLE/JGE (or setcc l/g/le/ge) as SF^OF plus ZF."""
        sf = self._sign_flag_condition()
        if sf is None:
            return None
        of = self._overflow_condition("jo")
        if of is None:
            return None
        less = self._simplify(Binary("!=", sf, of, 32))
        if kind == "l":
            return less
        not_less = self._simplify(Unary("!", less, 32))
        if kind == "ge":
            return not_less
        zf = self._zero_flag_condition()
        if zf is None:
            return None
        zf = self._simplify(zf)
        if kind == "le":
            return self._simplify(Binary("||", zf, less, 32))
        if kind == "g":
            return self._simplify(Binary("&&", Unary("!", zf, 32),
                                         not_less, 32))
        return None

    def _cc_condition(self, cc: str) -> Optional[Expr]:
        """Condition for setcc/cmov, given the condition-code suffix ("ne", "b")."""
        fv = self._pcmp_flags_var(self.cmp)
        if fv is not None:
            cond = self._pcmp_flag_condition(fv, cc)
            if cond is not None:
                return cond
        if cc in ("o", "no"):
            return self._overflow_condition("j" + cc)
        if cc in ("p", "np"):
            return self._parity_condition(cc)
        if self.cmp_fp and self.cmp is not None:
            a, b = self.cmp
            if a is not None and b is not None:
                a = self._simplify(a)
                b = self._simplify(b)
                w = self.cmp_width or 64
                if cc in ("a", "nbe"):
                    cond = Binary(">", a, b, w)
                    cond.fp = True
                    return self._simplify(cond)
                if cc in ("ae", "nb", "nc"):
                    cond = Binary(">=", a, b, w)
                    cond.fp = True
                    return self._simplify(cond)
                if cc in ("b", "c", "nae"):
                    cmp = Binary(">=", a, b, w)
                    cmp.fp = True
                    return self._simplify(Unary("!", cmp, 32))
                if cc in ("be", "na"):
                    cmp = Binary(">", a, b, w)
                    cmp.fp = True
                    return self._simplify(Unary("!", cmp, 32))
                if cc in ("e", "z"):
                    unordered = Call(target="br_x87_unordered", args=[a, b],
                                     width=32)
                    odd = Binary("!=", unordered, Const(0, 32), 32)
                    eqv = Binary("==", a, b, X87_WIDTH)
                    eqv.fp = True
                    return self._simplify(Binary("||", eqv, odd, 32))
                if cc in ("ne", "nz"):
                    unordered = Call(target="br_x87_unordered", args=[a, b],
                                     width=32)
                    odd = Binary("!=", unordered, Const(0, 32), 32)
                    nev = Binary("!=", a, b, X87_WIDTH)
                    nev.fp = True
                    return self._simplify(Binary("&&", nev,
                        Unary("!", odd, 32), 32))
        if not self.cmp_fp:
            rel = {"l": "l", "nge": "l", "ge": "ge", "nl": "ge",
                   "le": "le", "ng": "le", "g": "g", "nle": "g"}
            if cc in rel:
                cond = self._signed_rel_condition(rel[cc])
                if cond is not None:
                    return cond
            if cc in ("s", "ns"):
                sign = self._sign_flag_condition()
                if sign is not None:
                    sign = self._simplify(sign)
                    if cc == "s":
                        return sign
                    return self._simplify(Unary("!", sign, 32))
            if cc in ("e", "z", "ne", "nz"):
                zf = self._zero_flag_condition()
                if zf is not None:
                    zf = self._simplify(zf)
                    if cc in ("e", "z"):
                        return zf
                    return self._simplify(Unary("!", zf, 32))
        if cc in ("b", "c", "nae", "ae", "nb", "nc", "be", "na", "a", "nbe"):
            if self.carry is not None:
                carry = self._simplify(self.carry)
                if cc in ("b", "c", "nae"):
                    return carry
                if cc in ("ae", "nb", "nc"):
                    return self._simplify(Unary("!", carry, 64))
                zero: Optional[Expr] = self._zero_flag_condition()
                if zero is None:
                    zero = Const(0, 64)
                if cc in ("be", "na"):
                    return self._simplify(Binary("||", carry, zero, 64))
                return self._simplify(Binary(
                    "&&", Unary("!", carry, 64), Unary("!", zero, 64), 64))
        if self.cmp is not None:
            op, _signed = JCC_COND.get("j" + cc, ("!=", True))
            if op is None:
                return None
            a, b = self.cmp
            width = self.cmp_width or 64
            a = self._as_width(self._simplify(a), width, _signed)
            b = self._as_width(self._simplify(b), width, _signed)
            return self._simplify(Binary(op, a, b))
        cf = self._carry_condition("j" + cc)
        return cf

    def _overflow_condition(self, m: str) -> Optional[Expr]:
        """Predicate for overflow-only branches (jo/jno/...)."""
        if self.overflow is None:
            return None
        if m in ("jo", "jno"):
            ov = self._simplify(self.overflow)
            if not self._boolish(ov):
                ov = self._simplify(Binary("!=", ov, Const(0, 64), 64))
            return ov if m == "jo" else self._simplify(Unary("!", ov, 64))
        return None

    @staticmethod
    def _boolish(e: Optional[Expr]) -> bool:
        """
        True when an expression already is a 0/1 predicate, so that wrapping it
        in != 0 only adds noise. The multiply-overflow tests come back as a
        ?: over two comparisons and read better without the extra layer.
        """
        if isinstance(e, Select):
            return True
        if isinstance(e, Unary):
            return e.op == "!"
        if isinstance(e, Binary):
            return e.op in COMPARE_OPS
        return False

    def _parity_condition(self, m: str) -> Optional[Expr]:
        """
        PF is the parity of the low byte of the result, so jp/jnp are
        __builtin_parity((uint8_t)(a - b)) == 0 / != 0. This is what makes
        NaN checks (ucomisd; jp) readable instead of a comment.
        """
        if self.cmp is None:
            return None
        a, b = self.cmp
        if a is None or b is None:
            return None
        if self.cmp_fp:
            call = Call(target="br_x87_unordered", args=[self._simplify(a),
                                                         self._simplify(b)],
                        width=32)
            odd = Binary("!=", call, Const(0, 32), 32)
            return self._simplify(odd if m in ("jp", "p")
                                  else Unary("!", odd, 32))
        w = self.cmp_width or 64
        res = self._simplify(Binary("-", self._simplify(a), self._simplify(b), w))
        low = Cast(arg=res, width=8, signed=False)
        call = Call(target="__builtin_parity", args=[low], width=32)
        even = Binary("==", call, Const(0, 32), 32)
        return self._simplify(even if m in ("jp", "p") else Unary("!", even, 32))

    def _carry_condition(self, m: str) -> Optional[Expr]:
        """Predicate for carry-only branches (jae/jb and friends)."""
        if self.carry is None:
            return None
        if m in ("jae", "jnb", "jnc"):
            return self._simplify(Unary("!", self.carry, 64))
        if m in ("jb", "jnae", "jc"):
            return self._simplify(self.carry)
        return None

    def _handle_cmp(self, insn: Insn) -> None:
        """Turn a compare or test into the pending condition the next jcc consumes."""
        if len(insn.ops) < 2:
            return
        self.cmp_fp = False
        self._cmp_kind = "cmp" if insn.mnem == "cmp" else "other"
        if insn.mnem in ("ucomiss", "ucomisd", "comiss", "comisd"):
            w = 32 if insn.mnem.endswith("ss") else 64
            a = self._fp_operand(insn.ops[0], insn, w)
            b = self._fp_operand(insn.ops[1], insn, w)
            self.cmp = (a, b)
            self.cmp_width = w
            self.cmp_fp = True
            self.carry = self._simplify(Binary("<", a, b, w))
            self.overflow = Const(0, 64)
            return
        raw_a = self._read_operand(insn.ops[0], insn)
        raw_b = self._read_operand(insn.ops[1], insn)
        w = insn.ops[0].width or 64
        self.cmp_width = w
        if insn.mnem == "test":
            a = self._as_width(self._simplify(raw_a), w, False)
            b = self._as_width(self._simplify(raw_b), w, False)
            mask = self._simplify(Binary("&", a, b, w))
            self.cmp = (mask, Const(0, w))
            self.carry = Const(0, w)
            self.overflow = Const(0, w)
            return
        self.cmp = (raw_a, raw_b)
        if raw_a is not None and raw_b is not None:
            ua = self._as_width(self._simplify(raw_a), w, False)
            ub = self._as_width(self._simplify(raw_b), w, False)
            self.carry = self._simplify(Binary("<", ua, ub, w))
            sa = self._as_width(self._simplify(raw_a), w, True)
            sb = self._as_width(self._simplify(raw_b), w, True)
            res = self._simplify(Binary("-", sa, sb, w))
            self.overflow = self._of_expr(sa, sb, res, w, "sub")
        else:
            self.carry = None
            self.overflow = None

    def _build_condition(self, insn: Insn) -> Optional[Expr]:
        """Condition expression for a jcc, from the pending flags."""
        m = self._mnem(insn)
        if m not in JCC_COND:
            return None
        return self._flag_condition(m)

    def _flag_condition(self, m: str) -> Optional[Expr]:
        """Condition on the pending flags, named by a jcc mnemonic or alias."""
        if m not in JCC_COND:
            return None
        fv = self._pcmp_flags_var(self.cmp)
        if fv is not None:
            cond = self._pcmp_flag_condition(
                fv, m[1:] if m.startswith("j") else m)
            if cond is not None:
                return cond
        if m in ("jo", "jno"):
            return self._overflow_condition(m)
        if m in ("jp", "jnp"):
            return self._parity_condition(m)
        if not self.cmp_fp and self.cmp is not None:
            signed_jcc = {"jl", "jnge", "jge", "jnl", "jle", "jng",
                          "jg", "jnle", "js", "jns"}
            if m in signed_jcc:
                c = self._cc_condition(m[1:])
                if c is not None:
                    return self._simplify(c)
            if m in ("je", "jz", "jne", "jnz"):
                zf = self._zero_flag_condition()
                if zf is not None:
                    zf = self._simplify(zf)
                    if m in ("je", "jz"):
                        return zf
                    return self._simplify(Unary("!", zf, 32))
        op, signed = JCC_COND[m]
        if not signed and self.carry is not None:
            cc = m[1:] if m.startswith("j") else m
            c = self._cc_condition(cc)
            if c is not None:
                return self._simplify(c)
        if self.cmp is None:
            return self._carry_condition(m)
        a, b = self.cmp
        if a is None or b is None:
            return None
        if self.cmp_fp:
            a = self._simplify(a)
            b = self._simplify(b)
            if op in ("==", "!="):
                unordered = Call(target="br_x87_unordered", args=[a, b],
                                 width=32)
                odd = Binary("!=", unordered, Const(0, 32), 32)
                equal = Binary("==", a, b, X87_WIDTH)
                equal.fp = True
                either = Binary("||", equal, odd, 32)
                cond = either if op == "==" else Unary("!", either, 32)
                return self._simplify(cond)
            if op in ("<", "<="):
                cmp = Binary(">=" if op == "<" else ">", a, b, X87_WIDTH)
                cmp.fp = True
                return self._simplify(Unary("!", cmp, 32))
            cond = Binary(op, a, b, X87_WIDTH)
            cond.fp = True
            return self._simplify(cond)
        a = self._simplify(a)
        b = self._simplify(b)
        width = self.cmp_width or getattr(a, "width", 64) or 64
        a = self._as_width(a, width, signed)
        b = self._as_width(b, width, signed)
        if a is not None and a == b:
            truth = op in ("==", ">=", "<=")
            return Const(1 if truth else 0, width)
        if m in ("je", "jz") and isinstance(b, Const) and b.value == 0:
            cond = Binary("==", a, Const(0, width))
        elif m in ("jne", "jnz") and isinstance(b, Const) and b.value == 0:
            cond = Binary("!=", a, Const(0, width))
        else:
            cond = Binary(op, a, b)
        return self._simplify(cond)

    @staticmethod
    def _rax_reg(op) -> bool:
        """True when an operand register aliases the 64-bit RAX slot."""
        if op.kind == "reg" and op.reg:
            return canon_reg(op.reg) == "RAX"
        if op.kind == "mem" and op.mem is not None:
            for r in (op.mem.base, op.mem.index):
                if r and canon_reg(r) == "RAX":
                    return True
        return False

    def _call_reads_xmm_after(self, insn: Insn, reg: str) -> bool:
        """True when a later instruction reads an XMM lane before writing it."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return False
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return False
        zero_ops = ("xor", "sub", "pxor", "xorps", "xorpd")
        for nxt in blk.insns[pos:]:
            m = (nxt.mnem or "").lower()
            if m.startswith("j") or m in ("ret", "retf", "iret", "iretq",
                                          "call"):
                break
            ops = nxt.ops
            if not ops:
                continue
            reads = False
            writes = False
            first_writes = False
            if ops[0].kind == "reg" and ops[0].reg \
                    and canon_reg(ops[0].reg) == reg:
                same_reg = (len(ops) > 1 and ops[1].kind == "reg"
                            and ops[1].reg
                            and canon_reg(ops[1].reg) == reg)
                if same_reg and m in zero_ops:
                    return False
                if (m in self.READ_MODIFY or m in self.FP_ARITH
                        or m in self.FP_MINMAX or m in self.FP_BITWISE
                        or same_reg):
                    reads = True
                if m not in self.NON_WRITE_FIRST \
                        and not (m == "imul" and len(ops) == 1):
                    first_writes = True
            for op in (ops[1:] if ops[0].kind == "reg" else ops):
                if op.kind == "reg" and op.reg \
                        and canon_reg(op.reg) == reg:
                    reads = True
            if reads:
                return True
            if first_writes:
                writes = True
            if writes:
                return False
        return False

    def _call_result_reuses(self, insn: Insn) -> int:
        """Count later reads of RAX in this block before it is overwritten."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return 0
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return 0
        count = 0
        for nxt in blk.insns[pos:]:
            m = (nxt.mnem or "").lower()
            if m.startswith("j") or m in ("ret", "retf", "iret", "iretq"):
                if m.startswith("ret") and m in ("ret", "retf"):
                    count += 1
                break
            if m == "call":
                break
            ops = nxt.ops
            if not ops:
                continue
            reads = False
            writes = False
            first_writes = (ops[0].kind == "reg" and self._rax_reg(ops[0])
                            and m not in self.NON_WRITE_FIRST
                            and not (m == "imul" and len(ops) == 1))
            if ops[0].kind == "reg" and self._rax_reg(ops[0]):
                if m in self.READ_MODIFY or (
                        len(ops) > 1 and self._rax_reg(ops[1])
                        and m not in ("xor", "sub", "pxor")):
                    reads = True
                if first_writes:
                    writes = True
            for op in ops[1:] if ops[0].kind == "reg" else ops:
                if op.kind == "reg" and self._rax_reg(op):
                    reads = True
                elif op.kind == "mem" and self._rax_reg(op):
                    reads = True
            if reads:
                count += 1
            if writes:
                break
        return count

    def _call_result_rax_read_cfg(self, insn: Insn) -> bool:
        """True when a successor block reads RAX before overwriting it."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return False
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return False
        cfg = getattr(self, "_cfg", None)
        seen: Set[int] = set()
        work: List[Tuple[object, int]] = [(blk, pos)]
        steps = 0
        while work and steps < 512:
            b, start = work.pop(0)
            steps += 1
            if b.id in seen:
                continue
            seen.add(b.id)
            stopped = False
            insns = b.insns[start:]
            for nxt in insns:
                m = (nxt.mnem or "").lower()
                ops = nxt.ops
                if m == "call" or m in ("ret", "retf", "iret", "iretq"):
                    stopped = True
                    break
                if m.startswith("j") and (
                        not ops or ops[0].kind == "imm"):
                    continue
                if not ops:
                    continue
                reads = False
                writes = False
                first_writes = (ops[0].kind == "reg"
                                and self._rax_reg(ops[0])
                                and m not in self.NON_WRITE_FIRST
                                and not (m == "imul" and len(ops) == 1))
                if ops[0].kind == "reg" and self._rax_reg(ops[0]):
                    if m in self.READ_MODIFY or (
                            len(ops) > 1 and self._rax_reg(ops[1])
                            and m not in ("xor", "sub", "pxor")):
                        reads = True
                    if first_writes:
                        writes = True
                for op in (ops[1:] if ops[0].kind == "reg" else ops):
                    if op.kind == "reg" and self._rax_reg(op):
                        reads = True
                    elif op.kind == "mem" and self._rax_reg(op):
                        reads = True
                if reads:
                    return True
                if writes:
                    stopped = True
                    break
            if stopped or cfg is None:
                continue
            for sid in b.succ:
                sb = cfg.id_map.get(sid)
                if sb is not None and sb.id not in seen:
                    work.append((sb, 0))
        return False

    def _call_reads_xmm_cfg(self, insn: Insn, reg: str) -> bool:
        """True when reachable post-call code reads an XMM lane before writing it."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return False
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return False
        zero_ops = ("xor", "sub", "pxor", "xorps", "xorpd")

        def scan(insns: List[Insn], start: int) -> str:
            for nxt in insns[start:]:
                m = (nxt.mnem or "").lower()
                if m == "call" or m in ("ret", "retf", "iret", "iretq"):
                    return "stop"
                ops = nxt.ops
                if m.startswith("j"):
                    if not ops or ops[0].kind == "imm":
                        continue
                    return "stop"
                if not ops:
                    continue
                reads = False
                writes = False
                if ops[0].kind == "reg" and ops[0].reg \
                        and canon_reg(ops[0].reg) == reg:
                    same_reg = (len(ops) > 1 and ops[1].kind == "reg"
                                and ops[1].reg
                                and canon_reg(ops[1].reg) == reg)
                    if same_reg and m in zero_ops:
                        return "stop"
                    if (m in self.READ_MODIFY or m in self.FP_ARITH
                            or m in self.FP_MINMAX or m in self.FP_BITWISE
                            or same_reg):
                        reads = True
                    if m not in self.NON_WRITE_FIRST \
                            and not (m == "imul" and len(ops) == 1):
                        writes = True
                for op in (ops[1:] if ops[0].kind == "reg" else ops):
                    if op.kind == "reg" and op.reg \
                            and canon_reg(op.reg) == reg:
                        reads = True
                if reads:
                    return "read"
                if writes:
                    return "stop"
            return "fall"

        state = scan(blk.insns, pos)
        if state == "read":
            return True
        if state == "stop":
            return False
        cfg = getattr(self, "_cfg", None)
        if cfg is None:
            return False
        seen: Set[int] = {blk.id}
        work: List[int] = list(blk.succ)
        steps = 0
        while work and steps < 256:
            bid = work.pop(0)
            steps += 1
            if bid in seen:
                continue
            seen.add(bid)
            b = cfg.id_map.get(bid)
            if b is None:
                continue
            st = scan(b.insns, 0)
            if st == "read":
                return True
            if st == "fall":
                for sid in b.succ:
                    if sid not in seen:
                        work.append(sid)
        return False

    def _replay_var_value(self, expr: Optional[Expr],
                          stmts: List[Stmt]) -> Optional[Expr]:
        """Replay straight-line assignments to a materialized variable."""
        if not isinstance(expr, Var):
            return expr
        cur: Optional[Expr] = None
        seen_any = False
        for stmt in stmts:
            if not isinstance(stmt, Assign) or not isinstance(stmt.dst, Var) \
                    or stmt.dst.key != expr.key:
                continue
            src = stmt.src
            if seen_any:
                src = self._replace_vars(src, {expr.key: cur})
            elif any(isinstance(n, Var) and n.key == expr.key
                     for n in self._expr_walk(src)):
                return expr
            cur = src
            seen_any = True
        return cur if seen_any else expr

    def _reloc_ptr_addr(self, expr: Optional[Expr]) -> Optional[int]:
        """Evaluate a constant pointer expression through relocation slots."""
        if expr is None:
            return None
        if isinstance(expr, Global):
            return expr.addr
        if isinstance(expr, Binary) and expr.op == "+":
            if isinstance(expr.left, Const):
                base = self._reloc_ptr_addr(expr.right)
                return None if base is None else base + expr.left.value
            if isinstance(expr.right, Const):
                base = self._reloc_ptr_addr(expr.left)
                return None if base is None else base + expr.right.value
            return None
        if isinstance(expr, Load) and expr.addr is not None:
            addr = self._reloc_ptr_addr(expr.addr)
            if addr is None:
                return None
            return self.image.reloc_addends.get(addr)
        return None

    def _mem_field_call_target(self, op: Operand,
                               target_expr: Optional[Expr],
                               stmts: List[Stmt]) -> Optional[int]:
        """Resolve call [base+const] through a loaded struct/table pointer."""
        if op.kind != "mem" or op.mem is None or op.mem.index \
                or op.mem.rip_relative:
            return None
        base = target_expr
        if base is None:
            return None
        foff = op.mem.disp or 0
        if isinstance(base, Binary) and base.op == "+":
            if isinstance(base.right, Const):
                foff = base.right.value
                base = base.left
            elif isinstance(base.left, Const):
                foff = base.left.value
                base = base.right
        src = self._replay_var_value(base, stmts)
        if src is None:
            src = base
        obj = self._reloc_ptr_addr(src)
        if obj is not None:
            tgt = self.image.reloc_addends.get(obj + foff)
            if tgt is not None and self.image.is_executable(tgt):
                return tgt
        # The pointer-holding register can be loaded in predecessor blocks and
        # consumed at a shared call block (for example a conditional struct
        # pointer table).  Replay the predecessor register definition from its
        # raw instructions so merge-block calls still resolve their target.
        blk = getattr(self, "_cur_block", None)
        if isinstance(base, Var) and blk is not None and blk.pred:
            key = base.key
            reg = key.rsplit(":", 1)[-1] if ":" in key else ""
            cfg = getattr(self, "_cfg", None)
            if reg and cfg is not None:
                found: List[int] = []
                for pid in blk.pred:
                    pblk = cfg.id_map.get(pid)
                    if pblk is None:
                        return None
                    tgt = None
                    for ins in reversed(pblk.insns):
                        m = (ins.mnem or "").lower()
                        ops = ins.ops
                        if not ops or ops[0].kind != "reg" \
                                or not ops[0].reg:
                            continue
                        if canon_reg(ops[0].reg) != canon_reg(reg):
                            continue
                        if m == "mov" and len(ops) >= 2 \
                                and ops[1].kind == "mem" \
                                and ops[1].mem is not None:
                            slot = self._mem_absolute(ops[1].mem, ins)
                            if slot is not None:
                                obj = self.image.reloc_addends.get(slot)
                                if obj is not None:
                                    t = self.image.reloc_addends.get(obj + foff)
                                    if t is not None \
                                            and self.image.is_executable(t):
                                        tgt = t
                        break
                    if tgt is None:
                        return None
                    found.append(tgt)
                if found and all(t == found[0] for t in found):
                    return found[0]
        return None

    def _next_insn_reads_rax(self, insn: Insn) -> bool:
        """True when the very next instruction consumes the RAX call result."""
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return False
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return False
        if pos >= len(blk.insns):
            return False
        nxt = blk.insns[pos]
        m = (nxt.mnem or "").lower()
        if m in ("ret", "retf", "iret", "iretq"):
            return True
        if m.startswith("j") or m == "call":
            return False
        ops = nxt.ops
        if not ops:
            return False
        if ops[0].kind == "reg" and self._rax_reg(ops[0]):
            if m in self.READ_MODIFY or (
                    len(ops) > 1 and self._rax_reg(ops[1])
                    and m not in ("xor", "sub", "pxor")):
                return True
            if m not in self.NON_WRITE_FIRST and not (m == "imul" and len(ops) == 1):
                return False
        return any(self._rax_reg(op) for op in ops)

    def _xmm_arg_value(self, reg: str, want_width: int = 0) -> Optional[Expr]:
        if reg not in self._xmm_arg_active:
            # A vector/float value built locally in this function (for
            # example pshufd/paddd followed by a call) is not an incoming
            # argument register, but it is still a valid call argument.
            if not (reg in self.regs
                    and self._xmm_reg_widths.get(reg) in (32, 64, 128)):
                return None
        cur = self.regs.get(reg)
        if isinstance(cur, Var) and cur.is_param and cur.key.startswith("argf:"):
            if getattr(cur, "width", 0) == 128 and want_width in (32, 64):
                cur = None
            else:
                return cur
        bucket = self._xmm_var(reg)
        width = self._xmm_reg_widths.get(reg)
        if width not in (32, 64, 128):
            width = self._fp_known.get(reg, 64)
        slot = self._arg_slot.get(reg)
        if want_width in (32, 64):
            is_vec = False
        elif want_width == 128:
            is_vec = True
        else:
            is_vec = (width == 128
                      or self.vector_params.get(slot) == 128)
        if is_vec:
            if isinstance(cur, Var) and cur.is_param \
                    and cur.width == 128:
                return cur
            return Call(target="br_v16_from_bits", args=[bucket], width=128)
        if want_width in (32, 64):
            width = want_width
        if width not in (32, 64):
            return None
        return Load(addr=AddrOf(target=bucket), width=width, fp=True)

    @staticmethod
    def _operand_read_regs(ops) -> List[str]:
        out: List[str] = []
        for op in ops:
            if op.kind == "reg":
                out.append(canon_reg(op.reg))
            elif op.kind == "mem" and op.mem is not None:
                if op.mem.base:
                    out.append(canon_reg(op.mem.base))
                if op.mem.index:
                    out.append(canon_reg(op.mem.index))
        return out

    @staticmethod
    def _xmm_read_width(m: str, ops, reg: str) -> int:
        if m in ("cvtsd2ss", "cvtss2sd"):
            src_w = 64 if m == "cvtsd2ss" else 32
            dst_w = 32 if m == "cvtsd2ss" else 64
            if len(ops) > 1 and ops[1].kind == "reg" and canon_reg(ops[1].reg) == reg:
                return src_w
            if ops and ops[0].kind == "reg" and canon_reg(ops[0].reg) == reg:
                return dst_w
            return dst_w
        if m in ("cvtsd2si", "cvttsd2si"):
            return 64
        if m in ("cvtss2si", "cvttss2si"):
            return 32
        if m.endswith("ss") or m in ("movss",):
            return 32
        if m.endswith("sd") or m in ("movsd",):
            return 64
        if m in ("unpcklps", "unpckhps", "addps", "subps", "mulps",
                 "divps", "sqrtps", "maxps", "minps", "shufps",
                 "movlhps", "cmpps"):
            return 32
        if m in ("unpcklpd", "unpckhpd", "addpd", "subpd", "mulpd",
                 "divpd", "sqrtpd", "maxpd", "minpd", "shufpd",
                 "cmppd"):
            return 64
        if m == "movd":
            return 32
        if m == "movq":
            return 64
        return 0

    def _xmm_vector_reads(self, m: str, ops, reg: str) -> bool:
        """True when an instruction consumes all 128 bits of an XMM input."""
        if m in ("movaps", "movups", "movapd", "movupd", "movdqa",
                 "movdqu", "lddqu", "movntdqa"):
            if len(ops) >= 2 and ops[1].kind == "reg" \
                    and canon_reg(ops[1].reg) == reg:
                if ops[0].kind == "mem" \
                        and (ops[0].mem.width or 0) >= 128:
                    return True
            return False
        low_only = {"unpcklps", "unpcklpd", "movlhps", "movlps", "movlpd"}
        scalar_like = {"andps", "andpd", "orps", "orpd", "xorps", "xorpd",
                       "andnps", "andnpd"} | self.SSE_COMPARE_SCALAR
        vec_ops = ((set(self.PACKED_BIN) | set(self.PACKED_SHIFT)
                    | set(self.PACKED_IMM_BIN)
                    | set(self.PACKED_UNARY_IMM)
                    | set(self.PACKED_EXTRACT)
                    | set(self.PACKED_INSERT)
                    | set(self._SSE_PACK_OP_DEST)
                    | {"movmskps", "movmskpd", "pmovmskb", "extractps",
                       "insertps", "rcpps", "rsqrtps",
                       "blendvps", "blendvpd", "pblendvb"})
                   - low_only - scalar_like)
        if m in ("movlps", "movlpd", "movhps", "movhpd"):
            return any(op.kind == "reg" and canon_reg(op.reg) == reg
                       for op in ops)
        if m not in vec_ops:
            return False
        if m in self.PACKED_EXTRACT or m in ("movmskps", "movmskpd",
                                             "pmovmskb", "extractps"):
            return any(op.kind == "reg" and canon_reg(op.reg) == reg
                       for op in ops[1:])
        if m in self.PACKED_INSERT or m == "insertps":
            return bool(ops and ops[0].kind == "reg"
                        and canon_reg(ops[0].reg) == reg)
        if m == "movhlps":
            return (len(ops) >= 2 and ops[1].kind == "reg"
                    and canon_reg(ops[1].reg) == reg)
        return any(op.kind == "reg" and canon_reg(op.reg) == reg
                   for op in ops)

    def _probe_copy_vec_from(self, insn: Insn, dst: str) -> int:
        """Scan forward from a copy to decide if the copied value is a vector."""
        if not dst.startswith("XMM"):
            return 0
        va = insn.end
        cur = dst
        for _ in range(24):
            ni = self.dis.decode_one(va)
            if ni is None:
                return 0
            nm = (ni.mnem or "").lower()
            nops = ni.ops
            if nm in ("ret", "retf", "iret", "iretq") or nm == "call" \
                    or nm == "jmp" or nm.startswith("j"):
                return 0
            if self._xmm_vector_reads(nm, nops, cur):
                return 128
            sw = self._xmm_read_width(nm, nops, cur)
            if sw in (32, 64):
                return sw
            if nm in ("movaps", "movups", "movapd", "movupd", "movdqa",
                      "movdqu", "lddqu", "movntdqa") and len(nops) >= 2 \
                    and nops[1].kind == "reg" \
                    and canon_reg(nops[1].reg) == cur \
                    and nops[0].kind == "reg":
                nxt = canon_reg(nops[0].reg)
                if nxt.startswith("XMM") and nxt != cur:
                    cur = nxt
                    va = ni.end
                    continue
            if nops and nops[0].kind == "reg" \
                    and canon_reg(nops[0].reg) == cur \
                    and nm not in ("cmp", "test", "ucomisd", "comisd",
                                   "ucomiss", "comiss"):
                return 0
            va = ni.end
        return 0

    def _xmm_copy_src_width(self, insn: Insn, src: str) -> int:
        """Scalar width of a copied XMM source from its destination's first use."""
        m = (insn.mnem or "").lower()
        copy_ops = ("movaps", "movapd", "movups", "movupd",
                    "movdqa", "movdqu", "lddqu", "movntdqa")
        if m not in copy_ops or len(insn.ops) < 2:
            return 0
        ops = insn.ops
        if ops[0].kind != "reg" or ops[1].kind != "reg":
            return 0
        if canon_reg(ops[1].reg) != src:
            return 0
        dst = canon_reg(ops[0].reg)
        if not dst.startswith("XMM"):
            return 0
        va = insn.end
        limit = insn.end + 64
        steps = 0
        while va < limit and steps < 16:
            ni = self.dis.decode_one(va)
            if ni is None:
                break
            steps += 1
            va = ni.end
            nm = (ni.mnem or "").lower()
            nops = ni.ops
            if nm in ("ret", "retf", "iret", "iretq") or nm.startswith("j") \
                    or nm == "call" or nm == "jmp":
                break
            touched = False
            dst_is_src = False
            for oi, op in enumerate(nops):
                if op.kind != "reg" or canon_reg(op.reg) != dst:
                    continue
                touched = True
                if oi == 1 and nm in ("movd", "movq", "movss", "movsd",
                                      "movaps", "movapd", "movups", "movupd",
                                      "movdqa", "movdqu", "lddqu", "movntdqa"):
                    dst_is_src = True
                elif oi == 0 and (nm in self.READ_MODIFY or nm in copy_ops):
                    dst_is_src = True
            if not touched:
                continue
            if nm in ("movd", "movq"):
                if dst_is_src:
                    return 32 if nm == "movd" else 64
                return 0
            w = self._xmm_read_width(nm, nops, dst)
            if w in (32, 64):
                return w
            if nm in copy_ops and dst_is_src and nops \
                    and nops[0].kind == "reg" \
                    and nops[0].reg.startswith("XMM"):
                dst = canon_reg(nops[0].reg)
                continue
            return 0
        return 0

    def _xmm_load_used_as_bits(self, start: int, reg: str) -> bool:
        """True when a scalar XMM load feeds integer-bit unpacking magic.

        Compilers convert u64 values to double by loading the raw stack bits
        with movsd, interleaving them with a 2^52/2^51 magic constant via
        unpcklps, then subtracting. Such a stack slot is an integer argument,
        not a double argument.
        """
        reg = canon_reg(reg)
        bit_ops = {
            "unpcklps", "unpckhps", "unpcklpd", "unpckhpd",
            "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq",
            "punpckhbw", "punpckhwd", "punpckhdq", "punpckhqdq",
            "subpd", "subps", "addpd", "addps", "mulpd", "mulps",
            "divpd", "divps", "pand", "por", "pxor", "paddb", "paddw",
            "paddd", "paddq", "psubb", "psubw", "psubd", "psubq",
            "shufps", "shufpd", "pshufd", "pshuflw", "pshufhw",
            "movd", "movq",
        }
        va = start
        steps = 0
        seen: Set[int] = set()
        while va is not None and steps < 24 and va not in seen:
            seen.add(va)
            steps += 1
            ins = self.dis.decode_one(va)
            if ins is None:
                return False
            m = (ins.mnem or "").lower()
            ops = ins.ops
            touched = any(op.kind == "reg" and canon_reg(op.reg) == reg
                          for op in ops)
            if touched:
                if m in ("movq", "movd", "movsd", "movss", "movapd",
                         "movaps", "movups", "movupd", "movdqa", "movdqu", "lddqu", "movntdqa"):
                    if ops and ops[0].kind == "reg" \
                            and canon_reg(ops[0].reg) == reg:
                        return False
                    return m in bit_ops
                if m in bit_ops:
                    if m in ("unpcklps", "unpckhps", "unpcklpd", "unpckhpd") \
                            and len(ops) >= 2 and ops[0].kind == "reg" \
                            and ops[1].kind == "reg" \
                            and canon_reg(ops[0].reg) == canon_reg(ops[1].reg):
                        return False
                    return True
                return False
            if m in ("ret", "retf", "iret", "iretq", "jmp") or m.startswith("j"):
                return False
            va = ins.end
        return False

    def _probe_target_arg_sig(self, addr: Optional[int]) -> Optional[List[Tuple[str, int]]]:
        """Infer up to four register arguments from a target function.

        Uses must-defined dataflow so one branch writing a register cannot
        hide another branch reading the incoming argument value.
        """
        if addr is None:
            return None
        addr = self._probe_code_addr(addr)
        if addr in self._target_sig_cache:
            return self._target_sig_cache[addr]
        ints = list(self.abi.int_args[:4])
        floats = list(self.abi.float_args[:4])
        pos_of: Dict[str, Tuple[str, int]] = {}
        for i, r in enumerate(ints):
            pos_of[r] = ("I", i)
        for i, r in enumerate(floats):
            pos_of[r] = ("F", i)
        all_args = frozenset(pos_of)
        sig: List[Optional[str]] = [None] * 4
        sigw: List[int] = [0] * 4
        no_dest = {"cmp", "test", "push", "call", "jmp", "nop", "ret", "retf",
                   "iret", "iretq", "ucomisd", "comisd", "ucomiss", "comiss"}
        rmw = {"add", "sub", "addsd", "subsd", "mulsd", "divsd",
               "addss", "subss", "mulss", "divss", "and", "or",
               "xor", "shl", "shr", "sar", "inc", "dec", "neg", "not"}
        in_def: Dict[int, frozenset] = {addr: frozenset()}
        queue: List[int] = [addr]
        queued = {addr}
        ok = False
        steps = 0
        while queue and steps < 2048:
            va = queue.pop(0)
            queued.discard(va)
            steps += 1
            defined = in_def.get(va)
            if defined is None:
                continue
            ins = self.dis.decode_one(va)
            if ins is None:
                continue
            m = (ins.mnem or "").lower()
            ops = ins.ops
            reads: List[str] = []
            if ops and ops[0].kind == "reg":
                if m in no_dest or m.startswith("j"):
                    reads.extend(self._operand_read_regs(ops))
                else:
                    if m in rmw:
                        reads.append(canon_reg(ops[0].reg))
                    reads.extend(self._operand_read_regs(ops[1:]))
            else:
                reads.extend(self._operand_read_regs(ops))
            for r in reads:
                if r in defined or r not in pos_of:
                    continue
                cat, idx = pos_of[r]
                w = self._xmm_read_width(m, ops, r) if cat == "F" else 0
                if sig[idx] is None:
                    sig[idx] = cat
                    if cat == "F":
                        sigw[idx] = w
                elif sig[idx] != cat:
                    self._target_sig_cache[addr] = None
                    return None
                elif cat == "F" and sigw[idx] == 0 and w:
                    sigw[idx] = w
            if m in ("ret", "retf", "iret", "iretq"):
                ok = True
                out_def = defined
                succ: List[int] = []
            else:
                out_def = defined
                if m == "call":
                    out_def = all_args
                elif ops and ops[0].kind == "reg" and not m.startswith("j") \
                        and m not in no_dest:
                    out_def = defined | {canon_reg(ops[0].reg)}
                if m == "jmp":
                    if ops and ops[0].kind == "imm":
                        tgt = ops[0].imm
                        ptgt = self.image.plt_targets.get(tgt, tgt)
                        if ptgt in self.image.imports \
                                or ptgt in self.image.plt_imports:
                            opaque = True
                            succ = []
                        else:
                            succ = [ptgt]
                    else:
                        succ = []
                elif m.startswith("j"):
                    if ops and ops[0].kind == "imm":
                        succ = [ops[0].imm, ins.end]
                    else:
                        succ = [ins.end]
                else:
                    succ = [ins.end]
            for sv in succ:
                if sv == addr:
                    continue
                old = in_def.get(sv)
                newd = out_def if old is None else (old & out_def)
                if old is None or newd != old:
                    in_def[sv] = newd
                    if sv not in queued:
                        queue.append(sv)
                        queued.add(sv)
        if not ok:
            self._target_sig_cache[addr] = None
            return None
        out: List[Tuple[str, int]] = []
        for i, c in enumerate(sig):
            if c == "F":
                out.append(("F", sigw[i] or 64))
            elif c == "I":
                out.append(("I", 0))
            else:
                out.append(("?", 0))
        self._target_sig_cache[addr] = out
        return out

    def _reg_mentioned_before(self, reg: str, insn: Insn) -> bool:
        if self._reg_mention_fn is not self.fn:
            first: Dict[str, int] = {}
            for ins in self.fn.insns:
                for op in ins.ops:
                    if op.kind == "reg":
                        r = canon_reg(op.reg)
                        if r not in first or ins.addr < first[r]:
                            first[r] = ins.addr
                    elif op.kind == "mem" and op.mem is not None:
                        for rname in (op.mem.base, op.mem.index):
                            if rname:
                                r = canon_reg(rname)
                                if r not in first:
                                    first[r] = ins.addr
            self._reg_first_addr = first
            self._reg_mention_fn = self.fn
        seen = self._reg_first_addr.get(reg)
        return seen is not None and seen < insn.addr

    @staticmethod
    def _same_sysv_sig(a, b) -> bool:
        """Whether two SysV probes describe the same callable ABI.

        Integer and SSE registers are assigned independently, so the
        interleaving of first reads between the two classes does not change
        the calling convention as long as each class keeps its own order.
        """
        if a is None or b is None:
            return False
        if (a[0], a[1], a[2]) != (b[0], b[1], b[2]):
            return False
        def per_class(sig):
            return ([x for x in sig[3] if x[0] == "I"],
                    [x for x in sig[3] if x[0] != "I"])
        return per_class(a) == per_class(b)

    def _same_sysv_target(self, a: int, b: int) -> bool:
        """Whether two candidate targets share argument and return ABI."""
        if not self._same_sysv_sig(self._probe_sysv_target_args(a),
                                    self._probe_sysv_target_args(b)):
            return False
        return (self._probe_target_ret_ld(a) == self._probe_target_ret_ld(b)
                and self._probe_target_ret_struct(a)
                == self._probe_target_ret_struct(b)
                and self._probe_target_ret_fp(a)
                == self._probe_target_ret_fp(b)
                and self._probe_target_ret_128(a)
                == self._probe_target_ret_128(b))

    def _same_indirect_target(self, a: int, b: int) -> bool:
        """Whether two indirect-call targets share the active ABI signature."""
        if self.abi.name == "win64":
            return (self._probe_target_arg_sig(a) == self._probe_target_arg_sig(b)
                    and self._probe_target_ret_fp(a)
                    == self._probe_target_ret_fp(b))
        return self._same_sysv_target(a, b)

    def _probe_sysv_target_variadic(self, addr: int) -> bool:
        """True when the SysV target starts with a variadic prologue."""
        addr = self._probe_code_addr(addr)
        cached = self._sysv_variadic_cache.get(addr)
        if cached is not None:
            return cached
        if addr in self.image.imports or addr in self.image.plt_imports:
            self._sysv_variadic_cache[addr] = False
            return False
        insns: List[Insn] = []
        cur = addr
        for _ in range(96):
            ins = self.dis.decode_one(cur)
            if ins is None:
                break
            insns.append(ins)
            m = (ins.mnem or "").lower()
            if m in ("ret", "retf", "iret", "iretq", "jmp", "call"):
                break
            cur = ins.end
        result = self._is_variadic_prologue(insns)
        self._sysv_variadic_cache[addr] = result
        return result

    def _probe_sysv_target_args(
            self, addr: int, _depth: int = 0
    ) -> Optional[Tuple[int, List[int], List[Tuple[str, int]], List[Tuple[str, int]]]]:
        """Infer register argument counts, SSE widths and interleaving order.

        SysV keeps independent integer and SSE register sequences. The number
        of used registers in each class and the scalar width of each SSE
        argument determine the ABI; the first-read sequence inside the target
        supplies the source order when both classes are present.
        """
        if _depth > self.MAX_PROBE_DEPTH:
            return None
        addr = self._probe_code_addr(addr)
        if addr in self.image.imports or addr in self.image.plt_imports:
            ext_sig = self._external_sysv_sig(addr)
            if ext_sig is not None:
                return ext_sig
        if addr in self._sysv_sig_cache:
            return self._sysv_sig_cache[addr]
        active = self._sysv_probe_active
        if addr in active:
            return None
        active.add(addr)
        try:
            ints = list(self.abi.int_args)
            floats = list(self.abi.float_args)
            pos_of: Dict[str, Tuple[str, int]] = {}
            for i, r in enumerate(ints):
                pos_of[r] = ("I", i)
            for i, r in enumerate(floats):
                pos_of[r] = ("F", i)
            all_args = frozenset(pos_of)
            used_i: Set[int] = set()
            used_f: Dict[int, int] = {}
            seen_i: Dict[int, int] = {}
            seen_f: Dict[int, int] = {}
            saved_i: Dict[int, List[Tuple[str, int]]] = {}
            saved_f: Dict[int, List[Tuple[str, int]]] = {}
            saved_f_widths: Dict[int, int] = {}
            mem_slot_widths: Dict[Tuple[str, int], int] = {}
            stack_reads: Set[int] = set()
            seq = 0
            no_dest = {"cmp", "test", "push", "call", "jmp", "nop", "ret", "retf",
                       "iret", "iretq", "ucomisd", "comisd", "ucomiss", "comiss"}
            rmw = ({"add", "sub", "imul", "addsd", "subsd", "mulsd", "divsd",
                    "addss", "subss", "mulss", "divss", "and", "or",
                    "xor", "shl", "shr", "sar", "inc", "dec", "neg", "not"}
                   | set(self.PACKED_BIN) | set(self.PACKED_SHIFT)
                   | set(self.PACKED_IMM_BIN) | set(self.PACKED_INSERT)
                   | set(self._SSE_PACK_OP_DEST))
            in_def: Dict[int, frozenset] = {addr: frozenset()}
            queue: List[int] = [addr]
            queued = {addr}
            opaque = False
            steps = 0
            while queue and steps < 512:
                va = queue.pop(0)
                queued.discard(va)
                steps += 1
                defined = in_def.get(va)
                if defined is None:
                    continue
                ins = self.dis.decode_one(va)
                if ins is None:
                    continue
                m = (ins.mnem or "").lower()
                ops = ins.ops
                for oi, opv in enumerate(ops):
                    if opv.kind != "mem" or opv.mem is None:
                        continue
                    if opv.mem.base not in ("RBP", "EBP"):
                        continue
                    if oi == 0 and len(ops) >= 2 \
                            and ops[0].kind == "mem" \
                            and ops[1].kind in ("reg", "imm") \
                            and (m.startswith("mov")
                                 or m in ("fstp", "fst")):
                        continue
                    stack_reads.add(opv.mem.disp)
                    mw = opv.mem.width
                    if mw in (32, 64, 128):
                        mem_slot_widths[("RBP", opv.mem.disp)] = mw
                if m in ("call", "jmp") and (
                        not ops or ops[0].kind != "imm"):
                    opaque = True
                if m == "call" and ops and ops[0].kind == "imm":
                    tgt = self.image.plt_targets.get(ops[0].imm, ops[0].imm)
                    if tgt not in self.image.imports \
                            and tgt not in self.image.plt_imports \
                            and tgt != addr and tgt not in active:
                        csig = self._probe_sysv_target_args(tgt, _depth + 1)
                        if csig is not None:
                            c_int, c_widths, _cstack, _corder = csig
                            for ci in range(min(c_int, len(ints))):
                                r = ints[ci]
                                if r not in defined and ci not in used_i:
                                    used_i.add(ci)
                                    seen_i.setdefault(ci, seq)
                                    seq += 1
                            for ci, w in enumerate(c_widths[:len(floats)]):
                                r = floats[ci]
                                if r not in defined:
                                    if ci not in used_f:
                                        used_f[ci] = w if w in (32, 64, 128) else 64
                                        seen_f.setdefault(ci, seq)
                                        seq += 1
                                    elif used_f[ci] == 0 and w in (32, 64, 128):
                                        used_f[ci] = w
                                    elif w == 128 and used_f[ci] != 128:
                                        used_f[ci] = 128
                save_reg = None
                save_key: Optional[Tuple[str, int]] = None
                if m in ("mov", "movq", "movd", "movsd", "movss",
                         "movaps", "movups", "movdqa", "movdqu", "lddqu", "movntdqa") \
                        and len(ops) >= 2 and ops[0].kind == "mem" \
                        and ops[0].mem is not None \
                        and ops[0].mem.base in ("RBP", "EBP", "RSP", "ESP") \
                        and ops[1].kind == "reg":
                    cand = canon_reg(ops[1].reg)
                    if cand in pos_of:
                        save_reg = cand
                        b = ops[0].mem.base
                        if b in ("RBP", "EBP"):
                            save_key = ("RBP", ops[0].mem.disp)
                        else:
                            save_key = None
                zeroing = False
                if m in ("xor", "sub", "pxor", "xorps", "xorpd") \
                        and len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg" \
                        and canon_reg(ops[0].reg) == canon_reg(ops[1].reg):
                    zeroing = True
                single_arith = m in ("mul", "imul", "div", "idiv") \
                    and len(ops) == 1
                reads: List[str] = []
                if single_arith:
                    if m in ("div", "idiv") and ops[0].width != 8:
                        reads.append("RDX")
                    reads.extend(self._operand_read_regs(ops))
                elif zeroing or m == "pop" or (
                        m == "push"
                        and ins.addr in self._alignment_push_addrs(addr)):
                    pass
                elif ops and ops[0].kind == "reg":
                    if m in no_dest or m.startswith("j"):
                        reads.extend(self._operand_read_regs(ops))
                    else:
                        if m in rmw:
                            if not (m == "imul" and len(ops) >= 3):
                                reads.append(canon_reg(ops[0].reg))
                        reads.extend(self._operand_read_regs(ops[1:]))
                else:
                    reads.extend(self._operand_read_regs(ops))
                for r in reads:
                    if r in defined or r not in pos_of:
                        continue
                    cat, idx = pos_of[r]
                    if r == save_reg:
                        if cat == "I":
                            saved_i.setdefault(idx, []).append(save_key) \
                                if save_key is not None else \
                                saved_i.setdefault(idx, []).append(("RSP", 0))
                        else:
                            saved_f.setdefault(idx, []).append(save_key) \
                                if save_key is not None else \
                                saved_f.setdefault(idx, []).append(("RSP", 0))
                            spill_w = 0
                            if self._xmm_vector_reads(m, ops, r):
                                spill_w = 128
                            else:
                                spill_w = (ops[0].mem.width
                                           if ops and ops[0].mem else 0)
                                if spill_w not in (32, 64, 128):
                                    spill_w = self._xmm_read_width(m, ops, r)
                            if spill_w in (32, 64, 128):
                                saved_f_widths[idx] = spill_w
                        continue
                    if cat == "I":
                        if idx not in used_i:
                            used_i.add(idx)
                            seen_i.setdefault(idx, seq)
                            seq += 1
                    else:
                        w = 0
                        if self._xmm_vector_reads(m, ops, r):
                            w = 128
                        else:
                            w = self._xmm_read_width(m, ops, r)
                            if not w and m in (
                                    "movaps", "movapd", "movups",
                                    "movupd", "movdqa", "movdqu", "lddqu", "movntdqa"):
                                if len(ops) >= 2 and ops[0].kind == "reg" \
                                        and ops[1].kind == "reg" \
                                        and canon_reg(ops[1].reg) == r:
                                    dst_r = canon_reg(ops[0].reg)
                                    if dst_r.startswith("XMM") and dst_r != r:
                                        w = self._probe_copy_vec_from(
                                            ins, dst_r)
                                if not w:
                                    w = self._xmm_copy_src_width(ins, r)
                        if idx not in used_f:
                            used_f[idx] = w if w in (32, 64, 128) else 64
                            seen_f.setdefault(idx, seq)
                            seq += 1
                        elif used_f[idx] in (0, 32, 64):
                            if w == 128:
                                used_f[idx] = 128
                            elif used_f[idx] == 0 and w in (32, 64):
                                used_f[idx] = w
                if m in ("ret", "retf", "iret", "iretq") \
                        or self._call_is_noreturn(ins):
                    out_def = defined
                    succ: List[int] = []
                else:
                    out_def = defined
                    if m == "call":
                        out_def = all_args
                    elif single_arith:
                        # Byte mul/imul/div/idiv writes AX only; RDX remains
                        # an incoming value unless the function defines it.
                        if m in ("mul", "imul", "div", "idiv") \
                                and ops and ops[0].width == 8:
                            out_def = defined | {"RAX"}
                        else:
                            out_def = defined | {"RAX", "RDX"}
                    elif m in ("cqo", "cdq", "cwd"):
                        out_def = defined | {"RDX"}
                    elif m in ("cdqe", "cwde"):
                        out_def = defined | {"RAX"}
                    elif ops and ops[0].kind == "reg" and not m.startswith("j") \
                            and m not in no_dest:
                        out_def = defined | {canon_reg(ops[0].reg)}
                    if m == "jmp":
                        if ops and ops[0].kind == "imm":
                            tgt = ops[0].imm
                            ptgt = self.image.plt_targets.get(tgt, tgt)
                            if ptgt in self.image.imports \
                                    or ptgt in self.image.plt_imports:
                                opaque = True
                                succ = []
                            else:
                                succ = [ptgt]
                        else:
                            succ = []
                    elif m.startswith("j"):
                        if ops and ops[0].kind == "imm":
                            succ = [ops[0].imm, ins.end]
                        else:
                            succ = [ins.end]
                    else:
                        succ = [ins.end]
                for sv in succ:
                    if sv == addr:
                        continue
                    old = in_def.get(sv)
                    newd = out_def if old is None else (old & out_def)
                    if old is None or newd != old:
                        in_def[sv] = newd
                        if sv not in queued:
                            queue.append(sv)
                            queued.add(sv)
            if opaque or queue:
                self._sysv_sig_cache[addr] = None
                return None
            for idx in saved_i:
                if idx not in used_i:
                    used_i.add(idx)
                    seen_i.setdefault(idx, seq)
                    seq += 1
            for idx in saved_f:
                if idx not in used_f:
                    w = saved_f_widths.get(idx, 0)
                    if w not in (32, 64, 128):
                        for key in saved_f[idx]:
                            mw = mem_slot_widths.get(key, 0)
                            if mw in (32, 64, 128):
                                w = mw
                                break
                    used_f[idx] = w if w in (32, 64, 128) else 64
                    seen_f.setdefault(idx, seq)
                    seq += 1
            n_int = (max(used_i) + 1) if used_i else 0
            n_fp = (max(used_f) + 1) if used_f else 0
            widths = [used_f.get(i, 64) for i in range(n_fp)]
            items: List[Tuple[str, int]] = (
                [("I", i) for i in range(n_int)]
                + [("F", i) for i in range(n_fp)])
            if n_int and n_fp:
                slots: Dict[Tuple[str, int], int] = {}
                for idx, item in enumerate(sorted(
                        items,
                        key=lambda it: ((seen_i.get(it[1], 1 << 30)
                                         if it[0] == "I"
                                         else seen_f.get(it[1], 1 << 30)),
                                        0 if it[0] == "I" else 1,
                                        it[1]))):
                    slots[item] = idx
                for cat in ("I", "F"):
                    ordered = [(cat, i) for i in range(n_int if cat == "I" else n_fp)]
                    occ = sorted(slots[it] for it in ordered)
                    for it, slot in zip(ordered, occ):
                        slots[it] = slot
                order = sorted(items, key=lambda it: slots[it])
            else:
                order = items
            stack_sig = self._probe_sysv_stack_args(addr, _depth + 1)
            out = (n_int, widths, stack_sig, order)
            self._sysv_sig_cache[addr] = out
            return out
        finally:
            active.discard(addr)

    def _probe_sysv_stack_args(self, addr: int,
                               _depth: int = 0) -> List[Tuple[str, int]]:
        """Scan a SysV target for incoming reads above its return address."""
        if _depth > self.MAX_PROBE_DEPTH:
            return []
        size = self.image.symbol_sizes.get(addr, 0)
        if size <= 0:
            return []
        visiting = self._sysv_stack_active
        if addr in visiting:
            return []
        visiting.add(addr)
        try:
            return self._probe_sysv_stack_args_inner(addr, size, visiting, _depth)
        finally:
            visiting.discard(addr)

    def _probe_sysv_stack_args_inner(self, addr: int, size: int,
                                     visiting: set,
                                     depth: int = 0) -> List[Tuple[str, int]]:
        found: Dict[int, Tuple[str, int]] = {}
        out_src: Dict[int, int] = {}
        va0 = addr
        limit = addr + min(size, 4096)
        work: List[Tuple[int, Optional[int], Optional[int]]] = [(va0, 0, None)]
        seen: set = set()
        reg_stackptr: Dict[str, int] = {}
        reg_imm: Dict[str, int] = {}
        copy_reg: Dict[str, int] = {}
        copy_stack: Dict[int, int] = {}
        steps = 0
        while work and steps < 512:
            va, rsp_delta, rbp_off = work.pop()
            key = (va, rsp_delta, rbp_off)
            if key in seen:
                continue
            seen.add(key)
            steps += 1
            if va < addr or va >= limit:
                continue
            ins = self.dis.decode_one(va)
            if ins is None:
                continue
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if m in ("movdqa", "movdqu", "lddqu", "movntdqa", "movaps", "movapd",
                     "movups", "movupd") and len(ops) == 2:
                dst, src = ops
                if dst.kind == "reg" and dst.reg \
                        and canon_reg(dst.reg).startswith("XMM"):
                    dr = canon_reg(dst.reg)
                    if src.kind == "reg" and src.reg \
                            and canon_reg(src.reg).startswith("XMM"):
                        sr = canon_reg(src.reg)
                        if sr in copy_reg:
                            copy_reg[dr] = copy_reg[sr]
                        else:
                            copy_reg.pop(dr, None)
                    elif src.kind == "mem" and src.mem is not None \
                            and not src.mem.index:
                        sm = src.mem
                        so = None
                        if sm.base in ("RSP", "ESP") and rsp_delta is not None:
                            so = rsp_delta + sm.disp
                        elif sm.base in ("RBP", "EBP") and rbp_off is not None:
                            so = rbp_off + sm.disp
                        if so is not None and so >= 8:
                            copy_reg[dr] = so
                        else:
                            copy_reg.pop(dr, None)
                    else:
                        copy_reg.pop(dr, None)
                elif dst.kind == "mem" and dst.mem is not None \
                        and src.kind == "reg" and src.reg \
                        and canon_reg(src.reg).startswith("XMM"):
                    sr = canon_reg(src.reg)
                    dm = dst.mem
                    do = None
                    if dm.base in ("RSP", "ESP") and rsp_delta is not None:
                        do = rsp_delta + dm.disp
                    elif dm.base in ("RBP", "EBP") and rbp_off is not None:
                        do = rbp_off + dm.disp
                    if do is not None and not dm.index and sr in copy_reg:
                        copy_stack[do] = copy_reg[sr]
                    elif do is not None:
                        copy_stack.pop(do, None)
            elif ops and ops[0].kind == "reg" and ops[0].reg \
                    and canon_reg(ops[0].reg).startswith("XMM"):
                copy_reg.pop(canon_reg(ops[0].reg), None)
            if m.startswith("rep") and "movs" in m:
                src_off = reg_stackptr.get("RSI")
                dst_off = reg_stackptr.get("RDI")
                cnt = reg_imm.get("RCX")
                esz = 4
                if len(ops) > 1 and ops[1].kind == "mem" \
                        and ops[1].mem is not None and ops[1].mem.width:
                    esz = max(1, ops[1].mem.width // 8)
                if cnt is not None and cnt > 0:
                    nbytes = cnt * esz
                    if src_off is not None and src_off >= 8:
                        for x in range(0, nbytes - 7, 8):
                            off = src_off + x
                            if off >= 8 and (off - 8) % 8 == 0:
                                found.setdefault((off - 8) // 8, ("I", 0))
                    if dst_off is not None and src_off is not None:
                        for x in range(0, nbytes - 7, 8):
                            copy_stack[dst_off + x] = src_off + x
                    elif dst_off is not None:
                        for x in range(0, nbytes - 7, 8):
                            copy_stack.pop(dst_off + x, None)
            if m == "lea" and len(ops) == 2 and ops[0].kind == "reg" \
                    and ops[1].kind == "mem" and ops[1].mem is not None:
                dst = canon_reg(ops[0].reg)
                if dst not in ("RSP", "ESP"):
                    mem0 = ops[1].mem
                    if mem0.base in ("RSP", "ESP") and rsp_delta is not None:
                        reg_stackptr[dst] = rsp_delta + mem0.disp
                    elif mem0.base in ("RBP", "EBP") and rbp_off is not None:
                        reg_stackptr[dst] = rbp_off + mem0.disp
                    else:
                        reg_stackptr.pop(dst, None)
            elif ops and ops[0].kind == "reg":
                dst = canon_reg(ops[0].reg)
                if dst not in ("RSP", "ESP"):
                    if m in ("mov", "movabs") and len(ops) == 2 \
                            and ops[1].kind == "imm":
                        reg_imm[dst] = ops[1].imm
                    else:
                        reg_imm.pop(dst, None)
                    if m in ("mov", "movabs") and len(ops) == 2 \
                            and ops[1].kind == "reg" and ops[1].reg:
                        src = canon_reg(ops[1].reg)
                        if src in ("RSP", "ESP") and rsp_delta is not None:
                            reg_stackptr[dst] = rsp_delta
                        elif src in ("RBP", "EBP") and rbp_off is not None:
                            reg_stackptr[dst] = rbp_off
                        elif src in reg_stackptr:
                            reg_stackptr[dst] = reg_stackptr[src]
                        else:
                            reg_stackptr.pop(dst, None)
                    else:
                        reg_stackptr.pop(dst, None)
            for i, op in enumerate(ops):
                if op.kind != "mem" or op.mem is None:
                    continue
                if m == "lea":
                    continue
                mem = op.mem
                off = None
                if mem.base in ("RBP", "EBP") and rbp_off is not None:
                    off = rbp_off + mem.disp
                elif mem.base in ("RSP", "ESP") and rsp_delta is not None:
                    off = rsp_delta + mem.disp
                if off is None:
                    continue
                if off < 8 or (off - 8) % 8 != 0:
                    if m in ("fld", "fldt") and off in copy_stack:
                        src_off = copy_stack[off]
                        if src_off >= 8 and (src_off - 8) % 8 == 0:
                            sidx = (src_off - 8) // 8
                            if sidx <= 64:
                                found[sidx] = ("L", 80)
                                if found.get(sidx + 1) != ("L", 80):
                                    found[sidx + 1] = ("L2", 0)
                    continue
                x87_load = m.startswith("fld") or m.startswith("fild")
                is_write = (i == 0 and not x87_load
                            and m not in X87_MEM_READ and m not in (
                    "cmp", "test", "add", "sub", "or", "and", "xor",
                    "addsd", "subsd", "mulsd", "divsd", "addss", "subss",
                    "mulss", "divss", "comisd", "ucomisd", "comiss",
                    "ucomiss", "push", "call", "jmp", "lea"))
                if is_write:
                    continue
                idx = (off - 8) // 8
                if idx > 64:
                    continue
                cat = "I"
                w = 0
                if m in ("fld", "fldt"):
                    memw = op.width or (op.mem.width if op.mem else 0)
                    if memw >= 80 or m == "fldt":
                        cat, w = "L", 80
                        if off in copy_stack:
                            src_off = copy_stack[off]
                            if src_off >= 8 and (src_off - 8) % 8 == 0:
                                sidx = (src_off - 8) // 8
                                if sidx <= 64:
                                    idx = sidx
                    elif memw == 64:
                        cat, w = "F", 64
                    elif memw == 32:
                        cat, w = "F", 32
                elif m == "fldl":
                    cat, w = "F", 64
                elif m == "flds":
                    cat, w = "F", 32
                elif m.endswith("sd") or m in ("movq",):
                    cat, w = "F", 64
                elif m.endswith("ss"):
                    cat, w = "F", 32
                elif m in ("cvtss2sd", "cvtsd2ss", "cvtsi2sd", "cvtsi2ss",
                           "cvttsd2si", "cvtsd2si", "cvttss2si", "cvtss2si"):
                    cat = "F"
                    w = 64 if "sd" in m else 32
                if cat == "L":
                    found[idx] = ("L", 80)
                    if found.get(idx + 1) != ("L", 80):
                        found[idx + 1] = ("L2", 0)
                else:
                    found.setdefault(idx, (cat, w))
            if m == "call":
                copy_reg.clear()
            if m in ("call", "jmp") and ops and ops[0].kind == "imm" \
                    and rsp_delta is not None:
                tgt = self.image.plt_targets.get(ops[0].imm, ops[0].imm)
                if tgt not in self.image.imports \
                        and tgt not in self.image.plt_imports \
                        and tgt != addr:
                    csig = self._probe_sysv_target_args(tgt, depth + 1)
                    if csig is not None and csig[2]:
                        cstack = csig[2]
                        for j, (cat, w) in enumerate(cstack):
                            if cat == "L2":
                                continue
                            if m == "jmp":
                                if rsp_delta % 8 != 0:
                                    continue
                                src_off = 8 + rsp_delta + j * 8
                            else:
                                src_off = out_src.get(rsp_delta + j * 8)
                            if src_off is None or src_off < 8 \
                                    or (src_off - 8) % 8 != 0:
                                continue
                            sidx = (src_off - 8) // 8
                            if sidx > 64:
                                continue
                            if cat == "L":
                                found[sidx] = ("L", 80)
                                if found.get(sidx + 1) != ("L", 80):
                                    found[sidx + 1] = ("L2", 0)
                            elif cat in ("F", "I"):
                                found[sidx] = (cat, w)
            next_rsp = rsp_delta
            next_rbp = rbp_off
            push_src_off = None
            if m == "push" and ops and ops[0].kind == "mem" \
                    and ops[0].mem is not None:
                pm = ops[0].mem
                if pm.base in ("RBP", "EBP") and rbp_off is not None:
                    push_src_off = rbp_off + pm.disp
                elif pm.base in ("RSP", "ESP") and rsp_delta is not None:
                    push_src_off = rsp_delta + pm.disp
            if m in ("push", "pop"):
                op = ops[0] if ops else None
                reg = (op.reg or "").upper() if (
                    op is not None and op.kind == "reg") else ""
                if reg in ("RSP", "ESP"):
                    next_rsp = None
                elif next_rsp is not None:
                    next_rsp += -8 if m == "push" else 8
                    if m == "push" and push_src_off is not None:
                        out_src[next_rsp] = push_src_off
            elif m == "leave":
                next_rsp = (None if rbp_off is None else rbp_off + 8)
                next_rbp = None
            elif m == "lea" and len(ops) == 2:
                a, b = ops
                if a.kind == "reg" and b.kind == "mem" and b.mem:
                    dst = canon_reg(a.reg)
                    mem = b.mem
                    if dst in ("RBP", "EBP") and mem.base in ("RSP", "ESP") \
                            and not mem.index:
                        next_rbp = (None if next_rsp is None
                                    else next_rsp + mem.disp)
                    elif dst in ("RSP", "ESP"):
                        if mem.base in ("RSP", "ESP") and not mem.index \
                                and next_rsp is not None:
                            next_rsp += mem.disp
                        else:
                            next_rsp = None
            elif m == "mov" and len(ops) == 2:
                a, b = ops
                if a.kind == "reg":
                    dst = canon_reg(a.reg)
                    if dst in ("RBP", "EBP") and b.kind == "reg" \
                            and canon_reg(b.reg) in ("RSP", "ESP"):
                        next_rbp = next_rsp
                    elif dst in ("RSP", "ESP"):
                        if b.kind == "reg" \
                                and canon_reg(b.reg) in ("RBP", "EBP"):
                            next_rsp = next_rbp
                        elif not (b.kind == "reg"
                                  and canon_reg(b.reg) in ("RSP", "ESP")):
                            next_rsp = None
            elif m in ("sub", "add") and len(ops) == 2 \
                    and ops[0].kind == "reg" \
                    and canon_reg(ops[0].reg) in ("RSP", "ESP"):
                if ops[1].kind == "imm" and next_rsp is not None:
                    next_rsp += -ops[1].imm if m == "sub" else ops[1].imm
                elif ops[1].kind == "reg":
                    next_rsp = None
            elif m in ("and", "or", "xor") and len(ops) == 2 \
                    and ops[0].kind == "reg" \
                    and canon_reg(ops[0].reg) in ("RSP", "ESP"):
                next_rsp = None
            if m in ("ret", "retf", "iret", "iretq"):
                continue
            if m == "jmp":
                if ops and ops[0].kind == "imm":
                    tgt = ops[0].imm
                    if addr <= tgt < limit:
                        work.append((tgt, next_rsp, next_rbp))
                continue
            if m.startswith("j"):
                tgt = ops[0].imm if ops and ops[0].kind == "imm" else None
                if tgt is not None and addr <= tgt < limit:
                    work.append((tgt, next_rsp, next_rbp))
                if ins.end < limit:
                    work.append((ins.end, next_rsp, next_rbp))
                continue
            if ins.end < limit:
                work.append((ins.end, next_rsp, next_rbp))
        if not found:
            return []
        n = max(found) + 1
        return [found.get(i, ("I", 0)) for i in range(n)]

    def _fresh_param_slot(self) -> int:
        used = set(self._arg_slot.values()) | self.params_used
        return (max(used) + 1) if used else 0

    def _sysv_seed_param(self, reg: str, width: int, cat: str) -> Var:
        slot = self._arg_slot.get(reg)
        if slot is None or slot >= self.abi.capacity:
            slot = self._fresh_param_slot()
            self._arg_slot[reg] = slot
        if cat == "F":
            if width == 128:
                # A parameter already used as a scalar float/double keeps
                # that narrower signature.  Declaring the same slot as
                # br_v16 later left earlier scalar uses calling
                # br_f64_to_bits on a vector parameter, which does not
                # compile; the scalar view is the one already established
                # in the lifted statements.
                scalar = self.float_params.get(slot)
                if scalar in (32, 64):
                    var = Var(key=f"argf:{slot}", name=f"a{slot + 1}",
                              width=scalar, is_param=True)
                    self.params_used.add(slot)
                    self._xmm_arg_active.add(reg)
                    if self.regs.get(reg) is None:
                        self.regs[reg] = var
                    return var
                var = Var(key=f"argf:{slot}", name=f"a{slot + 1}",
                          width=128, is_param=True)
                self.params_used.add(slot)
                self.vector_params[slot] = 128
                self.xmm_params[reg] = var
                self.regs[reg] = var
                self._xmm_arg_active.add(reg)
                self._xmm_reg_widths[reg] = 128
                self._fp_known[reg] = 128
                return var
            w = width if width in (32, 64) else 64
            if self.vector_params.get(slot) == 128:
                # Symmetric conflict: keep the 128-bit parameter and read
                # its low scalar lane from the seeded XMM bucket instead of
                # adding a second declaration for the same ABI slot.
                self._xmm_arg_active.add(reg)
                bucket = self._xmm_var(reg)
                self._fp_known[reg] = 128
                self._xmm_reg_widths[reg] = 128
                return Load(addr=AddrOf(target=bucket), width=w, fp=True)
            var = self._float_param(slot, w)
            self.xmm_params[reg] = var
            self.regs[reg] = var
            self._xmm_arg_active.add(reg)
            self._xmm_reg_widths[reg] = w
            self._fp_known[reg] = w
            return var
        var = self._param(slot)
        self.regs[reg] = var
        return var

    def _push_src_stack_off(self, rsp_off: int) -> Optional[int]:
        """Entry-relative stack offset a qword push was copied from."""
        key = self._push_src.get(rsp_off)
        if not isinstance(key, str) or not key.startswith("stk:"):
            return None
        try:
            return int(key[4:])
        except ValueError:
            return None

    def _note_ld_push_span(self, lo_off: int, hi_off: int) -> None:
        """Record that a copied 16-byte stack argument is a long double."""
        src_lo = self._push_src_stack_off(lo_off)
        src_hi = self._push_src_stack_off(hi_off)
        if src_lo is None or src_hi is None or src_lo < 8:
            return
        if src_hi == src_lo + 8:
            self._ld_stack_starts.add(src_lo)

    def _sysv_stack_ld_arg(self, off: int, tail: bool) -> Optional[Expr]:
        """Build one 16-byte SysV long double stack argument at byte off."""
        var = self.stackvars.get(f"stk:{off}")
        if var is None and tail and self.uses_fp \
                and self.abi.name == "sysv":
            delta = (self.abi.stack_arg_start_rbp
                     - self.abi.stack_arg_start_rsp)
            candidate = self.stackvars.get(f"stk:{off + delta}")
            if candidate is not None and candidate.width == X87_WIDTH:
                var = candidate
        lo = self._push_slots.get(off)
        hi = self._push_slots.get(off + 8)
        if lo is not None and hi is not None:
            self._note_ld_push_span(off, off + 8)
            return Call(target="br_f80_bits",
                        args=[self._simplify(lo), self._simplify(hi)],
                        width=X87_WIDTH)
        if var is not None and var.width == X87_WIDTH:
            return Load(addr=AddrOf(target=var), width=X87_WIDTH, fp=True)
        if var is None and tail:
            var = self._sysv_incoming_stack_param(off, "L", X87_WIDTH)
        if var is not None:
            if var.width < X87_WIDTH:
                var.width = X87_WIDTH
                self._fp_slot_keys.add(var.key)
                self._ld_stack_starts.add(off)
            return Load(addr=AddrOf(target=var), width=X87_WIDTH, fp=True)
        return None

    def _stack_slot_read_after(self, insn: Insn, off: int) -> bool:
        """Whether a pending stack slot is read later in this basic block.

        Distinguishes outgoing stack arguments (dead after the call) from
        local temporaries that happen to sit contiguously above them.
        """
        va = insn.end
        rsp = self.rsp_rel
        blk = getattr(self, "_cur_block", None)
        limit = (blk.insns[-1].end if blk is not None and blk.insns
                 else getattr(getattr(self, "fn", None), "end", None))
        for _ in range(64):
            if limit is not None and va >= limit:
                return False
            nxt = self.dis.decode_one(va)
            if nxt is None:
                return False
            m = (nxt.mnem or "").lower()
            ops = nxt.ops
            if m in ("ret", "retf", "iret", "iretq") or m.startswith("j"):
                return False
            if m == "call":
                return False
            for i, op in enumerate(ops):
                if op.kind != "mem" or op.mem is None:
                    continue
                if m == "lea":
                    continue
                if i == 0 and m in (
                        "mov", "movabs", "movzb", "movzw", "movsx", "movsxd",
                        "movss", "movsd", "movups", "movaps", "movdqu", "lddqu",
                        "movdqa", "movq", "fst", "fstp", "fist", "fistp",
                        "fisttp", "fbstp", "fstcw", "fnstcw", "fstsw"):
                    continue
                mem = op.mem
                if mem.base in ("RSP", "ESP") and rsp is not None:
                    moff = rsp + mem.disp
                elif mem.base in ("RBP", "EBP") and self.fp_off is not None:
                    moff = self.fp_off + mem.disp
                else:
                    continue
                nbytes = max(1, (op.width or mem.width or 64) // 8)
                if moff < off + 16 and moff + nbytes > off:
                    return True
            if m == "lea" and len(ops) == 2 and ops[0].kind == "reg" \
                    and ops[1].kind == "mem" and ops[1].mem \
                    and canon_reg(ops[0].reg) in ("RSP", "ESP") \
                    and ops[1].mem.base in ("RSP", "ESP") \
                    and not ops[1].mem.index and rsp is not None:
                rsp += ops[1].mem.disp
            elif m in ("add", "sub") and len(ops) == 2 \
                    and ops[0].kind == "reg" and ops[1].kind == "imm" \
                    and canon_reg(ops[0].reg) in ("RSP", "ESP") \
                    and rsp is not None:
                rsp += ops[1].imm if m == "add" else -ops[1].imm
            elif m == "push" and rsp is not None:
                rsp -= 8
            elif m == "pop" and rsp is not None:
                rsp += 8
            elif m == "leave":
                rsp = self.fp_off
            va = nxt.end
        return False

    def _sysv_vec_vararg_count(self, insn: Insn) -> Optional[int]:
        """Vector-register count for a variadic SysV call (AL before call)."""
        blk = getattr(self, "_cur_block", None)
        if blk is not None:
            for prev in reversed(blk.insns):
                if prev.addr >= insn.addr:
                    continue
                m = (prev.mnem or "").lower()
                ops = prev.ops
                if m in ("jmp", "ret", "call"):
                    break
                writes_rax = False
                for i, opv in enumerate(ops):
                    if opv.kind != "reg":
                        continue
                    c = canon_reg(opv.reg)
                    if i == 0 and c == "RAX":
                        writes_rax = True
                        regname = (opv.reg or "").upper()
                        if m in ("mov", "movabs") and len(ops) == 2                                 and ops[1].kind == "imm":
                            if regname in ("AL", "EAX", "RAX", "AX"):
                                return int(ops[1].imm) & 0xff
                            break
                        if m == "xor" and len(ops) == 2                                 and ops[1].kind == "reg" \
                                and canon_reg(ops[1].reg) == "RAX":
                            return 0
                        break
                if writes_rax:
                    break
        rax = self.regs.get("RAX")
        if isinstance(rax, Const):
            return int(rax.value) & 0xff
        return None

    def _sysv_varargs_call_args(self, insn: Insn, n_fixed: int,
                                tail: bool, name: str = "") -> List[Expr]:
        """Arguments for a known variadic libc import."""
        ints = list(self.abi.int_args)
        floats = list(self.abi.float_args)
        args: List[Expr] = []
        fixed_n = min(n_fixed, len(ints))
        fixed_pass = all(
            r not in self.regs and r not in self._arg_written
            and not self._reg_mentioned_before(r, insn)
            for r in ints[:fixed_n]
        )
        for i in range(fixed_n):
            r = ints[i]
            v = self.regs.get(r)
            if v is None:
                v = self._sysv_seed_param(r, 64, "I")
            args.append(self._simplify(v))
        last_extra = fixed_n - 1
        for j in range(fixed_n, len(ints)):
            r = ints[j]
            explicit = (r in self.regs or r in self._arg_written
                        or self._reg_mentioned_before(r, insn))
            if explicit:
                last_extra = j
        optional_n = LIBC_VARARGS_OPTIONAL_INT.get(name, fixed_n)
        if fixed_pass and last_extra < fixed_n and optional_n > fixed_n:
            for j in range(fixed_n, min(optional_n, len(ints))):
                r = ints[j]
                if (r in self.regs or r in self._arg_written
                        or self._reg_mentioned_before(r, insn)):
                    continue
                self._sysv_seed_param(r, 64, "I")
                last_extra = j
        for j in range(fixed_n, last_extra + 1):
            r = ints[j]
            v = self.regs.get(r)
            if v is None:
                if (r in self._arg_written
                        or self._reg_mentioned_before(r, insn)):
                    v = self._read_reg(r, 64)
                else:
                    v = Const(0, 64)
            args.append(self._simplify(v))
        n_vec = self._sysv_vec_vararg_count(insn)
        if n_vec is None:
            active = [i for i, r in enumerate(floats)
                      if r in self._xmm_arg_active
                      or self.regs.get(r) is not None]
            n_vec = (max(active) + 1) if active else 0
        n_vec = max(0, min(int(n_vec), len(floats)))
        for j in range(n_vec):
            r = floats[j]
            fv = self._xmm_arg_value(r)
            if fv is None:
                fv = self._sysv_seed_param(r, 64, "F")
            args.append(self._simplify(fv))
        if not tail and self.rsp_rel is not None:
            off = self.rsp_rel
            for _ in range(64):
                pushed = self._push_slots.get(off)
                svar = self.stackvars.get(f"stk:{off}")
                if pushed is not None:
                    args.append(self._simplify(pushed))
                elif svar is not None:
                    if (svar.width and svar.width > 64
                            and self._stack_slot_read_after(insn, off)):
                        break
                    fpw = self._stack_fp.get(off)
                    if fpw in (32, 64):
                        args.append(Load(addr=AddrOf(target=svar),
                                         width=fpw, fp=True))
                    else:
                        args.append(self._simplify(svar))
                    if svar.width and svar.width > 64:
                        off += 8
                else:
                    break
                off += 8
        return args

    def _sysv_call_args(self, insn: Insn, target_addr: Optional[int],
                        op: Operand, tail: bool = False,
                        ret_struct: str = "") -> List[Expr]:
        ints = list(self.abi.int_args)
        floats = list(self.abi.float_args)
        target_reg = canon_reg(op.reg) if op.kind == "reg" else None
        sig: Optional[Tuple[int, List[int], List[Tuple[str, int]],
                            List[Tuple[str, int]]]] = None
        if target_addr is not None and target_addr not in self.image.imports \
                and target_addr not in self.image.plt_imports:
            probe_addr = self.image.plt_targets.get(target_addr, target_addr)
            if probe_addr not in self.image.imports \
                    and probe_addr not in self.image.plt_imports:
                sig = self._probe_sysv_target_args(probe_addr)
        args: List[Expr] = []
        external_target = (target_addr is not None and (
            target_addr in self.image.imports
            or target_addr in self.image.plt_imports))
        variadic_target = False
        if sig is not None and not external_target and target_addr is not None:
            probe_addr = self.image.plt_targets.get(target_addr, target_addr)
            if probe_addr not in self.image.imports \
                    and probe_addr not in self.image.plt_imports:
                variadic_target = self._probe_sysv_target_variadic(probe_addr)
        if sig is None and external_target:
            raw_name = self._import_raw_name(target_addr)
            var_n = LIBC_VARARGS_SIGS.get(raw_name)
            if var_n is not None:
                return self._sysv_varargs_call_args(insn, var_n, tail, raw_name)
            ext_ld = self._external_ld_sig(target_addr)
            if ext_ld is not None:
                stack_ld: List[Tuple[str, int]] = []
                for _ in ext_ld:
                    stack_ld.append(("L", X87_WIDTH))
                    stack_ld.append(("L2", 0))
                sig = (0, [], stack_ld, [])
            else:
                fp_name = self._fp_lookup_name(raw_name)
                mixed_ld = LIBC_LD_MIXED_SIGS.get(fp_name)
                ld_in = LIBC_LD_IN_SIGS.get(fp_name)
                ld_int = LIBC_LD_INT_SIGS.get(fp_name)
                if mixed_ld is not None:
                    sig = self._ld_category_sig(mixed_ld[0])
                elif ld_in is not None:
                    sig = self._ld_category_sig(ld_in)
                elif ld_int is not None:
                    sig = (ld_int[0], list(ld_int[1]), [],
                           list(ld_int[2]))
                else:
                    ext_spec = self._external_fp_sig(target_addr)
                    if ext_spec is not None:
                        sig = (ext_spec[0], list(ext_spec[1]), [],
                               list(ext_spec[2]))
        if sig is None and not external_target:
            for r in ints:
                if r == target_reg:
                    continue
                if self.regs.get(r) is None and r not in self._arg_written \
                        and not self._reg_mentioned_before(r, insn):
                    self._sysv_seed_param(r, 64, "I")
            for r in floats:
                if r == target_reg:
                    continue
                if r in self.regs or r in self._xmm_arg_active:
                    continue
                if r in self._arg_written \
                        or self._reg_mentioned_before(r, insn):
                    continue
                self._sysv_seed_param(r, 64, "F")
        if sig is not None:
            n_int, widths, stack_sig, order = sig
            if ret_struct == "sse_int" and not widths:
                widths = [64] + list(widths)
                order = list(order) + [("F", 0)]
            n_fp = len(widths)
            ints_l = ints[:min(n_int, len(ints))]
            floats_l = floats[:min(n_fp, len(floats))]
            any_explicit = any(
                r != target_reg and (
                    self._reg_mentioned_before(r, insn)
                    or r in self._arg_written)
                for r in list(ints_l) + list(floats_l))
            int_vals: Dict[int, Expr] = {}
            int_keep = 0
            n_int_emit = len(ints) if variadic_target else n_int
            for i in range(n_int_emit):
                if i >= len(ints):
                    if tail and self.abi.name == "sysv":
                        int_vals[i] = self._thunk_param(i, "I", 64)
                        int_keep = i + 1
                        continue
                    break
                r = ints[i]
                v = self.regs.get(r)
                if variadic_target:
                    int_vals[i] = self._simplify(v) if v is not None \
                        else Const(0, 64)
                    int_keep = i + 1
                    continue
                explicit = (r != target_reg and (
                    self._reg_mentioned_before(r, insn)
                    or r in self._arg_written))
                if v is None and r != target_reg and not explicit:
                    v = self._sysv_seed_param(r, 64, "I")
                    explicit = True
                if v is not None or explicit:
                    int_vals[i] = self._simplify(
                        v if v is not None else Const(0, 64))
                    int_keep = i + 1
                else:
                    int_vals[i] = Const(0, 64)
            float_vals: Dict[int, Expr] = {}
            float_keep = 0
            for i, w in enumerate(widths[:len(floats)]):
                r = floats[i]
                fv = self._xmm_arg_value(r, w)
                if variadic_target:
                    if fv is None:
                        if w == 128:
                            fv = Call(target="br_v16_from_bits",
                                      args=[Const(0, 128)], width=128)
                        else:
                            fv = Cast(arg=Const(0, 64), width=w, fp=True)
                    elif w in (32, 64) and isinstance(fv, Load) \
                            and fv.fp and fv.width != w \
                            and isinstance(fv.addr, AddrOf) \
                            and isinstance(fv.addr.target, Var):
                        fv = Load(addr=fv.addr, width=w, fp=True)
                    float_vals[i] = self._simplify(fv)
                    float_keep = i + 1
                    continue
                explicit = (r != target_reg and (
                    self._reg_mentioned_before(r, insn)
                    or r in self._arg_written
                    or r in self._xmm_arg_active))
                if fv is None and r != target_reg \
                        and not self._reg_mentioned_before(r, insn):
                    fv = self._sysv_seed_param(r, w, "F")
                    explicit = True
                if fv is not None or explicit:
                    if fv is None:
                        if w == 128:
                            fv = Call(target="br_v16_from_bits",
                                      args=[Const(0, 128)], width=128)
                        else:
                            fv = Cast(arg=Const(0, 64), width=w, fp=True)
                    elif w in (32, 64) and isinstance(fv, Load) \
                            and fv.fp and fv.width != w \
                            and isinstance(fv.addr, AddrOf) \
                            and isinstance(fv.addr.target, Var):
                        fv = Load(addr=fv.addr, width=w, fp=True)
                    float_vals[i] = self._simplify(fv)
                    float_keep = i + 1
                elif fv is not None:
                    float_vals[i] = self._simplify(fv)
                    float_keep = i + 1
                else:
                    float_vals[i] = Cast(arg=Const(0, 64), width=w, fp=True)
            stack_eff = list(stack_sig)
            base_off = None
            if self.rsp_rel is not None:
                base_off = self.rsp_rel
                if tail and base_off == 0:
                    base_off = self.abi.stack_arg_start_rsp
                    if getattr(self, "_frame_uses_fp", False):
                        base_off += (self.abi.stack_arg_start_rbp
                                     - self.abi.stack_arg_start_rsp)
            elif tail:
                base_off = self.abi.stack_arg_start_rsp
                if getattr(self, "_frame_uses_fp", False):
                    base_off += (self.abi.stack_arg_start_rbp
                                 - self.abi.stack_arg_start_rsp)
            extra_int = max(0, n_int - len(ints))
            if extra_int and not tail and not stack_sig and base_off is not None:
                for j in range(extra_int):
                    while len(stack_eff) <= j:
                        stack_eff.append(("I", 0))
            if self.rsp_rel is not None and stack_sig:
                for key, var in self.stackvars.items():
                    if var.width != X87_WIDTH or var.is_param:
                        continue
                    try:
                        off = int(key.split(":", 1)[1])
                    except (IndexError, ValueError):
                        continue
                    if off < base_off or (off - base_off) % 8 != 0:
                        continue
                    if self._push_slots and off >= max(self._push_slots) + 8:
                        continue
                    idx = (off - base_off) // 8
                    if idx < 0 or idx > 64:
                        continue
                    if stack_sig and idx >= len(stack_sig):
                        continue
                    while len(stack_eff) <= idx + 1:
                        stack_eff.append(("X", 0))
                    stack_eff[idx] = ("L", X87_WIDTH)
                    stack_eff[idx + 1] = ("L2", 0)
            if stack_eff:
                if any(cat == "I" for cat, _ in stack_eff):
                    int_keep = max(int_keep, len(ints))
                    for i in range(n_int, len(ints)):
                        int_vals[i] = Const(0, 64)
                if any(cat == "F" for cat, _ in stack_eff):
                    float_keep = max(float_keep, len(floats))
                    for i in range(n_fp, len(floats)):
                        float_vals[i] = Cast(
                            arg=Const(0, 64), width=64, fp=True)
                if len(widths) < float_keep:
                    widths = list(widths) + [64] * (float_keep - len(widths))
                int_keep = max(int_keep, min(n_int, len(ints)))
                float_keep = max(float_keep, min(n_fp, len(floats)))
            seq = list(order)
            have = set(seq)
            for i in range(n_int):
                if ("I", i) not in have and i < int_keep:
                    seq.append(("I", i))
                    have.add(("I", i))
            for i in range(n_fp):
                if ("F", i) not in have and i < float_keep:
                    seq.append(("F", i))
                    have.add(("F", i))
            for i in range(n_int, int_keep):
                seq.append(("I", i))
            for i in range(n_fp, float_keep):
                seq.append(("F", i))
            for cat, i in seq:
                if cat == "I":
                    if i < int_keep:
                        args.append(int_vals.get(i, Const(0, 64)))
                elif i < float_keep and i < len(widths):
                    w = widths[i]
                    args.append(float_vals.get(
                        i, Cast(arg=Const(0, 64), width=w, fp=True)))
            if stack_eff:
                if base_off is not None:
                    for j, (cat, w) in enumerate(stack_eff):
                        if cat in ("L2", "X"):
                            continue
                        off = base_off + j * 8
                        if cat == "L":
                            arg = self._sysv_stack_ld_arg(off, tail)
                            if arg is None:
                                arg = Call(target="br_f80_bits",
                                           args=[Const(0, 64), Const(0, 64)],
                                           width=X87_WIDTH)
                            args.append(arg)
                            continue
                        pushed = self._push_slots.get(off)
                        if pushed is not None:
                            if cat == "F":
                                width = w if w in (32, 64) else 64
                                if isinstance(pushed, Var):
                                    args.append(Load(addr=AddrOf(target=pushed),
                                                     width=width, fp=True))
                                else:
                                    helper = ("br_f32_bits" if width == 32
                                              else "br_f64_bits")
                                    args.append(Call(
                                        target=helper,
                                        args=[self._simplify(pushed)],
                                        width=width))
                            else:
                                args.append(self._simplify(pushed))
                            continue
                        var = self.stackvars.get(f"stk:{off}")
                        if var is None:
                            if tail:
                                var = self._sysv_incoming_stack_param(
                                    off, cat, w)
                            elif j < extra_int:
                                slot = len(ints) + j
                                var = self._thunk_param(slot, "I", 64)
                            elif off < 0:
                                key = f"stk:{off}"
                                var = Var(key=key, name=f"v_{abs(off):x}",
                                          width=64)
                                self.stackvars[key] = var
                            else:
                                args.append(Const(0, 64))
                                continue
                        if cat == "F":
                            width = w if w in (32, 64) else 64
                            args.append(Load(addr=AddrOf(target=var),
                                             width=width, fp=True))
                        else:
                            args.append(var)
            if variadic_target and not tail and self.rsp_rel is not None:
                base = self._body_rsp_rel if self._body_rsp_rel is not None else 0
                off = self.rsp_rel
                added = 0
                while off < base and added < 64:
                    pushed = self._push_slots.get(off)
                    if pushed is not None:
                        args.append(self._simplify(pushed))
                        off += 8
                        added += 1
                        continue
                    svar = self.stackvars.get(f"stk:{off}")
                    if svar is None:
                        break
                    fpw = self._stack_fp.get(off)
                    if fpw == 64:
                        args.append(Call(
                            target="br_f64_to_bits",
                            args=[Load(addr=AddrOf(target=svar),
                                       width=64, fp=True)], width=64))
                    elif fpw == 32:
                        bits = Call(
                            target="br_f32_to_bits",
                            args=[Load(addr=AddrOf(target=svar),
                                       width=32, fp=True)], width=32)
                        args.append(Cast(arg=bits, width=64, signed=False))
                    else:
                        args.append(Load(addr=AddrOf(target=svar),
                                         width=64, fp=False))
                    off += 8
                    added += 1
            return args
        stack_args: List[Expr] = []
        if self.rsp_rel is not None:
            off = self.rsp_rel
            if tail and off == 0:
                off = self.abi.stack_arg_start_rsp
            for _ in range(128):
                step = self.abi.stack_slot_size
                pushed = self._push_slots.get(off)
                if pushed is not None:
                    stack_args.append(self._simplify(pushed))
                else:
                    svar = self.stackvars.get(f"stk:{off}")
                    if svar is None:
                        break
                    if (svar.width and svar.width > 64
                            and self._stack_slot_read_after(insn, off)):
                        break
                    stack_args.append(svar)
                    if svar.width and svar.width > 64:
                        step = 16
                off += step
        elif self._push_slots:
            for off in sorted(self._push_slots):
                stack_args.append(self._simplify(self._push_slots[off]))
        if (tail and not stack_args and self.rsp_rel == 0
                and sig is None and not external_target
                and op.kind in ("reg", "mem")):
            start = self.abi.stack_arg_start_rsp
            for j in range(4):
                off = start + j * 8
                var = self._sysv_incoming_stack_param(off, "F", 64)
                stack_args.append(Load(addr=AddrOf(target=var),
                                       width=64, fp=True))
        if stack_args:
            for r in ints:
                v = None if r == target_reg else self.regs.get(r)
                args.append(self._simplify(v) if v is not None
                            else Const(0, 64))
            for r in floats:
                if r == target_reg:
                    continue
                fv = self._xmm_arg_value(r)
                if fv is None:
                    fv = Cast(arg=Const(0, 64), width=64, fp=True)
                args.append(self._simplify(fv))
            args.extend(stack_args)
            return args
        last_int = -1
        for i, r in enumerate(ints):
            if r == target_reg:
                continue
            if (self.regs.get(r) is not None
                    or r in self._arg_written
                    or self._reg_mentioned_before(r, insn)):
                last_int = i
        if last_int >= 0:
            for r in ints[:last_int + 1]:
                if r == target_reg:
                    continue
                v = self.regs.get(r)
                if v is None:
                    if r not in self._arg_written \
                            and not self._reg_mentioned_before(r, insn):
                        v = self._sysv_seed_param(r, 64, "I")
                    else:
                        v = Const(0, 64)
                args.append(self._simplify(v))
        last_float = -1
        for i, r in enumerate(floats):
            if r == target_reg:
                continue
            if (self._xmm_arg_value(r) is not None
                    or r in self._xmm_arg_active
                    or r in self._arg_written
                    or self._reg_mentioned_before(r, insn)):
                last_float = i
        if last_float >= 0:
            for r in floats[:last_float + 1]:
                if r == target_reg:
                    continue
                fv = self._xmm_arg_value(r)
                if fv is None:
                    if r not in self._arg_written \
                            and not self._reg_mentioned_before(r, insn):
                        w = self._xmm_reg_widths.get(r, 64)
                        fv = self._sysv_seed_param(
                            r, w if w in (32, 64) else 64, "F")
                    else:
                        fv = Cast(arg=Const(0, 64), width=64, fp=True)
                args.append(self._simplify(fv))
        if self._push_slots:
            for off in sorted(self._push_slots):
                args.append(self._simplify(self._push_slots[off]))
        return args

    def _win_call_args(self, insn: Insn,
                       target_addr: Optional[int] = None) -> List[Expr]:
        ints = list(self.abi.int_args)
        floats = list(self.abi.float_args[:4])
        sig = self._probe_target_arg_sig(target_addr) if target_addr is not None else None
        slots: List[Optional[Expr]] = [None] * 4
        for i in range(4):
            iv = self.regs.get(ints[i]) if i < len(ints) else None
            fv = self._xmm_arg_value(floats[i]) if i < len(floats) else None
            if sig is not None and sig[i][0] in ("F", "I"):
                cat, width = sig[i]
                if cat == "F":
                    if fv is None and floats[i] not in self._arg_written \
                            and not self._reg_mentioned_before(floats[i], insn):
                        w = width if width in (32, 64) else 64
                        p = self._float_param(i, w)
                        self.xmm_params[floats[i]] = p
                        self.regs[floats[i]] = p
                        self._arg_slot[floats[i]] = i
                        self._xmm_arg_active.add(floats[i])
                        self._xmm_reg_widths[floats[i]] = w
                        fv = p
                    slots[i] = fv if fv is not None else iv
                else:
                    if iv is None and i < len(ints) and ints[i] not in self._arg_written \
                            and not self._reg_mentioned_before(ints[i], insn):
                        p = self._param(i)
                        self.regs[ints[i]] = p
                        self._arg_slot[ints[i]] = i
                        iv = p
                    slots[i] = iv if iv is not None else fv
                continue
            if iv is not None and fv is not None:
                ti = self._write_at.get(ints[i], -1) if i < len(ints) else -1
                tf = self._write_at.get(floats[i], -1)
                if tf > ti:
                    iv = None
                else:
                    fv = None
            slots[i] = fv if fv is not None else iv
        last = -1
        for i, v in enumerate(slots):
            if v is not None:
                last = i
        stack_args = self._win_stack_args(insn)
        if stack_args and sig is None:
            # A 128-bit XMM move that only copies two consecutive outgoing
            # stack arguments is scratch traffic, not a register argument.
            for i in range(4):
                if slots[i] is None or i >= len(floats):
                    continue
                bucket = self._xmm_var(floats[i])
                pair = self._pair_var_src.get(bucket.key)
                if pair is None:
                    continue
                copied = False
                for j in range(len(stack_args) - 1):
                    if pair[0] == stack_args[j] and pair[1] == stack_args[j + 1]:
                        copied = True
                        break
                if copied:
                    slots[i] = None
            changed = False
            for i in range(4):
                if (slots[i] is None and i < len(ints)
                        and ints[i] not in self._arg_written):
                    p = self._param(i)
                    self.regs[ints[i]] = p
                    self._arg_slot[ints[i]] = i
                    slots[i] = p
                    changed = True
            if changed:
                last = -1
                for i, v in enumerate(slots):
                    if v is not None:
                        last = i
        if sig is not None and not stack_args:
            sig_last = -1
            for i, entry in enumerate(sig):
                if entry[0] in ("F", "I"):
                    sig_last = i
            if sig_last >= 0:
                last = min(last, sig_last)
        args: List[Expr] = []
        if last >= 0:
            for i in range(last + 1):
                v = slots[i]
                args.append(self._simplify(v if v is not None else Const(0, 64)))
            while args and isinstance(args[-1], Const) and args[-1].value == 0:
                args.pop()
        args.extend(stack_args)
        return args

    FP_RET_READ = {
        "addss": 32, "subss": 32, "mulss": 32, "divss": 32, "sqrtss": 32,
        "comiss": 32, "ucomiss": 32, "cvtss2sd": 32, "cvttss2si": 32,
        "cvtss2si": 32, "movss": 32,
        "addsd": 64, "subsd": 64, "mulsd": 64, "divsd": 64, "sqrtsd": 64,
        "comisd": 64, "ucomisd": 64, "cvtsd2ss": 64, "cvttsd2si": 64,
        "cvtsd2si": 64, "movsd": 64, "movq": 64, "movd": 32,
    }
    FP_PURE_WRITE_XMM0 = {
        "movss", "movsd", "movaps", "movups", "movapd", "movupd",
        "movq", "movd", "cvtsi2sd", "cvtsi2ss", "cvtsd2ss", "cvtss2sd",
        "pxor", "xorps", "xorpd", "sqrtsd", "sqrtss",
    }

    def _call_ret_fp_width(self, insn: Insn,
                           allow_stale_ret: bool = True) -> int:
        blk = getattr(self, "_cur_block", None)
        if blk is None:
            return 0
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return 0
        rax_written = False

        def scan(insns) -> Optional[int]:
            nonlocal rax_written
            copy_m = {"movapd", "movaps", "movups", "movupd",
                      "movdqa", "movdqu", "lddqu", "movntdqa"}
            scalar_rmw = {
                "addss", "subss", "mulss", "divss", "sqrtss",
                "addsd", "subsd", "mulsd", "divsd", "sqrtsd",
                "maxss", "minss", "maxsd", "minsd",
            }
            res_regs = {"XMM0"}
            res_gprs: Set[str] = set()
            for nxt in insns:
                m = (nxt.mnem or "").lower()
                if m in ("ret", "retf", "iret", "iretq"):
                    if not allow_stale_ret:
                        return 0
                    hint = self._probe_target_ret_fp(
                        getattr(getattr(self, "fn", None), "start", None))
                    if hint in (32, 64):
                        return hint
                    w = (self._xmm_reg_widths.get("XMM0")
                         or self._fp_known.get("XMM0"))
                    if (not rax_written and w in (32, 64)
                            and "XMM0" in self.xmm_params):
                        return w
                    return 0
                if m.startswith("j"):
                    return None
                if m == "call":
                    return 0
                ops = nxt.ops
                if ops and ops[0].kind == "reg" \
                        and canon_reg(ops[0].reg) in ("RAX", "EAX"):
                    if m not in ("cmp", "test", "push", "call", "jmp"):
                        rax_written = True
                regops = [(i, canon_reg(op.reg))
                          for i, op in enumerate(ops) if op.kind == "reg"]
                if not regops:
                    continue
                dst = regops[0][1] if ops and ops[0].kind == "reg" else None
                sources = [r for i, r in regops if i > 0]
                dst_xmm = dst is not None and dst.startswith("XMM")
                if m == "movq" and dst == "XMM0" \
                        and any(r in res_gprs for r in sources):
                    res_regs.add("XMM0")
                    continue
                if res_gprs and dst is not None and not dst_xmm \
                        and m not in ("cmp", "test", "bt", "push", "call", "jmp"):
                    if m in ("mov", "movabs", "movq") \
                            and sources and sources[0] in res_gprs:
                        res_gprs.add(dst)
                    elif dst in res_gprs:
                        res_gprs.discard(dst)
                if m in copy_m:
                    if dst is None:
                        if any(r in res_regs for r in sources):
                            return 0
                        continue
                    if dst in res_regs:
                        if any(r in res_regs for r in sources):
                            continue
                        res_regs.discard(dst)
                        if not res_regs:
                            return 0
                        continue
                    if any(r in res_regs for r in sources):
                        res_regs.add(dst)
                    continue
                if dst in res_regs and m in ("pxor", "xorps", "xorpd") \
                        and sources and all(r == dst for r in sources):
                    res_regs.discard(dst)
                    if not res_regs:
                        return 0
                    continue
                if dst in res_regs and m in self.FP_PURE_WRITE_XMM0 \
                        and not any(r in res_regs for r in sources):
                    res_regs.discard(dst)
                    if not res_regs:
                        return 0
                    continue
                if m in ("movd", "movq") and dst is not None \
                        and dst not in res_regs \
                        and any(r in res_regs for r in sources):
                    # Moving the low bits out of XMM0 into a GPR is an
                    # integer/bit-pattern extraction, not proof that the
                    # callee returned a scalar float.  Remember a full 64-bit
                    # copy so a later movq xmm0,reg restores the same lane.
                    if m == "movq" and not dst_xmm:
                        res_gprs.add(dst)
                    continue
                reads_result = any(r in res_regs for r in sources) \
                    or (dst in res_regs and (m in self.FP_RET_READ
                                             or m in scalar_rmw))
                if reads_result:
                    w = self.FP_RET_READ.get(m, 0)
                    if not w and m in scalar_rmw:
                        w = 32 if m.endswith("ss") else 64
                    if w in (32, 64):
                        return w
                if dst in res_regs and m not in copy_m:
                    res_regs.discard(dst)
                    if not res_regs:
                        return 0
            return None

        if pos < len(blk.insns):
            res = scan(blk.insns[pos:])
            return res if res is not None else 0
        # CFG blocks end at call instructions.  Look through the successor
        # blocks to see how the result register is consumed (for example
        # addsd xmm0,xmm1 or the epilogue ret after a tail call).
        cfg = getattr(self, "_cfg", None)
        if cfg is None:
            return 0
        found: Set[int] = set()
        seen: Set[int] = set()
        queue: List[Tuple[int, int]] = [(b, 0) for b in blk.succ]
        steps = 0
        while queue and steps < 12:
            bid, depth = queue.pop(0)
            if bid in seen:
                continue
            seen.add(bid)
            steps += 1
            sb = cfg.id_map.get(bid)
            if sb is None:
                continue
            res = scan(sb.insns)
            if res is not None:
                found.add(res)
                continue
            if depth < 4:
                queue.extend((sid, depth + 1) for sid in sb.succ)
            else:
                found.add(0)
        if not found:
            return 0
        if len(found) == 1:
            return next(iter(found))
        if 64 in found:
            return 64
        return max(found)

    def _merge_win_stack_vals(self, blk: Block,
                              win_out: Dict[int, Dict[str, Expr]]) -> Dict[str, Expr]:
        maps = [win_out.get(p, {}) for p in blk.pred]
        if not maps:
            return {}
        common = set(maps[0])
        for m in maps[1:]:
            common &= set(m)
        out: Dict[str, Expr] = {}
        for k in common:
            v = maps[0][k]
            if all(m[k] == v for m in maps[1:]):
                out[k] = v
        return out

    def _note_win_stack_store(self, target: Optional[Expr],
                              call_expr: Optional[Expr] = None) -> None:
        if self.abi.name != "win64" or not isinstance(target, Var):
            return
        if not target.key.startswith("stk:"):
            return
        expr = call_expr if call_expr is not None else target
        self._win_stack_vals[target.key] = (expr, self._cur_addr)

    WRITE_ONLY_MNEMS = {
        "mov", "movabs", "movq", "movd", "movss", "movsd", "movaps",
        "movups", "movapd", "movupd", "movdqu", "lddqu", "movdqa", "movhps",
        "movlps", "movhpd", "movlpd", "movntps", "movntpd", "movntdq",
        "movnti", "fst", "fstp", "fstl", "fstp", "fist", "fistp",
    }

    @classmethod
    def _mem_access_write_only(cls, insn: Insn, mem: MemRef) -> bool:
        m = (insn.mnem or "").lower()
        for idx, op in enumerate(insn.ops):
            if op.kind == "mem" and op.mem is mem:
                if idx != 0:
                    return False
                if m in cls.WRITE_ONLY_MNEMS or m.startswith("set"):
                    return True
                if m in ("pop", "fstp", "fistp"):
                    return True
                return False
        return False

    def _win_slot_live_after(self, blk: Optional[Block], insn: Insn,
                             off: int) -> bool:
        """True when the stack slot is read after this call before a new write."""
        if blk is None:
            return False
        try:
            pos = blk.insns.index(insn) + 1
        except ValueError:
            return False
        work = [(blk.id, pos, self.rsp_rel)]
        seen = set()
        while work:
            bid, start, rsp0 = work.pop()
            state = (bid, start, rsp0)
            if state in seen:
                continue
            seen.add(state)
            b = self._block_by_id.get(bid)
            if b is None:
                continue
            rsp = rsp0
            killed = False
            for ins in b.insns[start:]:
                m = (ins.mnem or "").lower()
                if m != "lea":
                    for op in ins.ops:
                        if op.kind != "mem" or op.mem is None:
                            continue
                        mem = op.mem
                        base = mem.base
                        moff = None
                        if base in ("RBP", "EBP") and self.uses_fp:
                            moff = mem.disp + self.fp_off
                        elif base in ("RSP", "ESP") and rsp is not None:
                            moff = rsp + mem.disp
                        if moff == off and not mem.index:
                            if self._mem_access_write_only(ins, mem):
                                killed = True
                                break
                            return True
                    if killed:
                        break
                if m in ("push",):
                    if rsp is not None:
                        rsp -= 8
                elif m in ("pop",):
                    if rsp is not None:
                        rsp += 8
                elif m == "leave":
                    killed = True
                    break
                elif m in ("sub", "add") and len(ins.ops) == 2:
                    a, c = ins.ops
                    if a.kind == "reg" and a.reg == "RSP" and c.kind == "imm":
                        if rsp is not None:
                            rsp += (-c.imm if m == "sub" else c.imm)
            if killed:
                continue
            if b.succ:
                for sid in b.succ:
                    work.append((sid, 0, rsp))
        return False

    def _win_slot_read_before_call(self, blk: Optional[Block], insn: Insn,
                                   store_addr: int, off: int) -> bool:
        """True when the slot is read after the store and before this call."""
        if blk is None or store_addr >= insn.addr:
            return False
        if not self._rbp_mutated and self.uses_fp:
            for cur in self.fn.insns:
                if not (store_addr < cur.addr < insn.addr):
                    continue
                m = (cur.mnem or "").lower()
                if m == "lea":
                    continue
                for op in cur.ops:
                    if op.kind != "mem" or op.mem is None:
                        continue
                    mem = op.mem
                    if mem.index or mem.base not in ("RBP", "EBP"):
                        continue
                    if mem.disp + self.fp_off != off:
                        continue
                    if not self._mem_access_write_only(cur, mem):
                        return True
        try:
            pos = blk.insns.index(insn)
        except ValueError:
            return False
        rsp = self.rsp_rel
        if rsp is None:
            return False
        for cur in reversed(blk.insns[:pos]):
            m = (cur.mnem or "").lower()
            delta = 0
            if m == "push":
                delta = -8
            elif m == "pop":
                delta = 8
            elif m in ("sub", "add") and len(cur.ops) == 2:
                a, c = cur.ops
                if a.kind == "reg" and a.reg == "RSP" and c.kind == "imm":
                    delta = -c.imm if m == "sub" else c.imm
            elif m == "leave":
                return False
            rsp_before = rsp - delta
            if cur.addr > store_addr and m != "lea":
                for op in cur.ops:
                    if op.kind != "mem" or op.mem is None:
                        continue
                    mem = op.mem
                    if mem.index:
                        continue
                    base = mem.base
                    moff = None
                    if base in ("RBP", "EBP") and self.uses_fp:
                        moff = mem.disp + self.fp_off
                    elif base in ("RSP", "ESP"):
                        moff = rsp_before + mem.disp
                    if moff == off and not self._mem_access_write_only(cur, mem):
                        return True
            rsp = rsp_before
        return False

    def _win_stack_args(self, insn: Insn, limit: Optional[int] = None) -> List[Expr]:
        if self.abi.name != "win64" or self.rsp_rel is None:
            return []
        base = self.rsp_rel + 0x20
        out: List[Expr] = []
        off = base
        step = self.abi.stack_slot_size or 8
        blk = getattr(self, "_cur_block", None)
        while limit is None or len(out) < limit:
            if len(out) >= MAX_STACK_PARAM_SLOTS:
                break
            entry = self._win_stack_vals.get(f"stk:{off}")
            if entry is None:
                break
            v, store_addr = entry
            if self._win_slot_read_before_call(blk, insn, store_addr, off):
                break
            if self._win_slot_live_after(blk, insn, off):
                break
            out.append(self._simplify(v))
            off += step
        return out

    def _clear_win_stack_out(self) -> None:
        if self.abi.name != "win64" or self.rsp_rel is None:
            return
        base = self.rsp_rel + 0x20
        for key in list(self._win_stack_vals):
            try:
                off = int(key.split(":", 1)[1])
            except ValueError:
                continue
            if off >= base:
                del self._win_stack_vals[key]

    def _import_target_name(self, addr: Optional[int]) -> Optional[str]:
        """Return the generated C name for an import slot or PLT import stub."""
        if addr is None:
            return None
        slot = addr if addr in self.image.imports \
            else self.image.plt_imports.get(addr)
        if slot is None or slot not in self.image.imports:
            return None
        imp = self.image.imports[slot]
        self._imported_raw.add(imp.name)
        if imp.weak:
            self._weak_imports.add(imp.name)
        cname = c_ident(imp.name, "")
        if cname != imp.name:
            emitted = "x_imp_" + cname
            self._import_aliases[emitted] = imp.name
            if imp.weak:
                self._weak_imports.add(emitted)
            return emitted
        return cname

    def _import_raw_name(self, addr: Optional[int]) -> str:
        """Original ELF/PE symbol name for an import slot or PLT stub."""
        if addr is None:
            return ""
        slot = addr if addr in self.image.imports \
            else self.image.plt_imports.get(addr)
        if slot is None or slot not in self.image.imports:
            return ""
        return self.image.imports[slot].name

    def _call_is_noreturn(self, ins: Insn) -> bool:
        """True for a call to a noreturn import such as __stack_chk_fail."""
        if (ins.mnem or "").lower() != "call" or not ins.ops \
                or ins.ops[0].kind != "imm":
            return False
        addr = ins.ops[0].imm
        raw = self._import_raw_name(addr)
        if raw in NORETURN_CALLS or raw in (
                "__stack_chk_fail", "__stack_chk_fail_local"):
            return True
        pt = self.image.plt_targets.get(addr, addr)
        for a in (addr, pt):
            nm = self.image.symbols.get(a, "")
            if nm in NORETURN_CALLS or nm in (
                    "__stack_chk_fail", "__stack_chk_fail_local"):
                return True
        return False

    def _fp_lookup_name(self, name: str) -> str:
        """Map glibc internal __foo aliases to their public math entry."""
        if name.startswith("__") and name not in LIBC_FP_SIGS and \
                name not in LIBC_LD_SIGS and name not in LIBC_LD_INT_SIGS and \
                name not in LIBC_LD_MIXED_SIGS and name not in LIBC_LD_IN_SIGS:
            base = name[2:]
            if base in LIBC_FP_SIGS or base in LIBC_LD_SIGS or \
                    base in LIBC_LD_INT_SIGS or base in LIBC_LD_MIXED_SIGS or \
                    base in LIBC_LD_IN_SIGS:
                return base
        return name

    def _ld_category_sig(self, cats):
        """Build a SysV signature tuple from L/I/F32/F64 ABI categories."""
        n_int = 0
        widths: List[int] = []
        stack_sig: List[Tuple[str, int]] = []
        order: List[Tuple[str, int]] = []
        for cat in cats:
            if cat == "L":
                stack_sig.append(("L", X87_WIDTH))
                stack_sig.append(("L2", 0))
            elif cat == "F64":
                widths.append(64)
                order.append(("F", len(widths) - 1))
            elif cat == "F32":
                widths.append(32)
                order.append(("F", len(widths) - 1))
            else:
                order.append(("I", n_int))
                n_int += 1
        return n_int, widths, stack_sig, order

    def _external_fp_sig(self, addr: Optional[int]):
        """Known libc math signature for an import, or None."""
        name = self._fp_lookup_name(self._import_raw_name(addr))
        sig = LIBC_FP_SIGS.get(name)
        if sig is None:
            mixed = LIBC_LD_MIXED_SIGS.get(name)
            if mixed is not None and mixed[1] in (32, 64):
                return (0, (), (), mixed[1])
        return sig

    def _external_sysv_sig(self, addr: Optional[int]):
        """Probe-style signature for an imported SysV function."""
        if addr is None or (addr not in self.image.imports
                            and addr not in self.image.plt_imports):
            return None
        raw_name = self._import_raw_name(addr)
        ext_ld = self._external_ld_sig(addr)
        if ext_ld is not None:
            stack_ld: List[Tuple[str, int]] = []
            for _ in ext_ld:
                stack_ld.append(("L", X87_WIDTH))
                stack_ld.append(("L2", 0))
            return (0, [], stack_ld, [])
        fp_name = self._fp_lookup_name(raw_name)
        mixed_ld = LIBC_LD_MIXED_SIGS.get(fp_name)
        ld_in = LIBC_LD_IN_SIGS.get(fp_name)
        ld_int = LIBC_LD_INT_SIGS.get(fp_name)
        if mixed_ld is not None:
            return self._ld_category_sig(mixed_ld[0])
        if ld_in is not None:
            return self._ld_category_sig(ld_in)
        if ld_int is not None:
            return (ld_int[0], list(ld_int[1]), [], list(ld_int[2]))
        ext_spec = self._external_fp_sig(addr)
        if ext_spec is not None:
            return (ext_spec[0], list(ext_spec[1]), [],
                    list(ext_spec[2]))
        return None

    def _external_ld_sig(self, addr: Optional[int]):
        """Known all-long-double import signature (stack args, ST0 return)."""
        name = self._fp_lookup_name(self._import_raw_name(addr))
        return LIBC_LD_SIGS.get(name)

    def _external_ld_returns(self, addr: Optional[int]) -> bool:
        """Whether an import returns long double in x87 ST0."""
        name = self._fp_lookup_name(self._import_raw_name(addr))
        if name in LIBC_LD_SIGS or name in LIBC_LD_INT_SIGS:
            return True
        mixed = LIBC_LD_MIXED_SIGS.get(name)
        return mixed is not None and mixed[1] == "L"

    def _block_liveness(self):
        """Per-block register liveness sets for the current CFG (cached)."""
        cfg = getattr(self, "_cfg", None)
        key = id(cfg) if cfg is not None else None
        if key is not None and getattr(self, "_liveness_key", None) == key:
            return self._liveness_data
        use: Dict[int, Set[str]] = {}
        defs: Dict[int, Set[str]] = {}
        insn_loc: Dict[int, Tuple[int, int]] = {}
        if cfg is None or not cfg.id_map:
            self._liveness_key = key
            self._liveness_data = (use, defs, {}, {})
            return self._liveness_data
        for bid, blk in cfg.id_map.items():
            u: Set[str] = set()
            d: Set[str] = set()
            for idx, ins in enumerate(blk.insns):
                insn_loc[ins.addr] = (bid, idx)
                rds, wrs = self._insn_reads_writes(ins)
                if (ins.mnem or "").lower() == "call":
                    # A call's ABI clobbers are already handled explicitly.
                    # For cross-call value preservation we need to know if a
                    # register is read after this call before any explicit
                    # write, even if another call sits in between (GCC's IPA
                    # register allocator may rely on local callees preserving
                    # caller-saved registers).
                    wrs = set()
                u |= (rds - d)
                d |= wrs
            use[bid] = u
            defs[bid] = d
        live_in: Dict[int, Set[str]] = {bid: set() for bid in cfg.id_map}
        live_out: Dict[int, Set[str]] = {bid: set() for bid in cfg.id_map}
        changed = True
        rounds = 0
        while changed and rounds < 64:
            changed = False
            rounds += 1
            for bid in cfg.id_map:
                blk = cfg.id_map[bid]
                out: Set[str] = set()
                for succ in blk.succ:
                    if succ in live_in:
                        out |= live_in[succ]
                inn = use[bid] | (out - defs[bid])
                if out != live_out[bid] or inn != live_in[bid]:
                    live_out[bid] = out
                    live_in[bid] = inn
                    changed = True
        self._liveness_key = key
        self._liveness_data = (use, defs, insn_loc, live_out)
        return self._liveness_data

    def _live_regs_after_call(self, insn: Insn) -> Set[str]:
        """Registers read on a path after the call before being written."""
        cfg = getattr(self, "_cfg", None)
        if cfg is None or not cfg.id_map:
            return set()
        cache = getattr(self, "_live_after_cache", None)
        if cache is None:
            cache = {}
            self._live_after_cache = cache
        if insn.addr in cache:
            return cache[insn.addr]
        use, defs, insn_loc, live_out = self._block_liveness()
        loc = insn_loc.get(insn.addr)
        if loc is None:
            cache[insn.addr] = set()
            return set()
        bid, idx = loc
        blk = cfg.id_map[bid]
        live = set(live_out.get(bid, set()))
        for later in reversed(blk.insns[idx + 1:]):
            rds, wrs = self._insn_reads_writes(later)
            if (later.mnem or "").lower() == "call":
                wrs = set()
            live = rds | (live - wrs)
        # A read of an XMM register is tracked in liveness, but preservation of
        # caller-saved XMM buckets is already handled by local vec variables.
        cache[insn.addr] = live
        return live

    def _caller_saved_gprs(self) -> Set[str]:
        if self.abi.name == "win64":
            return {"RAX", "RCX", "RDX", "R8", "R9", "R10", "R11"}
        return {"RAX", "RCX", "RDX", "RSI", "RDI",
                "R8", "R9", "R10", "R11"}

    def _handle_call(self, insn: Insn, stmts: List[Stmt]) -> None:
        """Emit a call statement and clobber the state a call destroys."""
        if not insn.ops:
            return
        if insn.ops[0].kind == "imm":
            empty_tgt = self._probe_local_target(insn.ops[0].imm)
            if empty_tgt is not None and self._is_empty_target(empty_tgt):
                return
        self.cmp = None
        self.carry = None
        self.overflow = None
        op = insn.ops[0]
        target_addr = None
        name = ""
        indirect = ""
        target_expr: Optional[Expr] = None

        if op.kind == "imm":
            target_addr = self.image.thunk_targets.get(op.imm, op.imm)
            imp_name = self._import_target_name(target_addr)
            if imp_name is not None:
                name = imp_name
            else:
                name = c_ident(self.image.name_at(target_addr) or "", f"sub_{target_addr:x}")
        elif op.kind == "mem":
            slot = self._mem_absolute(op.mem, insn)
            if slot is not None and slot in self.image.imports:
                name = self._import_target_name(slot) or \
                    c_ident(self.image.imports[slot].name, f"sub_{slot:x}")
                target_addr = slot
            elif slot is not None:
                g = self._global(slot)
                name = g.name or f"g_{slot:x}"
                indirect = "global"
                target_expr = g
                tgt = self.image.reloc_addends.get(slot)
                if tgt is not None and self.image.is_executable(tgt):
                    target_addr = tgt
                else:
                    target_addr = slot
            else:
                target_expr = self._address_of(op.mem, insn)
                desc = self._describe(target_expr)
                mem_var = (isinstance(target_expr, Var)
                           and target_expr.key.startswith("stk:"))
                if desc == "?":
                    name = "(*?)"
                    indirect = "value" if mem_var else "slot"
                else:
                    name = f"(*({desc}))"
                    indirect = "value" if mem_var else "slot"
                    stmts.append(Comment(text=f"indirect call through {desc}"))
        elif op.kind == "reg":
            src = self.regs.get(op.reg)
            if isinstance(src, Load) and src.addr is not None:
                target_expr = src.addr
                desc = self._describe(target_expr)
                name = f"(*({desc}))" if desc != "?" else "(*?)"
                indirect = "slot"
                if desc != "?":
                    stmts.append(Comment(text=f"indirect call through {desc}"))
            else:
                if src is None:
                    if self.abi.name == "sysv" and op.reg in self._arg_regs \
                            and op.reg not in self._arg_written:
                        src = self._read_reg(op.reg, 64)
                    else:
                        src = self._reg_var(op.reg)
                target_expr = src
                desc = self._describe(target_expr)
                name = f"(*{desc})" if desc != "?" else "(*?)"
                indirect = "value"

        if target_addr is None and target_expr is not None \
                and self.abi.name in ("sysv", "win64"):
            field_tgt = self._mem_field_call_target(op, target_expr, stmts)
            if field_tgt is not None:
                target_addr = field_tgt
        if target_addr is None and target_expr is not None \
                and self.abi.name in ("sysv", "win64"):
            candidates: List[int] = []
            if isinstance(target_expr, Global):
                tgt = self.image.reloc_addends.get(target_expr.addr)
                if tgt is not None and self.image.is_executable(tgt):
                    candidates = [tgt]
            if not candidates:
                candidates = self._table_targets(target_expr)
            if not candidates:
                slot_tgt = self._pointer_slot_target(target_expr)
                if slot_tgt is not None:
                    candidates = [slot_tgt]
            if not candidates:
                source = self._var_assignment_source(target_expr, stmts)
                if source is not None and source is not target_expr:
                    if isinstance(source, Load) \
                            and isinstance(source.addr, Global):
                        tgt = self.image.reloc_addends.get(source.addr.addr)
                        if tgt is not None and self.image.is_executable(tgt):
                            candidates = [tgt]
                    if not candidates:
                        candidates = self._table_targets(source)
                    if not candidates:
                        slot_tgt = self._pointer_slot_target(source)
                        if slot_tgt is not None:
                            candidates = [slot_tgt]
                    if not candidates:
                        candidates = self._conditional_code_targets(source)
            if not candidates:
                candidates = self._resolved_table_targets(target_expr, stmts=stmts)
            if not candidates:
                candidates = self._conditional_code_targets(target_expr)
            if candidates:
                if len(candidates) == 1:
                    target_addr = candidates[0]
                else:
                    if all(self._same_indirect_target(t, candidates[0])
                           for t in candidates[1:]):
                        target_addr = candidates[0]

        ret_ldc = False
        if self.x87_enabled:
            if name in LDC_RET_HELPERS:
                ret_ldc = True
            elif target_addr is not None:
                probe_addr = self._probe_local_target(target_addr)
                if probe_addr is not None \
                        and self._probe_target_ret_ldc(probe_addr):
                    ret_ldc = True
        ret_ld = False
        if not ret_ldc and target_addr is not None and self.x87_enabled:
            probe_addr = self._probe_local_target(target_addr)
            if probe_addr is not None:
                ret_ld = self._probe_target_ret_ld(probe_addr)
        if not ret_ldc and not ret_ld and self.x87_enabled \
                and self._external_ld_returns(target_addr):
            ret_ld = True
        if not ret_ldc and not ret_ld and self.x87_enabled \
                and self._call_returns_x87_at(insn.end):
            ret_ld = True
        ret_fp = 0 if ret_ld else self._call_ret_fp_width(
            insn, allow_stale_ret=target_addr is None)
        if not ret_ld and target_addr is not None:
            probe_addr = self._probe_local_target(target_addr)
            if probe_addr is not None:
                pw = self._probe_target_ret_fp(probe_addr)
                if pw == 128:
                    # A locally recovered 128-bit vector return overrides a
                    # caller-side scalar use of one lane (movapd/unpckhpd/addsd).
                    ret_fp = 128
                elif pw == 64 and ret_fp == 32:
                    # Two packed floats / a full 64-bit lane copied through a
                    # GPR and only later read as one float by the caller: the
                    # target body is authoritative for the full return width.
                    ret_fp = 64
                elif not ret_fp:
                    ret_fp = pw
        ext_spec = self._external_fp_sig(target_addr)
        ext_struct = ""
        if ext_spec is not None:
            if isinstance(ext_spec[3], str):
                ext_struct = ext_spec[3]
            else:
                ret_fp = ext_spec[3]
        call_struct = ext_struct
        probe_addr = None
        if self.abi.name == "sysv" and not ret_ld and not ret_ldc:
            probe_addr = self._probe_local_target(target_addr) \
                if target_addr is not None else None
            if probe_addr is None:
                probe_addr = self._local_defined_symbol_addr(name)
            if probe_addr is not None:
                cs = self._probe_target_ret_struct(probe_addr)
                if cs in ("sse2", "sse_int"):
                    call_struct = cs
                elif ret_fp in (32, 64) \
                        and self._call_result_reuses(insn) > 0 \
                        and self._probe_target_ret_sse_int_identity(probe_addr):
                    call_struct = "sse_int"
        if not call_struct and self.abi.name == "sysv" and not ret_ld and not ret_ldc \
                and indirect and target_addr is None:
            if self._call_reads_xmm_cfg(insn, "XMM1"):
                call_struct = "sse2"
            elif self._call_reads_xmm_cfg(insn, "XMM0") and (
                    self._call_result_reuses(insn) > 0
                    or self._call_result_rax_read_cfg(insn)):
                call_struct = "sse_int"
        if call_struct:
            ret_fp = 64
        ret_128 = bool(not ret_ld and not ret_ldc and not ret_fp
                       and name in HELPER_RET128)
        if not ret_ld and not ret_ldc and not ret_fp and not ret_128 \
                and self.abi.name == "sysv":
            if target_addr is not None:
                probe_addr = self._probe_local_target(target_addr)
                if probe_addr is not None \
                        and self._probe_target_ret_128(probe_addr):
                    ret_128 = True
            if not ret_128:
                local_sym = self._local_defined_symbol_addr(name)
                if local_sym is not None \
                        and self._probe_target_ret_128(local_sym):
                    ret_128 = True
            if not ret_128 and self._call_uses_rdx_after(insn):
                ret_128 = True
        if ret_ld or ret_ldc:
            self._call_ret_kind[insn.addr] = ("L", X87_WIDTH)
        elif ret_fp:
            self._call_ret_kind[insn.addr] = ("F", ret_fp)
        else:
            self._call_ret_kind[insn.addr] = ("I", 0)
        if not ret_fp and not ret_ld and not ret_ldc:
            self._note_write("RAX", 64)
        if call_struct == "sse_int":
            self._note_write("RAX", 64)

        args: List[Expr] = []
        helper_argc = HELPER_ARGC.get(name)
        direct_win = (self.abi.name == "win64" and helper_argc is None)
        if helper_argc is not None:
            for r in self._arg_regs[:helper_argc]:
                v = self.regs.get(r)
                if (v is None or (isinstance(v, Var) and v.key.startswith("reg:"))) \
                        and r not in self._arg_written and r in self.abi.int_args:
                    idx = self._arg_slot.get(r)
                    if idx is None or idx >= self.abi.capacity:
                        used = set(self._arg_slot.values()) | set(self.params_used)
                        idx = next((i for i in range(self.abi.capacity)
                                    if i not in used), self.abi.int_args.index(r))
                    self._arg_slot[r] = idx
                    v = self._param(idx)
                    self.regs[r] = v
                elif v is None:
                    v = self._read_reg(r, 64)
                args.append(self._simplify(v))
        elif direct_win:
            args = self._win_call_args(insn, target_addr)
        elif self.abi.name == "sysv":
            args = self._sysv_call_args(insn, target_addr, op,
                                        ret_struct=call_struct)
        else:
            for r in self._arg_regs:
                v = self.regs.get(r)
                if v is not None:
                    args.append(self._simplify(v))
            while args and isinstance(args[-1], Const) and args[-1].value == 0:
                args.pop()
            if self.abi.name == "win64":
                args.extend(self._win_stack_args(insn))
        if helper_argc is not None and self.abi.name == "win64":
            need = max(0, helper_argc - len(args))
            if need:
                args.extend(self._win_stack_args(insn, limit=need))
        if self.abi.name == "sysv":
            self._push_slots.clear()
        elif self.abi.name == "win64":
            self._clear_win_stack_out()

        if (self.abi.name == "win64" and target_addr is not None
                and args and target_addr not in self.image.imports):
            stack_sig = self._probe_target_stack_args(target_addr)
            for idx, (cat, w) in stack_sig.items():
                if idx >= len(args) or cat != "F" or w != 64:
                    continue
                arg = args[idx]
                if isinstance(arg, Var) and arg.is_param \
                        and arg.key.startswith("stk:"):
                    try:
                        pidx = int(arg.key.split(":", 1)[1])
                    except ValueError:
                        pidx = idx
                    if 0 <= pidx < self.abi.capacity:
                        self._stack_param_fp[pidx] = w
                        self._stack_param_widths[pidx] = w
                        args[idx] = arg
                elif not self._expr_is_fp(arg):
                    args[idx] = Call(
                        target="br_f64_bits",
                        args=[Cast(arg=arg, width=64, signed=False)],
                        width=64)
        call_width = (X87_WIDTH if (ret_ld or ret_ldc)
                      else 128 if (ret_128 or ret_fp == 128) else 64)
        call = Call(target=name, args=args, width=call_width, addr=target_addr or 0,
                    site=insn.addr, indirect=indirect, target_expr=target_expr,
                    fp_width=(0 if (call_struct or ret_ldc) else
                              (X87_WIDTH if ret_ld else ret_fp)))
        if call_struct:
            call.abi_struct = call_struct
        # Some optimized local callees preserve caller-saved registers beyond
        # the ABI (GCC interprocedural register knowledge).  Any such register
        # that is still read after the call must keep its pre-call value even
        # when the generated callee (compiled from separate C) clobbers it.
        return_regs: Set[str] = set()
        if not ret_ld and not ret_ldc:
            if call_struct == "sse2":
                return_regs.update(("XMM0", "XMM1"))
            elif call_struct == "sse_int":
                return_regs.update(("XMM0", "RAX"))
            elif ret_fp:
                return_regs.add("XMM0")
            elif ret_128:
                return_regs.update(("RAX", "RDX"))
            else:
                return_regs.add("RAX")
        live_after = self._live_regs_after_call(insn)
        preserve_regs = sorted(
            (self._caller_saved_gprs() & live_after) - return_regs)
        saved_regs: List[Tuple[str, Var]] = []
        for reg in preserve_regs:
            val = self.regs.get(reg)
            if val is None:
                if reg in self._arg_regs and reg != "RAX" \
                        and reg not in self._arg_written:
                    val = self._read_reg(reg, 64)
                else:
                    continue
            tmp = self._new_temp_var(64)
            stmts.append(Assign(dst=tmp, src=self._simplify(val)))
            saved_regs.append((reg, tmp))
        if ret_ldc:
            call.ldc = True
            tmp = self._new_ldc_var()
            stmts.append(Assign(dst=tmp, src=call))
            re = Call(target="br_ldc_re", args=[tmp], width=X87_WIDTH,
                      fp_width=X87_WIDTH)
            im = Call(target="br_ldc_im", args=[tmp], width=X87_WIDTH,
                      fp_width=X87_WIDTH)
            self.x87 = [self._simplify(re), self._simplify(im)]
            self._x87_comp = [True, True]
            self._x87_write_at = insn.addr
        elif ret_ld:
            tmp = self._new_temp_var(X87_WIDTH)
            stmts.append(Assign(dst=tmp, src=call))
            self.x87 = [tmp]
            self._x87_comp = [True]
            self._x87_write_at = insn.addr
        elif call_struct:
            tmp = self._new_struct_var(call_struct)
            stmts.append(Assign(dst=tmp, src=call))
            var0 = self._xmm_var("XMM0")
            pre0 = self._snapshot_dependents(var0, "XMM0")
            stmts.extend(pre0)
            stmts.append(Assign(
                dst=Load(addr=AddrOf(target=var0), width=64, fp=True),
                src=StructField(base=tmp, field_name="x", width=64, fp=True)))
            self.regs["XMM0"] = var0
            self._note_write("XMM0", 64)
            self._xmm_arg_active.add("XMM0")
            if call_struct == "sse2":
                var1 = self._xmm_var("XMM1")
                pre1 = self._snapshot_dependents(var1, "XMM1")
                stmts.extend(pre1)
                stmts.append(Assign(
                    dst=Load(addr=AddrOf(target=var1), width=64, fp=True),
                    src=StructField(base=tmp, field_name="y", width=64, fp=True)))
                self.regs["XMM1"] = var1
                self._note_write("XMM1", 64)
                self._xmm_arg_active.add("XMM1")
                self.regs.pop("RAX", None)
            else:
                yexpr = StructField(base=tmp, field_name="y", width=64)
                if "RAX" in self.materialize:
                    rv = self._reg_var("RAX")
                    pre = self._snapshot_dependents(rv, "RAX")
                    stmts.extend(pre)
                    stmts.append(Assign(dst=rv, src=yexpr))
                    self.regs["RAX"] = rv
                else:
                    self.regs["RAX"] = yexpr
            self.regs.pop("RDX", None)
        elif ret_fp:
            var = self._xmm_var("XMM0")
            pre = self._snapshot_dependents(var, "XMM0")
            stmts.extend(pre + [Assign(
                dst=Load(addr=AddrOf(target=var), width=ret_fp, fp=True),
                src=call)])
            self.regs["XMM0"] = var
            self._note_write("XMM0", ret_fp)
            self._xmm_arg_active.add("XMM0")
            for r in self.abi.float_args[:4]:
                if r != "XMM0":
                    self._xmm_arg_active.discard(r)
        elif call_width == 128:
            tmp = self._new_temp_var(128)
            stmts.append(Assign(dst=tmp, src=call))
            lo_e = Cast(arg=tmp, width=64, signed=False)
            hi_e = Cast(arg=Binary(">>", tmp, Const(64, 128), 128),
                        width=64, signed=False)
            for reg, val in (("RAX", lo_e), ("RDX", hi_e)):
                val = self._simplify(val)
                if reg in self.materialize:
                    var = self._reg_var(reg)
                    pre = self._snapshot_dependents(var, reg)
                    stmts.extend(pre)
                    stmts.append(Assign(dst=var, src=val))
                    self.regs[reg] = var
                else:
                    self.regs[reg] = val
            self._ret128_tmp = tmp
        elif "RAX" in self.materialize:
            var = self._reg_var("RAX")
            pre = self._snapshot_dependents(var, "RAX")
            stmts.extend(pre + [Assign(dst=var, src=call)])
            self.regs["RAX"] = var
            self.regs.pop("RDX", None)
        elif (self._call_result_reuses(insn) >= 2
              or (self._call_result_reuses(insn) >= 1
                  and not self._next_insn_reads_rax(insn))):
            tmp = self._new_temp_var(call_width)
            stmts.append(Assign(dst=tmp, src=call))
            self.regs["RAX"] = tmp
            self.regs.pop("RDX", None)
        else:
            stmts.append(CallStmt(call=call))
            self.regs["RAX"] = Call(target=name, args=list(args), width=call_width,
                                    addr=target_addr or 0, site=insn.addr,
                                    indirect=indirect, target_expr=target_expr)
            self.regs.pop("RDX", None)
        if not ret_fp:
            for r in self.abi.float_args:
                self._xmm_arg_active.discard(r)
        else:
            keep = ("XMM0", "XMM1") if call_struct == "sse2" else ("XMM0",)
            for r in self.abi.float_args:
                if r not in keep:
                    self._xmm_arg_active.discard(r)
        for r in self._arg_regs:
            if r not in ("RAX", "RDX"):
                self.regs.pop(r, None)
        for reg, tmp in saved_regs:
            if reg in self.materialize:
                var = self._reg_var(reg)
                var.width = max(var.width, 64)
                stmts.append(Assign(dst=var, src=tmp))
                self.regs[reg] = var
            else:
                self.regs[reg] = tmp

    @staticmethod
    def _operand_regs(op: Operand) -> Set[str]:
        """64-bit registers an operand reads, including memory base/index."""
        regs: Set[str] = set()
        if op.kind == "reg" and op.reg:
            regs.add(switch_parent(op.reg))
        elif op.kind == "mem" and op.mem is not None:
            if op.mem.base:
                regs.add(switch_parent(op.mem.base))
            if op.mem.index:
                regs.add(switch_parent(op.mem.index))
        return regs

    def _switch_dispatch_addrs(self, blk: Block, table: JumpTable) -> Set[int]:
        """Addresses in the dispatch window that only compute the jump target.

        GCC can reuse the table index register for a live value right after
        the table load (for example xor r9d, r9d to start a loop counter at
        zero). Skipping the whole window from the load to the indirect jump
        would drop that assignment, so slice backward from the jump target and
        leave every unrelated instruction to the normal lifter.
        """
        start = table.index_addr or table.load_addr
        end = table.jmp_addr
        window = [i for i in blk.insns if start <= i.addr <= end]
        jmp = next((i for i in window if i.addr == end), None)
        if jmp is None or not jmp.ops or jmp.ops[0].kind != "reg":
            return {i.addr for i in window}
        marked: Set[int] = {end}
        needed = {switch_parent(jmp.ops[0].reg)}
        pure_write = {"mov", "movabs", "lea", "movsxd", "movsx", "movzx"}
        for insn in sorted(window, key=lambda i: i.addr, reverse=True):
            if insn.addr >= end or not insn.ops:
                continue
            dst = insn.ops[0]
            if dst.kind != "reg" or not dst.reg:
                continue
            reg = switch_parent(dst.reg)
            if reg not in needed:
                continue
            mnem = (insn.mnem or "").lower()
            if mnem in NOT_WRITE_MNEMS:
                continue
            marked.add(insn.addr)
            if mnem in pure_write:
                needed.discard(reg)
            for op in insn.ops[1:]:
                needed |= self._operand_regs(op)
        return marked

    def _handle_switch(self, table: JumpTable, subject: Optional[Expr],
                       stmts: List[Stmt]) -> None:
        """
        Emit a recovered dispatch as a switch over the case index.

        The index is whatever the register held before the table load overwrote
        it -- in a switch (c - '0') dispatch that is the subtraction itself, so
        the case numbers are the offsets from the low case, not the characters.
        Arms that lead to the same block share one label.
        """
        value = subject if subject is not None else self._reg_var(table.index_reg)
        value = Cast(arg=self._simplify(value), width=32, signed=False)
        groups: Dict[int, List[int]] = {}
        order: List[int] = []
        for idx, target in enumerate(table.targets):
            if target not in groups:
                groups[target] = []
                order.append(target)
            groups[target].append(idx)
        cases = [(groups[t], [Goto(label=f"loc_{t:x}")]) for t in order]
        stmts.append(Switch(value=value, cases=cases, default=[]))

    @staticmethod
    def _scalar_xmm_width(mnem: str) -> int:
        m = mnem.lower()
        if m in ("movss", "addss", "subss", "mulss", "divss", "sqrtss",
                 "cvtsd2ss"):
            return 32
        if m in ("movsd", "addsd", "subsd", "mulsd", "divsd", "sqrtsd",
                 "cvtss2sd"):
            return 64
        return 0

    def _probe_target_ret_fp(self, addr: int, _depth: int = 0) -> int:
        """Return-width probe for a direct call/tail target.

        Tracks XMM register widths across branches so copies such as
        movapd xmm0, xmm1 do not lose the scalar width established by the
        arithmetic that produced xmm1.  Direct calls and tail jumps to local
        functions are followed recursively; a cycle contributes no concrete
        return kind instead of forcing an integer result.
        """
        if addr is None:
            return 0
        addr = self._probe_code_addr(addr)
        if addr in self.image.imports or addr in self.image.plt_imports:
            ext_spec = self._external_fp_sig(addr)
            if ext_spec is not None:
                if isinstance(ext_spec[3], int) \
                        and ext_spec[3] in (32, 64, 128):
                    return ext_spec[3]
                if isinstance(ext_spec[3], str):
                    return 64
            return 0
        if _depth > self.MAX_RET_FP_DEPTH:
            return 0
        cache = getattr(self, "_ret_fp_cache", None)
        cache_key = addr if _depth == 0 else (addr, _depth)
        if cache is not None and cache_key in cache:
            return cache[cache_key]
        active = getattr(self, "_ret_fp_active", None)
        if active is None:
            active = set()
            self._ret_fp_active = active
        if addr in active:
            return 0
        active.add(addr)
        work: List[Tuple[int, Optional[Tuple[str, int]], Tuple[int, int, int, int]]] = [
            (addr, None, (0, 0, 0, 0))]
        seen: Set[Tuple[int, Optional[Tuple[str, int]], Tuple[int, int, int, int]]] = set()
        results: Set[object] = set()
        steps = 0
        param_w = 0
        func_insns: List[Insn] = []
        fsize = self.image.symbol_sizes.get(addr, 0)
        flimit = addr + (fsize if 0 < fsize <= 8192 else 512)
        fva = addr
        while fva < flimit and len(func_insns) < 1024:
            fins = self.dis.decode_one(fva)
            if fins is None:
                break
            func_insns.append(fins)
            fva = fins.end
            if (fins.mnem or "").lower() in ("ret", "retf", "iret", "iretq"):
                break
        canary_addrs = self._canary_set_from_insns(func_insns)
        try:
            sig = self._probe_sysv_target_args(addr)
            if sig is not None and sig[1]:
                w0 = sig[1][0]
                if w0 in (32, 64, 128):
                    param_w = w0
        except Exception:
            param_w = 0
        no_dest = {"cmp", "test", "push", "call", "jmp", "nop", "ucomisd",
                   "comisd", "ucomiss", "comiss", "bt"}
        mov_w = {"movss": 32, "addss": 32, "subss": 32, "mulss": 32,
                 "divss": 32, "sqrtss": 32, "cvtsd2ss": 32, "cvtsi2ss": 32,
                 "movsd": 64, "addsd": 64, "subsd": 64, "mulsd": 64,
                 "divsd": 64, "sqrtsd": 64, "cvtss2sd": 64, "cvtsi2sd": 64,
                 "movq": 64, "movd": 32}
        copy_m = {"movapd", "movaps", "movups", "movupd", "movdqa", "movdqu", "lddqu", "movntdqa"}
        try:
            while work and steps < 128:
                va, kind, widths = work.pop()
                while va is not None and steps < 128:
                    key = (va, kind, widths)
                    if key in seen:
                        break
                    seen.add(key)
                    ins = self.dis.decode_one(va)
                    if ins is None:
                        break
                    steps += 1
                    m = (ins.mnem or "").lower()
                    ops = ins.ops
                    if ins.addr in canary_addrs:
                        va = ins.end
                        continue
                    if m in ("ret", "retf", "iret", "iretq"):
                        if isinstance(kind, tuple) and kind[0] == "C":
                            tgt = kind[1]
                            rw = (self._probe_target_ret_fp(
                                tgt, _depth + 1)
                                if _depth < self.MAX_RET_FP_DEPTH
                                and tgt not in active else 0)
                            results.add(rw if rw in (32, 64, 128) else "I")
                        elif isinstance(kind, tuple) and kind[0] == "F" \
                                and kind[1] in (32, 64, 128):
                            results.add(kind[1])
                        elif isinstance(kind, tuple) and kind[0] == "F":
                            results.add("I")
                        elif isinstance(kind, tuple) and kind[0] == "I":
                            results.add("I")
                        elif isinstance(kind, tuple) and kind[0] == "U":
                            results.add("U")
                        elif param_w in (32, 64, 128):
                            results.add(param_w)
                        else:
                            results.add("I")
                        break
                    if m == "jmp":
                        if ops and ops[0].kind == "imm":
                            raw = ops[0].imm
                            size = self.image.symbol_sizes.get(addr, 0)
                            if size > 0 and addr <= raw < addr + size:
                                va = raw
                                continue
                            tgt = self._probe_local_target(raw)
                            if tgt is not None:
                                if tgt == addr or tgt in active:
                                    results.add("U")
                                else:
                                    rw = self._probe_target_ret_fp(tgt, _depth + 1)
                                    results.add(rw if rw in (32, 64, 128) else "I")
                            else:
                                results.add("U")
                            break
                        results.add("U")
                        break
                    if m.startswith("j"):
                        if ops and ops[0].kind == "imm":
                            work.append((ops[0].imm, kind, widths))
                        va = ins.end
                        continue
                    if m == "call":
                        if self._call_is_noreturn(ins):
                            break
                        tgt = None
                        if ops and ops[0].kind == "imm":
                            tgt = self._probe_local_target(ops[0].imm)
                        if tgt is not None:
                            if tgt == addr or tgt in active:
                                kind = ("U", 0)
                            else:
                                kind = ("C", tgt)
                        else:
                            kind = ("U", 0)
                        widths = (0, 0, 0, 0)
                        va = ins.end
                        continue
                    if ops and ops[0].kind == "reg" and m not in no_dest:
                        dst = canon_reg(ops[0].reg)
                        if dst in ("RAX", "EAX", "AX", "AL"):
                            kind = ("I", 0)
                        elif dst.startswith("XMM") and len(dst) == 4 \
                                and dst[3].isdigit():
                            idx = int(dst[3])
                            if idx < 4:
                                wl = list(widths)
                                w = mov_w.get(m, 0)
                                low_only = {"unpcklps", "unpcklpd",
                                            "movlhps", "movlps", "movlpd"}
                                if m in low_only:
                                    wl[idx] = 0
                                    widths = tuple(wl)
                                    if idx == 0:
                                        kind = ("F", 0)
                                    va = ins.end
                                    continue
                                if m in copy_m and len(ops) > 1:
                                    src = ops[1]
                                    if src.kind == "reg":
                                        sr = canon_reg(src.reg)
                                        if sr.startswith("XMM") and len(sr) == 4 \
                                                and sr[3].isdigit():
                                            si = int(sr[3])
                                            if si < 4:
                                                w = widths[si]
                                    elif src.kind == "mem":
                                        w = (128 if (src.mem.width or 0) >= 128
                                             else 0)
                                scalar_like = {"andps", "andpd", "orps",
                                               "orpd", "xorps", "xorpd",
                                               "andnps", "andnpd"} \
                                    | self.SSE_COMPARE_SCALAR
                                vec_ops = ((set(self.PACKED_BIN)
                                            | set(self.PACKED_SHIFT)
                                            | set(self.PACKED_IMM_BIN)
                                            | set(self.PACKED_UNARY_IMM)
                                            | set(self.PACKED_EXTRACT)
                                            | set(self.PACKED_INSERT)
                                            | set(self._SSE_PACK_OP_DEST)
                                            | {"movmskps", "movmskpd",
                                               "pmovmskb", "extractps",
                                               "rcpps", "rsqrtps"})
                                           - low_only - scalar_like)
                                if m in vec_ops:
                                    w = 128
                                if m in Lifter.FP_BITWISE:
                                    if len(ops) > 1 and ops[1].kind == "reg" \
                                            and canon_reg(ops[1].reg) == dst:
                                        w = 0
                                    else:
                                        w = widths[idx]
                                if w in (32, 64, 128):
                                    wl[idx] = w
                                elif m in ("pxor", "xorps", "xorpd"):
                                    wl[idx] = 0
                                widths = tuple(wl)
                                if idx == 0:
                                    if w in (32, 64, 128):
                                        kind = ("F", w)
                                    elif m in ("pxor", "xorps", "xorpd"):
                                        kind = ("F", 0)
                    va = ins.end
        finally:
            active.discard(addr)
        concrete = {r for r in results if r != "U"}
        out = 0
        if concrete and all(isinstance(r, int) for r in concrete):
            if len(concrete) == 1:
                out = next(iter(concrete))
        if cache is not None:
            cache[cache_key] = out
        return out

    def _probe_code_addr(self, addr: int) -> int:
        """Follow tail-jump thunks and local PLT stubs to the probed body."""
        seen: Set[int] = set()
        while addr in self.image.thunk_targets and addr not in seen:
            seen.add(addr)
            addr = self.image.thunk_targets[addr]
        return self.image.plt_targets.get(addr, addr)

    def _probe_local_target(self, t: Optional[int]) -> Optional[int]:
        """Resolve a direct call/jmp site to a local function when known."""
        if t is None:
            return None
        t = self._probe_code_addr(t)
        if t in self.image.imports or t in self.image.plt_imports:
            return None
        pt = self.image.plt_targets.get(t, t)
        if pt in self.image.imports or pt in self.image.plt_imports:
            return None
        if pt == t and not self.image.is_executable(t):
            return None
        return pt

    @staticmethod
    def _x87_depth_delta(m: str, ops: List[Operand]) -> int:
        """Change in x87 stack depth caused by one instruction."""
        if m in ("fldcw", "fnstcw", "fstcw", "fldenv", "fnstenv", "fstenv",
                 "fnstsw", "fstsw", "fnclex", "fclex", "fwait", "fnop",
                 "finit", "fninit"):
            return 0
        if m.startswith("fld") or m.startswith("fild"):
            return 1
        if m.startswith("fstp") or m.startswith("fistp") or m == "fbstp":
            return -1
        if m in ("faddp", "fsubp", "fsubrp", "fmulp", "fdivp", "fdivrp",
                 "fyl2x", "fpatan"):
            return -1
        if m in ("fcompp", "fucompp"):
            return -2
        if m in ("fcomip", "fcompi", "fucomip", "fucompi", "fcomp", "fcomp1"):
            return -1
        if m in ("fcom", "fucom", "ftst", "fxam", "fchs", "fabs", "fsqrt",
                 "fsin", "fcos", "fsincos", "frndint", "fscale", "fprem",
                 "fprem1", "rndint"):
            return 0
        return 0

    def _call_returns_x87_at(self, addr: int) -> bool:
        """True when code right after a call consumes an x87 return in ST0.

        Tracks values pushed after the call; an x87 instruction needing more
        entries than were pushed must be using the callee's ST0 result.
        """
        cache = getattr(self, "_x87_ret_cache", None)
        if cache is not None and addr in cache:
            return cache[addr]
        out = self._call_returns_x87_at_uncached(addr)
        if cache is not None:
            cache[addr] = out
        return out

    def _call_returns_x87_at_uncached(self, addr: int) -> bool:
        pushed = 0
        va = addr
        for _ in range(16):
            ins = self.dis.decode_one(va)
            if ins is None:
                return False
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if m.startswith("j") or m in ("call", "jmp", "ljmp", "ret",
                                          "retf", "iret", "iretq"):
                return False
            idxs = []
            for o in ops:
                if o.kind == "reg":
                    idx = self._st_index(o)
                    if idx is not None:
                        idxs.append(idx)
            if m.startswith("fld") or m.startswith("fild") or m.startswith("fbld"):
                pushed += 1
            elif m in X87_ARITH:
                _, _, pop = X87_ARITH[m]
                if pop:
                    req = max(2, (max(idxs) + 1) if idxs else 2)
                    if pushed < req:
                        return True
                    pushed -= 1
                else:
                    if ops and any(o.kind == "mem" for o in ops):
                        req = 1
                    elif len(idxs) >= 2:
                        req = max(2, max(idxs) + 1)
                    elif idxs:
                        req = max(2, idxs[0] + 1)
                    else:
                        req = 1
                    if pushed < req:
                        return True
            elif m in ("fst", "fstp", "fstpt", "fstpl", "fist", "fistp",
                       "fisttp", "fbstp"):
                req = 1
                if idxs and max(idxs) > 0:
                    req = max(2, max(idxs) + 1)
                if pushed < req:
                    return True
                if m not in ("fst", "fist"):
                    pushed -= 1
            elif m == "fxch":
                req = max(1, (max(idxs) + 1) if idxs else 1)
                if idxs and max(idxs) > 0:
                    req = max(2, req)
                if pushed < req:
                    return True
            elif m in X87_CMP or m in X87_CMP_SW:
                req = max(2, (max(idxs) + 1) if idxs else 2)
                if pushed < req:
                    return True
                if m in X87_CMP_POP or m in X87_CMP_SW_POP:
                    pushed -= 1
            elif m in ("fcompp", "fucompp"):
                if pushed < 2:
                    return True
                pushed -= 2
            elif m in ("ftst", "fxam", "fchs", "fabs", "fsqrt", "fsin",
                       "fcos", "fsincos", "frndint", "fscale", "fprem",
                       "fprem1", "fyl2x", "fpatan", "f2xm1"):
                if m in ("fyl2x", "fpatan"):
                    if pushed < 2:
                        return True
                    pushed -= 1
                else:
                    if pushed < 1:
                        return True
            elif m in X87_FCMOV_CC:
                if pushed < 2:
                    return True
            va = ins.end
        return False

    def _probe_target_ret_ldc(self, addr: Optional[int]) -> bool:
        """Whether a direct target returns long double _Complex in ST0/ST1."""
        if addr is None:
            return False
        addr = self._probe_code_addr(addr)
        name = self.image.name_at(addr) or ""
        if name in LDC_RET_HELPERS:
            return True
        cache = getattr(self, "_ret_ldc_cache", None)
        if cache is not None and addr in cache:
            return cache[addr]
        active = getattr(self, "_ret_ldc_active", None)
        if active is None:
            active = set()
            self._ret_ldc_active = active
        if addr in active:
            return False
        active.add(addr)
        try:
            results: Set[bool] = set()
            work: List[Tuple[int, int]] = [(addr, 0)]
            seen: Set[Tuple[int, int]] = set()
            steps = 0
            max_steps = 2048
            while work and steps < max_steps:
                va, depth = work.pop()
                while va is not None and steps < max_steps:
                    key = (va, depth)
                    if key in seen:
                        break
                    seen.add(key)
                    steps += 1
                    ins = self.dis.decode_one(va)
                    if ins is None:
                        results.add(False)
                        break
                    m = (ins.mnem or "").lower()
                    ops = ins.ops
                    if m in ("ret", "retf", "iret", "iretq"):
                        results.add(depth >= 2)
                        break
                    if m == "call":
                        if self._call_is_noreturn(ins):
                            break
                        next_depth = 0
                        if ops and ops[0].kind == "imm":
                            tgt = self._probe_local_target(ops[0].imm)
                            tname = self.image.name_at(tgt) if tgt is not None else ""
                            if tname in LDC_RET_HELPERS:
                                next_depth = 2
                            elif tgt == addr:
                                next_depth = 1
                            elif tgt is not None:
                                if self._probe_target_ret_ldc(tgt):
                                    next_depth = 2
                                elif self._probe_target_ret_ld(tgt):
                                    next_depth = 1
                        if next_depth == 0 and self._call_returns_x87_at(ins.end):
                            next_depth = 1
                        depth = next_depth
                        va = ins.end
                        continue
                    if m == "jmp":
                        if ops and ops[0].kind == "imm":
                            tgt_raw = ops[0].imm
                            root_size = self.image.symbol_sizes.get(addr, 0)
                            fn = getattr(self, "fn", None)
                            in_root = (
                                (root_size > 0
                                 and addr <= tgt_raw < addr + root_size)
                                or (root_size <= 0 and fn is not None
                                    and addr == fn.start
                                    and fn.start <= tgt_raw < fn.end))
                            if in_root:
                                va = tgt_raw
                                continue
                            tgt = self._probe_local_target(tgt_raw)
                            if tgt is not None and tgt != addr:
                                results.add(self._probe_target_ret_ldc(tgt))
                                break
                            va = tgt_raw
                            continue
                        results.add(False)
                        break
                    if m.startswith("j"):
                        if ops and ops[0].kind == "imm":
                            work.append((ops[0].imm, depth))
                        va = ins.end
                        continue
                    depth = max(0, depth + self._x87_depth_delta(m, ops))
                    va = ins.end
            out = bool(results) and all(results)
            if cache is not None:
                cache[addr] = out
            return out
        finally:
            active.discard(addr)

    def _probe_target_ret_ld(self, addr: Optional[int], _depth: int = 0) -> bool:
        """Whether a direct target returns a long double in ST(0).

        Tracks x87 stack depth across the target CFG.  A return with a live
        stack entry is an x87 return; nested local calls that themselves
        return long double push one slot, which keeps wrappers such as
        return sink(a) + a; recognized through the faddp/fstpt sequence.
        """
        if addr is None:
            return False
        addr = self._probe_code_addr(addr)
        if addr in self.image.imports or addr in self.image.plt_imports:
            return self._external_ld_returns(addr)
        if addr in self._ret_ld_cache:
            return self._ret_ld_cache[addr]
        if _depth > self.MAX_PROBE_DEPTH or addr in self._ret_ld_active:
            return False
        self._ret_ld_active.add(addr)
        try:
            results: Set[bool] = set()
            work: List[Tuple[int, int]] = [(addr, 0)]
            seen: Set[Tuple[int, int]] = set()
            steps = 0
            while work and steps < 128:
                va, depth = work.pop()
                while va is not None and steps < 128:
                    key = (va, depth)
                    if key in seen:
                        break
                    seen.add(key)
                    steps += 1
                    ins = self.dis.decode_one(va)
                    if ins is None:
                        results.add(False)
                        break
                    m = (ins.mnem or "").lower()
                    ops = ins.ops
                    if m in ("ret", "retf", "iret", "iretq"):
                        results.add(depth >= 1)
                        break
                    if m == "call":
                        if self._call_is_noreturn(ins):
                            break
                        next_depth = 0
                        if ops and ops[0].kind == "imm":
                            tgt = self._probe_local_target(ops[0].imm)
                            if tgt == addr:
                                # Recursive call: assume the recursive result
                                # is an x87 return; non-recursive paths still
                                # have to confirm that at least one slot is
                                # live at every ret.
                                next_depth = 1
                            elif tgt is not None:
                                next_depth = 1 if self._probe_target_ret_ld(
                                    tgt, _depth + 1) else 0
                        if next_depth == 0 and self._call_returns_x87_at(ins.end):
                            next_depth = 1
                        depth = next_depth
                        va = ins.end
                        continue
                    if m == "jmp":
                        if ops and ops[0].kind == "imm":
                            tgt_raw = ops[0].imm
                            root_size = self.image.symbol_sizes.get(addr, 0)
                            fn = getattr(self, "fn", None)
                            in_root = (
                                (root_size > 0
                                 and addr <= tgt_raw < addr + root_size)
                                or (root_size <= 0 and fn is not None
                                    and addr == fn.start
                                    and fn.start <= tgt_raw < fn.end))
                            if in_root:
                                va = tgt_raw
                                continue
                            tgt = self._probe_local_target(tgt_raw)
                            if tgt is not None and tgt != addr:
                                results.add(self._probe_target_ret_ld(
                                    tgt, _depth + 1))
                                break
                            va = tgt_raw
                            continue
                        results.add(False)
                        break
                    if m.startswith("j"):
                        if ops and ops[0].kind == "imm":
                            work.append((ops[0].imm, depth))
                        va = ins.end
                        continue
                    depth = max(0, depth + self._x87_depth_delta(m, ops))
                    va = ins.end
            out = bool(results) and all(results)
            self._ret_ld_cache[addr] = out
            return out
        finally:
            self._ret_ld_active.discard(addr)

    def _probe_target_stack_args(self, addr: int) -> Dict[int, Tuple[str, int]]:
        """Infer Win64 stack positions read by a direct tail-call target."""
        if addr is not None:
            addr = self._probe_code_addr(addr)
        cache = getattr(self, "_target_stack_cache", None)
        if cache is not None and addr in cache:
            return cache[addr]
        out: Dict[int, Tuple[str, int]] = {}
        if self.abi.name != "win64" or addr is None:
            if cache is not None:
                cache[addr] = out
            return out
        slot_size = self.abi.stack_slot_size or 8
        fp_w = {
            "movss": 32, "addss": 32, "subss": 32, "mulss": 32,
            "divss": 32, "sqrtss": 32, "ucomiss": 32, "comiss": 32,
            "cvtss2sd": 32,
            "movsd": 64, "addsd": 64, "subsd": 64, "mulsd": 64,
            "divsd": 64, "sqrtsd": 64, "ucomisd": 64, "comisd": 64,
            "cvtsd2ss": 64,
        }
        work = [(addr, 0, 0, False)]
        seen = set()
        steps = 0
        while work and steps < 1024:
            va, rsp_rel, fp_off, uses_fp = work.pop()
            while va is not None and steps < 1024:
                state = (va, rsp_rel, fp_off, uses_fp)
                if state in seen:
                    break
                seen.add(state)
                steps += 1
                ins = self.dis.decode_one(va)
                if ins is None:
                    break
                m = (ins.mnem or "").lower()
                ops = ins.ops
                if m != "lea":
                    for op in ops:
                        if op.kind != "mem" or op.mem is None:
                            continue
                        mem = op.mem
                        if mem.index or self._mem_access_write_only(ins, mem):
                            continue
                        base = (mem.base or "").upper()
                        if base in ("RBP", "EBP") and uses_fp:
                            off = mem.disp + fp_off
                            start = self.abi.stack_arg_start_rbp
                        elif base in ("RSP", "ESP"):
                            off = mem.disp + rsp_rel
                            start = (self.abi.stack_arg_start_rbp
                                     if uses_fp
                                     else self.abi.stack_arg_start_rsp)
                        else:
                            continue
                        if off < start:
                            continue
                        delta = off - start
                        if delta % slot_size:
                            continue
                        sidx = delta // slot_size
                        if sidx >= MAX_STACK_PARAM_SLOTS:
                            continue
                        pidx = 4 + sidx
                        has_xmm = any(o.kind == "reg"
                                      and canon_reg(o.reg).startswith("XMM")
                                      for o in ops)
                        w = fp_w.get(m, 0) if has_xmm else 0
                        if w in (32, 64) and m in ("movss", "movsd", "movapd",
                                                  "movaps", "movups", "movupd"):
                            src_mem = any(i > 0 and op2.kind == "mem"
                                          and op2.mem is mem
                                          for i, op2 in enumerate(ops))
                            if src_mem and ops and ops[0].kind == "reg" \
                                    and canon_reg(ops[0].reg).startswith("XMM") \
                                    and self._xmm_load_used_as_bits(
                                        ins.end, canon_reg(ops[0].reg)):
                                w = 0
                        cat = "F" if w in (32, 64) else "I"
                        width = w if cat == "F" else 64
                        prev = out.get(pidx)
                        if prev is None or (prev[0] != "F" and cat == "F"):
                            out[pidx] = (cat, width)
                if m in ("push", "pop"):
                    reg = canon_reg(ops[0].reg) if ops and ops[0].kind == "reg" else ""
                    frame_save = reg in ("RBP", "EBP")
                    if m == "push" and not frame_save:
                        rsp_rel -= 8
                    elif m == "pop" and not frame_save:
                        rsp_rel += 8
                    va = ins.end
                    continue
                if m == "leave":
                    rsp_rel = 0
                    uses_fp = False
                    va = ins.end
                    continue
                if m == "lea" and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "mem":
                    dst = canon_reg(ops[0].reg)
                    mem = ops[1].mem
                    if dst in ("RBP", "EBP") and mem is not None \
                            and (mem.base or "").upper() in ("RSP", "ESP") \
                            and not mem.index:
                        fp_off = rsp_rel + mem.disp
                        uses_fp = True
                        va = ins.end
                        continue
                if m == "mov" and len(ops) == 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg":
                    dst = canon_reg(ops[0].reg)
                    src = canon_reg(ops[1].reg)
                    if dst in ("RBP", "EBP") and src in ("RSP", "ESP"):
                        fp_off = rsp_rel
                        uses_fp = True
                        va = ins.end
                        continue
                    if dst in ("RSP", "ESP") and src in ("RBP", "EBP") \
                            and uses_fp:
                        rsp_rel = fp_off
                        va = ins.end
                        continue
                if m in ("sub", "add") and len(ops) == 2 \
                        and ops[0].kind == "reg" \
                        and canon_reg(ops[0].reg) == "RSP" \
                        and ops[1].kind == "imm":
                    if m == "sub":
                        rsp_rel -= ops[1].imm
                    else:
                        rsp_rel += ops[1].imm
                    va = ins.end
                    continue
                if m in ("ret", "retf", "iret", "iretq"):
                    break
                if m == "jmp":
                    if ops and ops[0].kind == "imm":
                        va = ops[0].imm
                        continue
                    break
                if m.startswith("j"):
                    if ops and ops[0].kind == "imm":
                        work.append((ops[0].imm, rsp_rel, fp_off, uses_fp))
                    va = ins.end
                    continue
                va = ins.end
        if cache is not None:
            cache[addr] = out
        return out

    def _pointer_slot_target(self, addr_expr: Optional[Expr]) -> Optional[int]:
        """Follow a loaded pointer slot through relocations to executable code."""
        if not isinstance(addr_expr, Load):
            return None
        addr = addr_expr.addr
        if isinstance(addr, Global):
            slot = addr.addr
        elif isinstance(addr, Binary) and addr.op == "+" \
                and isinstance(addr.left, Global) \
                and isinstance(addr.right, Const) \
                and 0 <= addr.right.value < 0x100000:
            slot = addr.left.addr + addr.right.value
        else:
            return None
        seen: Set[int] = set()
        cur = slot
        for _ in range(4):
            nxt = self.image.reloc_addends.get(cur)
            if nxt is None or nxt in seen:
                return None
            seen.add(nxt)
            if self.image.is_executable(nxt):
                return nxt
            cur = nxt
        return None

    def _conditional_code_targets(self, e: Optional[Expr]) -> List[int]:
        """Function addresses selected by a conditional register value."""
        if e is None:
            return []
        if isinstance(e, Select):
            left = self._conditional_code_targets(e.a)
            right = self._conditional_code_targets(e.b)
            if not left or not right:
                return []
            out: List[int] = []
            for t in left + right:
                if t not in out:
                    out.append(t)
            return out
        if isinstance(e, Global):
            if e.is_code or self.image.is_executable(e.addr):
                return [e.addr]
            tgt = self.image.reloc_addends.get(e.addr)
            if tgt is not None and self.image.is_executable(tgt):
                return [tgt]
            return []
        if isinstance(e, Load) and isinstance(e.addr, Global):
            g = e.addr
            if g.is_code or self.image.is_executable(g.addr):
                return [g.addr]
            tgt = self.image.reloc_addends.get(g.addr)
            if tgt is not None and self.image.is_executable(tgt):
                return [tgt]
            return []
        if isinstance(e, (Cast, AddrOf)):
            return self._conditional_code_targets(e.arg if isinstance(e, Cast)
                                                  else e.target)
        if isinstance(e, Const):
            if self.image.is_executable(e.value):
                return [e.value]
        return []

    @staticmethod
    def _const_expr_value(e: Optional[Expr]) -> Optional[int]:
        """Integer value of a constant expression, or None when not constant."""
        if isinstance(e, Const):
            return e.value
        if isinstance(e, Cast) and not getattr(e, "fp", False):
            v = Lifter._const_expr_value(e.arg)
            if v is not None:
                return v & ((1 << max(e.width or 64, 1)) - 1)
        if isinstance(e, Unary) and e.op == "-":
            v = Lifter._const_expr_value(e.arg)
            return -v if v is not None else None
        if isinstance(e, Binary) and e.op in ("+", "-", "*", "&", "|", "^",
                                              "<<", ">>"):
            lv = Lifter._const_expr_value(e.left)
            rv = Lifter._const_expr_value(e.right)
            if lv is None or rv is None:
                return None
            if e.op == "+":
                return lv + rv
            if e.op == "-":
                return lv - rv
            if e.op == "*":
                return lv * rv
            if e.op == "&":
                return lv & rv
            if e.op == "|":
                return lv | rv
            if e.op == "^":
                return lv ^ rv
            if e.op == "<<":
                return lv << rv
            if e.op == ">>":
                return lv >> rv
        return None

    def _table_globals(self, e: Optional[Expr],
                       outer: Tuple[int, ...] = (),
                       cur: int = 0) -> List[Tuple[Global, Tuple[int, ...]]]:
        """Global leaves with constant offsets, split at each Load.

        The returned tuple has one offset per dereference boundary, outermost
        first.  For a direct table Global + 0x10 there is a single offset; for
        Load(Global_slot + 0x18) + 0x10 the slot offset is innermost and the
        field offset is applied after the pointer load.
        """
        if e is None:
            return []
        if isinstance(e, Global):
            return [(e, outer + (cur,))]
        if isinstance(e, Cast):
            return self._table_globals(e.arg, outer, cur)
        if isinstance(e, Load):
            return self._table_globals(e.addr, outer + (cur,), 0)
        if isinstance(e, Binary) and e.op in ("+", "-"):
            lc = self._const_expr_value(e.left)
            rc = self._const_expr_value(e.right)
            if rc is not None:
                delta = rc if e.op == "+" else -rc
                return self._table_globals(e.left, outer, cur + delta)
            if lc is not None and e.op == "+":
                return self._table_globals(e.right, outer, cur + lc)
            out: List[Tuple[Global, Tuple[int, ...]]] = []
            out.extend(self._table_globals(e.left, outer, cur))
            out.extend(self._table_globals(e.right, outer, cur))
            return out
        out = []
        for node in walk_expr(e):
            if isinstance(node, Global):
                out.append((node, outer + (cur,)))
        return out

    def _table_sig_key(self, addr: int):
        """Coarse ABI signature used to stop a stripped table scan."""
        ret_struct = self._probe_target_ret_struct(addr)
        return (
            self._probe_sysv_target_args(addr),
            ret_struct,
            self._probe_target_ret_ld(addr),
            self._probe_target_ret_128(addr),
            self._probe_target_ret_fp(addr),
        )

    def _table_targets(self, addr_expr: Optional[Expr]) -> List[int]:
        """Executable relocation targets of a global pointer table expression."""
        if addr_expr is None:
            return []
        for g, offsets in self._table_globals(addr_expr):
            targets: List[int] = []
            off = g.addr + (offsets[-1] if offsets else 0)
            ok = True
            for idx in range(len(offsets) - 2, -1, -1):
                tgt = self.image.reloc_addends.get(off)
                if tgt is None:
                    ok = False
                    break
                off = tgt + offsets[idx]
            if not ok:
                continue
            if len(offsets) > 1 and self.image.is_executable(off):
                if off not in targets:
                    targets.append(off)
                return targets
            seen: Set[int] = set()
            while off not in seen:
                seen.add(off)
                tgt = self.image.reloc_addends.get(off)
                if tgt is None or self.image.is_executable(tgt):
                    break
                off = tgt
            limit = 256
            size = getattr(self.image, "symbol_sizes", {}).get(off, 0)
            known_size = bool(size and size >= 8)
            if known_size:
                limit = max(1, min(limit, size // 8))
            first_sig = None
            for _ in range(limit):
                tgt = self.image.reloc_addends.get(off)
                if tgt is None or not self.image.is_executable(tgt):
                    break
                if not known_size:
                    sig = self._table_sig_key(tgt)
                    if first_sig is None:
                        first_sig = sig
                    elif sig != first_sig:
                        break
                targets.append(tgt)
                off += 8
            if targets:
                return targets
        return []

    def _pred_var_sources(self, key: str, blk: Block,
                          depth: int = 0) -> Optional[List[Expr]]:
        """All reaching definitions of a materialized register at a merge.

        A conditional array or struct pointer selection leaves the base in a
        materialized register at the merge block.  Looking only at the current
        block sees the variable itself, not the loads performed on each
        predecessor edge, so recover one source expression per predecessor.
        Predecessors that have not been lifted yet (their address follows the
        merge block) are decoded on the spot from their raw instructions.
        """
        if depth > 4 or not getattr(blk, "pred", None):
            return None
        lifted = getattr(self, "_lifted_blocks", None)
        if lifted is None:
            return None
        by_id = getattr(self, "_block_by_id", {})
        cfg = getattr(self, "_cfg", None)

        def raw_source(reg_key: str, pblk: Block) -> Optional[Expr]:
            reg = reg_key.rsplit(":", 1)[-1] if ":" in reg_key else ""
            if not reg:
                return None
            for ins in reversed(pblk.insns):
                m = (ins.mnem or "").lower()
                ops = ins.ops
                if not ops or ops[0].kind != "reg" or not ops[0].reg:
                    continue
                if canon_reg(ops[0].reg) != canon_reg(reg):
                    continue
                if m in ("cmp", "test", "bt") or m.startswith("j") \
                        or m == "push":
                    continue
                if m == "mov" and len(ops) >= 2:
                    src_op = ops[1]
                    if src_op.kind == "mem" and src_op.mem is not None:
                        slot = self._mem_absolute(src_op.mem, ins)
                        if slot is not None:
                            return Load(addr=self._global(slot), width=64)
                    if src_op.kind == "imm":
                        return Const(src_op.imm & ((1 << 64) - 1), 64)
                return None
            return None

        sources: List[Expr] = []
        for pid in blk.pred:
            plb = lifted.get(pid)
            src: Optional[Expr] = None
            if plb is not None:
                var = Var(key=key, name="", width=64)
                src = self._var_assignment_source(var, plb.stmts)
            pblk = None
            if cfg is not None:
                pblk = cfg.id_map.get(pid)
            if pblk is None:
                pblk = by_id.get(pid)
            if src is None and pblk is not None:
                src = raw_source(key, pblk)
            if src is None:
                return None
            if isinstance(src, Var) and src.key == key:
                if pblk is None:
                    return None
                nested = self._pred_var_sources(key, pblk, depth + 1)
                if not nested:
                    return None
                sources.extend(nested)
            else:
                sources.append(src)
        return sources

    def _inline_vars_at(self, expr: Optional[Expr],
                        blk: Optional[Block], stmts: List[Stmt],
                        depth: int = 0) -> Optional[Expr]:
        """Substitute same-block variable assignments into an address expr."""
        if expr is None or depth > 8:
            return expr
        if isinstance(expr, Var):
            for i in range(len(stmts) - 1, -1, -1):
                st = stmts[i]
                if isinstance(st, Assign) and isinstance(st.dst, Var) \
                        and st.dst.key == expr.key:
                    return self._inline_vars_at(
                        st.src, blk, stmts[:i], depth + 1)
            return expr
        from dataclasses import fields, replace
        changes = {}
        for f in fields(expr):
            val = getattr(expr, f.name)
            if isinstance(val, Expr):
                nv = self._inline_vars_at(val, blk, stmts, depth + 1)
                if nv is not val:
                    changes[f.name] = nv
        if changes:
            return replace(expr, **changes)
        return expr

    def _resolve_code_targets_at(self, expr: Optional[Expr],
                                 blk: Optional[Block],
                                 stmts: List[Stmt],
                                 depth: int = 0) -> Optional[List[int]]:
        """Resolve a materialized function pointer back through assignments."""
        if expr is None or depth > 8:
            return None
        direct = self._table_targets(expr)
        if not direct:
            direct = self._conditional_code_targets(expr)
        if direct:
            return direct
        if not isinstance(expr, Var):
            return None
        for i in range(len(stmts) - 1, -1, -1):
            st = stmts[i]
            if isinstance(st, Assign) and isinstance(st.dst, Var) \
                    and st.dst.key == expr.key:
                return self._resolve_code_targets_at(
                    st.src, blk, stmts[:i], depth + 1)
        if blk is None or not getattr(blk, "pred", None):
            return None
        lifted = getattr(self, "_lifted_blocks", None)
        if lifted is None:
            return None
        combined: List[int] = []
        for pid in blk.pred:
            plb = lifted.get(pid)
            if plb is None:
                return None
            t = self._resolve_code_targets_at(
                expr, plb.block, plb.stmts, depth + 1)
            if not t:
                return None
            combined.extend(t)
        out: List[int] = []
        for t in combined:
            if t not in out:
                out.append(t)
        return out or None

    def _resolved_table_targets(self, addr_expr: Optional[Expr],
                                blk: Optional[Block] = None,
                                stmts: Optional[List[Stmt]] = None
                                ) -> List[int]:
        """Table targets when the address comes through a merge variable."""
        targets = self._table_targets(addr_expr)
        if not targets:
            targets = self._conditional_code_targets(addr_expr)
        if targets or addr_expr is None:
            return targets
        if blk is None:
            blk = getattr(self, "_cur_block", None)
        if blk is None:
            return []
        if stmts is None:
            stmts = []
        expanded = self._inline_vars_at(addr_expr, blk, stmts)
        if expanded is not addr_expr:
            t = self._table_targets(expanded)
            if t:
                return t
        for node in walk_expr(addr_expr):
            if not isinstance(node, Var):
                continue
            found = self._resolve_code_targets_at(node, blk, stmts)
            if found:
                return found
        # Fallback for table pointers selected in predecessor blocks.
        for node in walk_expr(addr_expr):
            if not isinstance(node, Var):
                continue
            sources = self._pred_var_sources(node.key, blk)
            if not sources:
                continue
            combined: List[int] = []
            ok = True
            for src in sources:
                t = self._table_targets(src)
                if not t:
                    t = self._conditional_code_targets(src)
                if not t:
                    ok = False
                    break
                combined.extend(t)
            if ok and combined:
                out: List[int] = []
                for t in combined:
                    if t not in out:
                        out.append(t)
                return out
        return []

    @staticmethod
    def _var_assignment_source(expr: Optional[Expr],
                               stmts: List[Stmt]) -> Optional[Expr]:
        """Resolve a materialized register variable to its last definition."""
        cur = expr
        seen: Set[str] = set()
        for _ in range(8):
            if not isinstance(cur, Var) or cur.key in seen:
                break
            seen.add(cur.key)
            found: Optional[Expr] = None
            for stmt in reversed(stmts):
                if isinstance(stmt, Assign) and isinstance(stmt.dst, Var) \
                        and stmt.dst.key == cur.key:
                    found = stmt.src
                    break
            if found is None:
                break
            cur = found
        return cur

    def _handle_jmp(self, insn: Insn, stmts: List[Stmt]) -> bool:
        """
        A jump that leaves the function is a tail call, not a control-flow edge.
        Rendering it as return f(...) is what turns an import thunk
        (jmp qword ptr [rip + iat]) from an empty body into a forwarder.

        Returns False for a dispatch the caller could not recover, so the caller
        reports it as unmodeled. An index-scaled load out of image data is a
        jump table; image data is not reproduced in the emitted C -- every
        global is a zero placeholder -- so calling through that address would
        dereference zero at run time. Refusing keeps the failure visible
        instead of inventing a crash that looks like real code.
        """
        if not insn.ops:
            return True
        op = insn.ops[0]
        name: Optional[str] = None
        indirect = ""
        target_expr: Optional[Expr] = None
        target_addr: Optional[int] = None
        ret_fp = 0
        ret_ld = False

        if op.kind == "imm":
            if self.fn.start <= op.imm < self.fn.end:
                return True
            empty_tgt = self._probe_local_target(op.imm)
            if empty_tgt is not None and self._is_empty_target(empty_tgt):
                expr = self._return_value()
                if not self._ends_noreturn(stmts):
                    cur = getattr(self, "_cur_block", None)
                    if cur is not None:
                        rdx_v = self.regs.get("RDX")
                        if "RDX" in self._canary_clobbered:
                            rdx_v = None
                        self._ret_rdx_map[cur.id] = (
                            self._simplify(rdx_v) if rdx_v is not None else None)
                        self._ret_xmm0_map[cur.id] = self._capture_xmm_ret("XMM0")
                        self._ret_xmm1_map[cur.id] = self._capture_xmm_ret("XMM1")
                        self._ret_xmm0_written[cur.id] = (
                            self._write_at.get("XMM0", -1) > 0)
                        rax_v = self.regs.get("RAX")
                        if "RAX" in self._canary_clobbered:
                            rax_v = None
                        self._ret_rax_map[cur.id] = (
                            self._simplify(rax_v) if rax_v is not None else None)
                    stmts.append(Return(
                        self._simplify(expr) if expr is not None else None))
                return True
            target_addr = self.image.thunk_targets.get(op.imm, op.imm)
            imp_name = self._import_target_name(target_addr)
            if imp_name is not None:
                name = imp_name
            else:
                name = c_ident(self.image.name_at(target_addr) or "", f"sub_{target_addr:x}")
        elif op.kind == "mem":
            slot = self._mem_absolute(op.mem, insn)
            if slot is None:
                if op.mem is not None and op.mem.index:
                    et = self._address_of(op.mem, insn)
                    targets = self._resolved_table_targets(et, stmts=stmts)
                    if not targets:
                        return False
                    target_expr = et
                    desc = self._describe(target_expr)
                    name = f"(*({desc}))" if desc != "?" else "(*?)"
                    indirect = "slot"
                    if all(self._same_indirect_target(t, targets[0])
                           for t in targets[1:]):
                        target_addr = targets[0]
                    if all(self._probe_target_ret_ld(t) for t in targets):
                        self.fp_ret_width = X87_WIDTH
                        ret_ld = True
                    elif all(self._probe_target_ret_fp(t) == 64
                             for t in targets):
                        self.fp_ret_width = 64
                        ret_fp = 64
                    elif all(self._probe_target_ret_fp(t) == 32
                             for t in targets):
                        self.fp_ret_width = 32
                        ret_fp = 32
                else:
                    target_expr = self._address_of(op.mem, insn)
                    name = "(*?)"
                    indirect = ("value" if isinstance(target_expr, Var)
                                and target_expr.key.startswith("stk:") else "slot")
            elif slot in self.image.imports:
                name = self._import_target_name(slot) or \
                    c_ident(self.image.imports[slot].name, f"sub_{slot:x}")
            else:
                g = self._global(slot)
                name = g.name or f"g_{slot:x}"
                indirect = "global"
                target_expr = g
        elif op.kind == "reg":
            val = self.regs.get(op.reg)
            if isinstance(val, Load) and val.addr is not None:
                target_expr = val.addr
                desc = self._describe(target_expr)
                name = f"(*({desc}))" if desc != "?" else "(*?)"
                indirect = "slot"
            elif val is not None and any(isinstance(n, Load)
                                         for n in walk_expr(val)):
                return False
            else:
                if val is None and self.abi.name == "sysv" \
                        and op.reg in self._arg_regs \
                        and op.reg not in self._arg_written:
                    val = self._read_reg(op.reg, 64)
                target_expr = val if val is not None else self._reg_var(op.reg)
                desc = self._describe(target_expr)
                name = f"(*{desc})" if desc != "?" else "(*?)"
                indirect = "value"
        if name is None:
            return True
        if target_addr is None and target_expr is not None \
                and self.abi.name in ("sysv", "win64"):
            candidates: List[int] = []
            if isinstance(target_expr, Global):
                tgt = self.image.reloc_addends.get(target_expr.addr)
                if tgt is not None and self.image.is_executable(tgt):
                    candidates = [tgt]
            if not candidates:
                candidates = self._table_targets(target_expr)
            if not candidates:
                slot_tgt = self._pointer_slot_target(target_expr)
                if slot_tgt is not None:
                    candidates = [slot_tgt]
            if not candidates:
                source = self._var_assignment_source(target_expr, stmts)
                if source is not None and source is not target_expr:
                    if isinstance(source, Load) \
                            and isinstance(source.addr, Global):
                        tgt = self.image.reloc_addends.get(source.addr.addr)
                        if tgt is not None and self.image.is_executable(tgt):
                            candidates = [tgt]
                    if not candidates:
                        candidates = self._table_targets(source)
                    if not candidates:
                        slot_tgt = self._pointer_slot_target(source)
                        if slot_tgt is not None:
                            candidates = [slot_tgt]
                    if not candidates:
                        candidates = self._conditional_code_targets(source)
            if not candidates:
                candidates = self._resolved_table_targets(target_expr, stmts=stmts)
            if not candidates:
                candidates = self._conditional_code_targets(target_expr)
            if candidates:
                if len(candidates) == 1:
                    target_addr = candidates[0]
                else:
                    if all(self._same_indirect_target(t, candidates[0])
                           for t in candidates[1:]):
                        target_addr = candidates[0]

        args: List[Expr] = []
        if self.abi.name == "win64":
            args = self._win_call_args(insn, target_addr)
            if target_addr is not None and len(args) <= 4:
                stack_sig = self._probe_target_stack_args(target_addr)
                if stack_sig:
                    for i in range(len(args)):
                        if isinstance(args[i], Const) and args[i].value == 0:
                            args[i] = self._thunk_param(i, "I", 64)
                    while len(args) < 4:
                        args.append(self._thunk_param(len(args), "I", 64))
                    max_idx = max(stack_sig)
                    for idx in range(4, max_idx + 1):
                        cat, width = stack_sig.get(idx, ("I", 64))
                        args.append(self._thunk_param(idx, cat, width))
            self._clear_win_stack_out()
        elif self.abi.name == "sysv":
            args = self._sysv_call_args(insn, target_addr, op, tail=True)
            self._push_slots.clear()
        else:
            for r in self._arg_regs:
                v = self.regs.get(r)
                if v is not None:
                    args.append(self._simplify(v))
            while args and isinstance(args[-1], Const) and args[-1].value == 0:
                args.pop()

        if (self.abi.name == "win64" and not args
                and isinstance(target_expr, Var) and target_expr.is_param
                and target_expr.name.startswith("a")):
            suffix = target_expr.name[1:]
            if suffix.isdigit():
                target_slot = int(suffix) - 1
                if 0 < target_slot <= 16:
                    for i in range(target_slot):
                        if i < 4:
                            args.append(self._param(i))
                        else:
                            args.append(self._thunk_param(i, "I", 64))
        ret_ldc = False
        if self.x87_enabled:
            if name in LDC_RET_HELPERS:
                ret_ldc = True
            elif target_addr is not None:
                probe_ldc = self._probe_local_target(target_addr)
                if probe_ldc is not None \
                        and self._probe_target_ret_ldc(probe_ldc):
                    ret_ldc = True
        if not ret_ldc and self._external_ld_returns(target_addr):
            ret_ld = True
            if not self.fp_ret_width:
                self.fp_ret_width = X87_WIDTH
        ext_spec = self._external_fp_sig(target_addr)
        ext_struct = ""
        if ext_spec is not None and not ret_ld and not ret_ldc:
            if isinstance(ext_spec[3], str):
                ext_struct = ext_spec[3]
            else:
                ret_fp = ext_spec[3]
                if not self.fp_ret_width:
                    self.fp_ret_width = ret_fp
        if self.abi.name in ("win64", "sysv") and target_addr is not None \
                and target_addr not in self.image.plt_imports:
            probe_addr = self._probe_local_target(target_addr)
            if probe_addr is not None:
                if self.x87_enabled:
                    if not ret_ldc:
                        ret_ldc = self._probe_target_ret_ldc(probe_addr)
                    if not ret_ldc:
                        ret_ld = self._probe_target_ret_ld(probe_addr)
                if ret_ldc:
                    pass
                elif ret_ld:
                    if not self.fp_ret_width:
                        self.fp_ret_width = X87_WIDTH
                else:
                    ret_fp = self._probe_target_ret_fp(probe_addr)
                    if ret_fp and not self.fp_ret_width:
                        self.fp_ret_width = ret_fp
        if not ret_ld and not ret_ldc and not ret_fp:
            if self.fp_ret_width in (32, 64):
                ret_fp = self.fp_ret_width
            elif self.fp_ret_width == X87_WIDTH:
                ret_ld = True
            elif target_addr is None and self.abi.name in ("win64", "sysv"):
                hint = self._probe_target_ret_fp(
                    getattr(getattr(self, "fn", None), "start", None))
                if hint in (32, 64):
                    ret_fp = hint
                    if not self.fp_ret_width:
                        self.fp_ret_width = ret_fp
        ret_128 = False
        if self.abi.name == "sysv" and not ret_ld and not ret_ldc and not ret_fp:
            if target_addr is not None:
                probe_addr = self._probe_local_target(target_addr)
                if probe_addr is not None \
                        and self._probe_target_ret_128(probe_addr):
                    ret_128 = True
            if not ret_128 and name:
                local_sym = self._local_defined_symbol_addr(name)
                if local_sym is not None \
                        and self._probe_target_ret_128(local_sym):
                    ret_128 = True
        call_struct = ext_struct
        if self.abi.name == "sysv" and not ret_ld and not ret_ldc:
            probe_addr = None
            if target_addr is not None:
                probe_addr = self._probe_local_target(target_addr)
            if probe_addr is None and name:
                probe_addr = self._local_defined_symbol_addr(name)
            if probe_addr is not None:
                cs = self._probe_target_ret_struct(probe_addr)
                if cs:
                    call_struct = cs
            if call_struct:
                ret_128 = False
                ret_fp = 0
        stmts.append(Return(Call(
            target=name, args=args,
            width=X87_WIDTH if (ret_ld or ret_ldc)
            else 128 if (ret_128 or ret_fp == 128) else 64, addr=0,
            site=insn.addr, indirect=indirect,
            target_expr=target_expr,
            fp_width=0 if ret_ldc else (X87_WIDTH if ret_ld else ret_fp),
            abi_struct=call_struct, ldc=ret_ldc)))
        return True

    @staticmethod
    def _shift(m: str, dst: Expr, count: Expr, width: int) -> Expr:
        """
        Expression for one shift instruction.

        sar shifts the sign bit in, and every value here is typed uint64_t,
        so x >> n would shift zero in and lose the sign: signed division by a
        constant is a sar of the sign mask away from being right, which is how
        / 7 came out two low. The width-specific helper does the sign
        extension without giving the expression a signed C type.
        """
        if m == "sar":
            return Call(target=f"__sar{width}", args=[dst, count], width=width)
        if m in ("shr", "shl", "sal") and width:
            if not (isinstance(dst, Cast) and not dst.signed and dst.width == width):
                dst = Cast(arg=dst, width=width, signed=False)
        return Binary(Lifter.BIN_MAP[m], dst, count, width)

    BIN_MAP = {
        "add": "+", "sub": "-", "imul": "*", "mul": "*",
        "and": "&", "or": "|", "xor": "^",
        "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>",
        "rol": "<<", "ror": ">>",
        "addss": "+", "addsd": "+", "addps": "+", "addpd": "+",
        "subss": "-", "subsd": "-", "subps": "-", "subpd": "-",
        "mulss": "*", "mulsd": "*", "mulps": "*", "mulpd": "*",
        "divss": "/", "divsd": "/", "divps": "/", "divpd": "/",
        "xorps": "^", "xorpd": "^", "pxor": "^",
        "andps": "&", "andpd": "&", "pand": "&",
        "orps": "|", "orpd": "|", "por": "|",
    }

    FP_ARITH = {
        "addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/",
        "addss": "+", "subss": "-", "mulss": "*", "divss": "/",
    }

    FP_MINMAX = {
        "minsd": "__v_minsd", "maxsd": "__v_maxsd",
        "minss": "__v_minss", "maxss": "__v_maxss",
    }

    FP_BITWISE = {
        "xorps", "xorpd", "pxor", "andps", "andpd", "pand",
        "orps", "orpd", "por",
    }

    FP_COMPARE = frozenset({
        "ucomiss", "ucomisd", "comiss", "comisd", "ptest",
    })

    PACKED_UNARY = {
        "cvtdq2pd", "cvtdq2ps", "cvtpd2dq", "cvttpd2dq", "cvttps2dq",
        "cvtpd2ps", "cvtps2pd", "cvtps2dq", "cvtqq2pd", "cvtqq2ps",
        "sqrtps", "sqrtpd", "rsqrtps", "rcpps",
        "movddup", "movsldup", "movshdup",
        "pabsb", "pabsw", "pabsd",
        "pmovsxbw", "pmovsxbd", "pmovsxbq",
        "pmovsxwd", "pmovsxwq", "pmovsxdq",
        "pmovzxbw", "pmovzxbd", "pmovzxbq",
        "pmovzxwd", "pmovzxwq", "pmovzxdq",
        "phminposuw", "aesimc",
    }

    PACKED_SHIFT = {
        "psrlq", "psllq", "psrld", "pslld", "psrlw", "psllw",
        "psraw", "psrad", "psrldq", "pslldq",
    }

    SSE_COMPARE = frozenset({
        "cmpeqps", "cmpltps", "cmpleps", "cmpunordps", "cmpneqps",
        "cmpnltps", "cmpnleps", "cmpordps",
        "cmpeqpd", "cmpltpd", "cmplepd", "cmpunordpd", "cmpneqpd",
        "cmpnltpd", "cmpnlepd", "cmpordpd",
        "cmpeqss", "cmpltss", "cmpless", "cmpunordss", "cmpneqss",
        "cmpnltss", "cmpnless", "cmpordss",
        "cmpeqsd", "cmpltsd", "cmplesd", "cmpunordsd", "cmpneqsd",
        "cmpnltsd", "cmpnlesd", "cmpordsd",
    })

    SSE_COMPARE_SCALAR = frozenset({
        "cmpeqss", "cmpltss", "cmpless", "cmpunordss", "cmpneqss",
        "cmpnltss", "cmpnless", "cmpordss",
        "cmpeqsd", "cmpltsd", "cmplesd", "cmpunordsd", "cmpneqsd",
        "cmpnltsd", "cmpnlesd", "cmpordsd",
    })

    PACKED_BIN = {
        "addps", "addpd", "subps", "subpd", "mulps", "mulpd", "divps", "divpd",
        "paddb", "paddw", "paddd", "paddq",
        "psubb", "psubw", "psubd", "psubq",
        "pmullw", "pmuludq", "pandn", "pavgb", "pavgw",
        "pcmpeqb", "pcmpeqd", "pcmpeqw", "pcmpgtb", "pcmpgtw", "pcmpgtd",
        "pminub", "pminsw", "pmaxub", "pmaxsw", "psubusw",
        "packuswb", "packsswb", "packssdw",
        "paddsb", "paddsw", "paddusb", "paddusw",
        "psubsb", "psubsw", "psubusb",
        "pmulhw", "pmulhuw", "pmaddwd", "psadbw", "andnps",
        "andnpd", "cmpunordss", "cmpnless", "cmpnlesd",
        "unpcklps", "unpckhps", "unpcklpd", "unpckhpd",
        "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd",
        "punpckldq", "punpckhdq", "punpcklqdq", "punpckhqdq",
        "movlhps", "movhlps", "haddps", "haddpd",
        "hsubps", "hsubpd", "addsubps", "addsubpd",
        "minps", "minpd", "maxps", "maxpd",
        "pshufb", "pmaddubsw", "pmulhrsw",
        "phaddw", "phaddd", "phaddsw", "phsubw", "phsubd", "phsubsw",
        "psignb", "psignw", "psignd",
        "movlps", "movlpd", "movhps", "movhpd",
        "pminsb", "pminsd", "pminuw", "pminud",
        "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud",
        "pmulld", "pmuldq", "packusdw", "pcmpeqq", "pcmpgtq",
        "aesenc", "aesenclast", "aesdec", "aesdeclast",
    } | SSE_COMPARE

    PACKED_IMM_BIN = {
        "shufps", "shufpd", "palignr", "pblendw",
        "blendps", "blendpd", "insertps",
        "dpps", "dppd", "mpsadbw", "pclmulqdq",
    }

    PACKED_UNARY_IMM = {
        "pshufd", "pshuflw", "pshufhw", "roundps", "roundpd",
        "aeskeygenassist",
    }

    PACKED_EXTRACT = {
        "pextrb", "pextrw", "pextrd", "pextrq", "extractps",
    }

    PACKED_INSERT = {
        "pinsrw", "pinsrb", "pinsrd", "pinsrq",
    }

    def _ends_noreturn(self, stmts: List[Stmt]) -> bool:
        """True when the last statement already left the function for good."""
        for s in reversed(stmts):
            if isinstance(s, CallStmt) and isinstance(s.call, Call):
                return s.call.target in NORETURN_CALLS
            if not isinstance(s, (Comment, AsmHint)):
                return False
        return False

    def _mnem(self, insn: Insn) -> str:
        """Mnemonic with any folded instruction prefix removed ("lock xadd" -> "xadd")."""
        m = insn.mnem
        prefix, _, inner = m.partition(" ")
        return inner if (inner and prefix in PREFIX_MNEMS) else m

    def _handle_compute(self, insn: Insn) -> List[Stmt]:
        """The arithmetic core: one branch per instruction family."""
        m = self._mnem(insn)
        out: List[Stmt] = []
        ops = insn.ops
        width = ops[0].width if ops else 64

        if m in STRING_MNEMS and not (
                m == "movsd" and self._has_xmm(ops)):
            return self._string_op(insn, m)

        if m == "bswap" and len(ops) == 1:
            src = self._read_operand(ops[0], insn)
            w = ops[0].width or 32
            fn = "__builtin_bswap32" if w <= 32 else "__builtin_bswap64"
            return self._write_operand(ops[0], Call(target=fn, args=[src], width=w), insn)

        if m in ("bsr", "tzcnt") and len(ops) == 2:
            src = self._read_operand(ops[1], insn)
            w = ops[1].width or ops[0].width or 64
            fn = "__bsr%d" % w if m == "bsr" else "__ctz%d" % w
            flag_pre: List[Stmt] = []
            flag_src = src
            if ops[0].kind == "reg":
                flag_src = self._pin_if_mentions(
                    src, self._reg_var(canon_reg(ops[0].reg)).key, flag_pre)
            res = Call(target=fn, args=[src], width=64)
            out = flag_pre + self._write_operand(ops[0], res, insn)
            # bsr sets ZF when the source is zero; tzcnt sets ZF when the
            # result (ctz) is zero, which equals source != 0.
            if m == "bsr":
                self.cmp = (flag_src, Const(0, w))
                self.cmp_width = w
            else:
                self.cmp = (Call(target=fn, args=[flag_src], width=64), Const(0, 64))
                self.cmp_width = 64
            self.cmp_fp = False
            if m == "tzcnt":
                self.carry = self._simplify(
                    Binary("==", flag_src, Const(0, w), w))
            else:
                self.carry = Const(0, self.cmp_width)
            self.overflow = Const(0, self.cmp_width)
            return out

        if m == "lzcnt" and len(ops) == 2:
            src = self._read_operand(ops[1], insn)
            w = ops[1].width or ops[0].width or 64
            if src is None:
                return self._asm(insn)
            fn = "__clz%d" % w
            flag_pre: List[Stmt] = []
            flag_src = src
            if ops[0].kind == "reg":
                flag_src = self._pin_if_mentions(
                    src, self._reg_var(canon_reg(ops[0].reg)).key, flag_pre)
            res = Call(target=fn, args=[src], width=64)
            out = flag_pre + self._write_operand(ops[0], res, insn)
            self.cmp = (Call(target=fn, args=[flag_src], width=64), Const(0, 64))
            self.cmp_width = 64
            self.cmp_fp = False
            self.carry = self._simplify(
                Binary("==", flag_src, Const(0, w), w))
            self.overflow = Const(0, 64)
            return out

        if m == "bsf" and len(ops) == 2:
            src = self._read_operand(ops[1], insn)
            w = ops[1].width or ops[0].width or 64
            dst = self._read_operand(ops[0], insn)
            flag_pre: List[Stmt] = []
            flag_src = src
            if ops[0].kind == "reg":
                flag_src = self._pin_if_mentions(
                    src, self._reg_var(canon_reg(ops[0].reg)).key, flag_pre)
            nv = Select(cond=Binary("!=", src, Const(0, w), w),
                        a=Call(target="__ctz%d" % w, args=[src], width=64),
                        b=dst, width=w)
            out = flag_pre + self._write_operand(ops[0], self._simplify(nv), insn)
            self.cmp = (flag_src, Const(0, w))
            self.cmp_width = w
            self.cmp_fp = False
            self.carry = Const(0, w)
            self.overflow = Const(0, w)
            return out

        if m in ("inc", "dec", "neg", "not") and len(ops) == 1:
            dst = self._read_operand(ops[0], insn)
            uw = ops[0].width or width or 64
            if m == "inc":
                val = Binary("+", dst, Const(1, uw), uw)
            elif m == "dec":
                val = Binary("-", dst, Const(1, uw), uw)
            elif m == "neg":
                self.carry = self._simplify(
                    Binary("!=", dst, Const(0, uw), uw))
                val = Unary("-", dst, uw)
            else:
                val = Unary("~", dst, uw)
            val = self._simplify(val)
            if m == "inc":
                self.overflow = self._simplify(self._of_expr(
                    dst, Const(1, uw), val, uw, "add"))
            elif m == "dec":
                self.overflow = self._simplify(self._of_expr(
                    dst, Const(1, uw), val, uw, "sub"))
            elif m == "neg":
                self.overflow = self._simplify(self._of_expr(
                    Const(0, uw), dst, val, uw, "sub"))
            return self._write_operand(ops[0], val, insn)

        if m in ("bt", "bts", "btr", "btc") and len(ops) == 2:
            w = ops[0].width or width or 64
            target: Optional[Expr] = None
            mem_addr: Optional[Expr] = None
            if ops[0].kind == "reg":
                dst = self._read_operand(ops[0], insn)
            elif ops[0].kind == "mem":
                target = self._address_of(ops[0].mem, insn)
                if target is None:
                    return self._asm(insn)
                if ops[1].kind == "imm":
                    mem_addr = target
                elif self._is_stack_var(target):
                    mem_addr = None
                else:
                    base = target
                    mem_addr = target
                if mem_addr is None:
                    dst = self._read_operand(ops[0], insn)
                elif self._is_stack_var(target):
                    dst = self._read_operand(ops[0], insn)
                else:
                    dst = Load(addr=mem_addr, width=w)
            else:
                return self._asm(insn)
            if ops[1].kind == "imm":
                bit_idx: Expr = Const(ops[1].imm & (w - 1), 64)
            else:
                idx = self._read_operand(ops[1], insn)
                iw = ops[1].width or w
                if iw < 64:
                    idx = Cast(arg=idx, width=iw, signed=True)
                idx = Cast(arg=idx, width=64, signed=False)
                bit_idx = self._simplify(
                    Binary("&", idx, Const(w - 1, 64), 64))
                if ops[0].kind == "mem" and not self._is_stack_var(target):
                    aligned = self._simplify(Binary(
                        "&", idx, Const(((1 << 64) - 1) & ~(w - 1), 64), 64))
                    byte_off = self._simplify(Call(
                        target="__sar64", args=[aligned, Const(3, 64)],
                        width=64))
                    mem_addr = self._simplify(Binary(
                        "+", target, byte_off, 64))
                    dst = Load(addr=mem_addr, width=w)
            bit = Binary("&", Binary(">>", dst, bit_idx, w),
                         Const(1, w), w)
            self.carry = self._simplify(bit)
            self.cmp = None
            self.overflow = None
            if m == "bt":
                return out
            mask = Binary("<<", Const(1, w), bit_idx, w)
            if m == "bts":
                new = Binary("|", dst, mask, w)
            elif m == "btr":
                new = Binary("&", dst, Unary("~", mask, w), w)
            else:
                new = Binary("^", dst, mask, w)
            new = self._simplify(new)
            if ops[0].kind == "mem" and ops[1].kind != "imm" \
                    and mem_addr is not None and not self._is_stack_var(target):
                pre = self._snapshot_memory_reads()
                pre = pre + self._snapshot_indirect_store(mem_addr, new)
                new, pre = self._protect_value(new, pre)
                return pre + [Assign(
                    dst=Load(addr=mem_addr, width=w), src=new)]
            return self._write_operand(ops[0], new, insn)

        if m in self.FP_ARITH and len(ops) == 2 and self._has_xmm(ops):
            w = 32 if m.endswith("ss") else 64
            dst = self._fp_operand(ops[0], insn, w)
            src = self._fp_operand(ops[1], insn, w)
            return self._write_fp(ops[0], Binary(self.FP_ARITH[m], dst, src, w), w, insn)

        if m in self.FP_MINMAX and len(ops) == 2 and self._has_xmm(ops):
            w = 32 if m.endswith("ss") else 64
            dst = self._fp_operand(ops[0], insn, w)
            src = self._fp_operand(ops[1], insn, w)
            call = Call(target=self.FP_MINMAX[m], args=[dst, src], width=w)
            return self._write_fp(ops[0], call, w, insn)

        if m in ("pmovmskb", "movmskps", "movmskpd") and len(ops) == 2:
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._write_operand(
                ops[0], Call(target="__v_" + m, args=[src], width=32), insn)

        if m == "ptest" and len(ops) == 2:
            a = self._vec_operand(ops[0], insn)
            b = self._vec_operand(ops[1], insn)
            if a is None or b is None:
                return self._asm(insn)
            andv = self._simplify(Binary("&", a, b, 128))
            nandv = self._simplify(
                Binary("&", Unary("~", a, 128), b, 128))
            self.cmp = (andv, Const(0, 128))
            self.cmp_width = 128
            self.cmp_fp = False
            self._cmp_kind = "other"
            self.carry = self._simplify(
                Binary("==", nandv, Const(0, 128), 128))
            self.overflow = Const(0, 128)
            return out

        if m in ("blendvps", "blendvpd", "pblendvb") and ops \
                and ops[0].kind == "reg" and ops[0].reg.startswith("XMM"):
            if len(ops) not in (2, 3):
                return self._asm(insn)
            dst = self._xmm_var(ops[0].reg)
            src = self._vec_operand(ops[1], insn)
            mask = (self._vec_operand(ops[2], insn) if len(ops) == 3
                    else self._read_reg("XMM0", 128))
            if src is None or mask is None:
                return self._asm(insn)
            self._note_write(ops[0].reg, 128)
            return self._xmm_write(
                dst, ops[0].reg,
                Call(target="__v_" + m, args=[dst, src, mask], width=128))

        if m in ("roundss", "roundsd") and len(ops) == 3 \
                and ops[2].kind == "imm":
            w = 32 if m == "roundss" else 64
            src = self._fp_operand(ops[1], insn, w)
            helper = "br_roundssf" if w == 32 else "br_roundsdd"
            return self._write_fp(
                ops[0], Call(target=helper,
                             args=[src, Const(ops[2].imm, 8)], width=w),
                w, insn)

        if m == "popcnt" and len(ops) == 2:
            src = self._read_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            sw = ops[1].width or ops[0].width or 64
            dw = ops[0].width or sw
            fn = "__builtin_popcountll" if sw == 64 else "__builtin_popcount"
            arg = src if sw >= 32 else Cast(arg=src, width=32, signed=False)
            res = Call(target=fn, args=[arg], width=64)
            if dw <= 32:
                res = Cast(arg=res, width=dw, signed=False)
            else:
                res = Cast(arg=res, width=dw, signed=False)
            out.extend(self._write_operand(ops[0], res, insn))
            self.cmp = (res, Const(0, dw))
            self.cmp_width = dw
            self.cmp_fp = False
            self.carry = Const(0, dw)
            self.overflow = Const(0, dw)
            return out

        if m == "crc32" and len(ops) == 2:
            src = self._read_operand(ops[1], insn)
            dst = self._read_operand(ops[0], insn)
            if src is None or dst is None:
                return self._asm(insn)
            sw = ops[1].width or 32
            if sw not in (8, 16, 32, 64):
                sw = 32
            helper = "br_crc32c_u%d" % sw
            res = Call(target=helper,
                       args=[Cast(arg=dst, width=32, signed=False),
                             Cast(arg=src, width=sw, signed=False)],
                       width=32)
            dw = ops[0].width or 64
            if dw > 32:
                res = Cast(arg=res, width=dw, signed=False)
            return self._write_operand(ops[0], res, insn)

        # BMI1 / BMI2 bit manipulation.
        if m in ("andn", "bextr", "blsi", "blsmsk", "blsr", "bzhi",
                 "pdep", "pext") and len(ops) >= 2:
            need = 2 if m in ("blsi", "blsmsk", "blsr") else 3
            if len(ops) != need or ops[0].kind != "reg":
                return self._asm(insn)
            src = self._read_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            dw = ops[0].width or ops[1].width or 64
            w = 64 if dw > 32 else 32
            args = [Cast(arg=src, width=w, signed=False)]
            if need == 3:
                aux = self._read_operand(ops[2], insn)
                if aux is None:
                    return self._asm(insn)
                args.append(Cast(arg=aux, width=w, signed=False))
            res = Call(target="br_bmi_%s_u%d" % (m, w), args=args, width=w)
            return self._write_operand(ops[0], res, insn)

        # SSE4.2 string compare and masked store.
        if m in ("pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm"):
            return self._pcmp_string_compare(insn, m, ops)

        if m == "maskmovdqu" and len(ops) == 2:
            data = self._vec_operand(ops[0], insn)
            mask = self._vec_operand(ops[1], insn)
            if data is not None and mask is not None:
                rdi = self._read_reg("RDI", 64)
                call = Call(target="br_maskmovdqu_store",
                            args=[rdi, data, mask], width=64,
                            addr=insn.addr, site=0)
                return [CallStmt(call=call)]

        if (m in self.PACKED_UNARY or m in self.PACKED_SHIFT
                or m in self.PACKED_BIN or m in self.PACKED_IMM_BIN
                or m in self.PACKED_UNARY_IMM or m in self.PACKED_EXTRACT
                or m in self.PACKED_INSERT):
            return self._packed(insn, m, ops)

        if m in ("movntps", "movntpd", "movntdq", "movntq", "movnti") and len(ops) == 2:
            if ops[0].kind != "mem":
                return self._asm(insn)
            target = self._address_of(ops[0].mem, insn)
            if target is None:
                return self._asm(insn)
            if m in ("movntps", "movntpd", "movntdq"):
                w, val = 128, self._vec_operand(ops[1], insn)
            elif m == "movntq":
                w, val = 64, self._vec_operand(ops[1], insn)
            else:
                w, val = (ops[1].width or 64), self._read_operand(ops[1], insn)
            if val is None:
                return self._asm(insn)
            return [Assign(dst=Load(addr=self._fp_addr(target), width=w), src=self._simplify(val))]

        if m in ("stmxcsr", "ldmxcsr", "fnstcw", "fldcw", "fnstsw", "fstsw") and len(ops) == 1:
            if m in ("fnstsw", "fstsw"):
                if self.x87_sw is None:
                    return self._asm(insn)
                if ops[0].kind == "reg":
                    return self._write_operand(ops[0], self.x87_sw, insn)
                target = self._address_of(ops[0].mem, insn) \
                    if ops[0].kind == "mem" else None
                if target is None:
                    return self._asm(insn)
                return [Assign(dst=Load(addr=self._fp_addr(target), width=16),
                               src=Cast(arg=self.x87_sw, width=16))]
            reg = self._sys_reg("sys:mxcsr", "mxcsr") if m.endswith("mxcsr") \
                else self._sys_reg("sys:fcw", "fpucw")
            if m in ("ldmxcsr", "fldcw"):
                return [Assign(dst=reg, src=self._simplify(self._read_operand(ops[0], insn)))]
            if ops[0].kind == "mem":
                target = self._address_of(ops[0].mem, insn)
                if target is not None:
                    w = 32 if m.endswith("mxcsr") else (ops[0].width or 16)
                    return [Assign(dst=Load(addr=self._fp_addr(target), width=w),
                                   src=reg)]
            if m == "fnstsw" and ops[0].kind == "reg":
                return self._write_operand(ops[0], reg, insn)
            return self._asm(insn)

        if m in ("rol", "ror") and len(ops) == 2:
            w = ops[0].width or width
            dst = self._read_operand(ops[0], insn)
            if w and w < 64:
                dst = Cast(arg=dst, width=w, signed=False)
            amount = self._read_operand(ops[1], insn)
            n = amount.value if isinstance(amount, Const) else None

            def bit_at(e: Expr, b: Expr) -> Expr:
                return self._simplify(Binary(
                    "&", Binary(">>", e, b, w), Const(1, w), w))

            if n is not None and w:
                k = n % w
                if k == 0:
                    return []
                left, right = ("<<", ">>") if m == "rol" else (">>", "<<")
                nv = self._simplify(Binary(
                    "|", Binary(left, dst, Const(k, 64), w),
                    Binary(right, dst, Const(w - k, 64), w), w))
                bitpos = (w - k) if m == "rol" else (k - 1)
                cf = bit_at(dst, Const(bitpos, 64))
                self.carry = cf
                if k == 1:
                    if m == "rol":
                        self.overflow = self._simplify(Binary(
                            "^", bit_at(nv, Const(w - 1, 64)), cf, w))
                    else:
                        self.overflow = self._simplify(Binary(
                            "^", bit_at(nv, Const(w - 1, 64)),
                            bit_at(nv, Const(w - 2, 64)), w))
                else:
                    # OF is architecturally undefined for counts above one.
                    # Keep a deterministic value so seto still writes a
                    # proper byte instead of becoming a no-op.
                    self.overflow = Const(0, w)
                return self._write_operand(ops[0], nv, insn)
            if w:
                mask = Const(w - 1, 64)
                k = Binary("&", amount, mask, w)
                inv = Binary("&", Binary("-", Const(w, 64), k, w), mask, w)
                left, right = ("<<", ">>") if m == "rol" else (">>", "<<")
                nv = self._simplify(Binary(
                    "|", Binary(left, dst, k, w),
                    Binary(right, dst, inv, w), w))
                nonzero = Binary("!=", k, Const(0, w), w)
                if m == "rol":
                    cf_new = bit_at(nv, Const(0, 64))
                else:
                    cf_new = bit_at(nv, Const(w - 1, 64))
                old_carry = self.carry
                self.carry = self._simplify(Select(
                    cond=nonzero, a=cf_new,
                    b=old_carry if old_carry is not None else Const(0, w),
                    width=w))
                if m == "rol":
                    of_new = self._simplify(Binary(
                        "^", bit_at(nv, Const(w - 1, 64)),
                        bit_at(nv, Const(0, 64)), w))
                else:
                    of_new = self._simplify(Binary(
                        "^", bit_at(nv, Const(w - 1, 64)),
                        bit_at(nv, Const(w - 2, 64)), w))
                old_ovf = self.overflow
                self.overflow = self._simplify(Select(
                    cond=Binary("==", k, Const(1, w), w), a=of_new,
                    b=old_ovf if old_ovf is not None else Const(0, w),
                    width=w))
                return self._write_operand(ops[0], nv, insn)
            return self._asm(insn)

        if m in ("shld", "shrd") and len(ops) == 3:
            w = ops[0].width or width
            if not w:
                return self._asm(insn)

            def bit_at(e: Expr, b: Expr) -> Expr:
                return self._simplify(Binary(
                    "&", Binary(">>", e, b, w), Const(1, w), w))

            def narrow(e: Expr) -> Expr:
                if w < 64:
                    return Cast(arg=e, width=w, signed=False)
                return e

            old_carry = self.carry
            old_ovf = self.overflow
            if ops[2].kind == "imm":
                n = ops[2].imm & (w - 1)
                if n == 0:
                    # Count masked to zero: destination and all flags are
                    # left untouched.
                    self._shld_flags_done = True
                    return []
                dst = narrow(self._read_operand(ops[0], insn))
                src = narrow(self._read_operand(ops[1], insn))
                if m == "shld":
                    nv = self._simplify(Binary(
                        "|", Binary("<<", dst, Const(n, 64), w),
                        Binary(">>", src, Const(w - n, 64), w), w))
                else:
                    nv = self._simplify(Binary(
                        "|", Binary(">>", dst, Const(n, 64), w),
                        Binary("<<", src, Const(w - n, 64), w), w))
                bitpos = (w - n) if m == "shld" else (n - 1)
                cf = bit_at(dst, Const(bitpos, 64))
                self.carry = cf
                if n == 1:
                    if m == "shld":
                        self.overflow = self._simplify(Binary(
                            "^", bit_at(nv, Const(w - 1, 64)), cf, w))
                    else:
                        self.overflow = self._simplify(Binary(
                            "^", bit_at(dst, Const(w - 1, 64)),
                            bit_at(nv, Const(w - 1, 64)), w))
                else:
                    self.overflow = Const(0, w)
                return self._write_operand(ops[0], nv, insn)
            if ops[2].kind == "reg":
                dst = narrow(self._read_operand(ops[0], insn))
                src = narrow(self._read_operand(ops[1], insn))
                old_cmp = self.cmp
                old_cmp_fp = self.cmp_fp
                old_cmp_width = self.cmp_width or 64
                old_diff: Optional[Expr] = None
                old_diff_width = w
                old_pre: List[Stmt] = []
                if (old_cmp is not None and not old_cmp_fp
                        and old_cmp[0] is not None
                        and old_cmp[1] is not None):
                    old_diff_width = max(w, old_cmp_width)
                    oa = self._as_width(self._simplify(old_cmp[0]),
                                        old_cmp_width, False)
                    ob = self._as_width(self._simplify(old_cmp[1]),
                                        old_cmp_width, False)
                    od = self._simplify(Binary(
                        "-", oa, ob, old_cmp_width))
                    if old_cmp_width == old_diff_width:
                        od = Cast(arg=od, width=old_diff_width,
                                  signed=True)
                    else:
                        od = Cast(
                            arg=Cast(arg=od, width=old_cmp_width,
                                     signed=True),
                            width=old_diff_width, signed=True)
                    if not isinstance(od, Const):
                        pin = self._new_temp_var(old_diff_width)
                        old_pre.append(Assign(dst=pin, src=od))
                        od = pin
                    old_diff = od
                cnt = self._simplify(Binary(
                    "&", self._read_operand(ops[2], insn),
                    Const(w - 1, 64), 64))
                rest = self._simplify(Binary(
                    "-", Const(w, 64), cnt, 64))
                if m == "shld":
                    raw = Binary("|", Binary("<<", dst, cnt, w),
                                 Binary(">>", src, rest, w), w)
                    shift_amt = rest
                else:
                    raw = Binary("|", Binary(">>", dst, cnt, w),
                                 Binary("<<", src, rest, w), w)
                    shift_amt = self._simplify(Binary(
                        "-", cnt, Const(1, 64), 64))
                nonzero = Binary("!=", cnt, Const(0, 64), 64)
                nv = self._simplify(Select(
                    cond=nonzero, a=raw, b=dst, width=w))
                cf_new = bit_at(dst, shift_amt)
                self.carry = self._simplify(Select(
                    cond=nonzero, a=cf_new,
                    b=old_carry if old_carry is not None else Const(0, w),
                    width=w))
                if m == "shld":
                    of_new = self._simplify(Binary(
                        "^", bit_at(nv, Const(w - 1, 64)), cf_new, w))
                else:
                    of_new = self._simplify(Binary(
                        "^", bit_at(dst, Const(w - 1, 64)),
                        bit_at(nv, Const(w - 1, 64)), w))
                self.overflow = self._simplify(Select(
                    cond=Binary("==", cnt, Const(1, 64), 64), a=of_new,
                    b=old_ovf if old_ovf is not None else Const(0, w),
                    width=w))
                stmts = self._write_operand(ops[0], nv, insn)
                res_expr = self._read_operand(ops[0], insn)
                if old_diff is not None:
                    res_inner = Cast(arg=self._simplify(res_expr),
                                     width=w, signed=True)
                    if w == old_diff_width:
                        res_m = res_inner
                    else:
                        res_m = Cast(arg=res_inner,
                                     width=old_diff_width, signed=True)
                    diff = self._simplify(Select(
                        cond=nonzero, a=res_m, b=old_diff,
                        width=old_diff_width))
                    self.cmp = (diff, Const(0, old_diff_width))
                    self.cmp_width = old_diff_width
                    self.cmp_fp = False
                else:
                    rv = self._simplify(res_expr)
                    self.cmp = (rv, Const(0, w))
                    self.cmp_width = w
                    self.cmp_fp = False
                self._shld_flags_done = True
                return old_pre + stmts
            return self._asm(insn)

        if m in ("rcl", "rcr") and len(ops) == 2:
            if self.carry is None:
                return self._asm(insn)
            w = ops[0].width or width
            dst = self._read_operand(ops[0], insn)
            if w and w < 64:
                dst = Cast(arg=dst, width=w, signed=False)
            amount = self._read_operand(ops[1], insn)
            n = amount.value if isinstance(amount, Const) else None
            if not w or n is None or n % (w + 1) != 1:
                return self._asm(insn)
            bit = Const(1 << (w - 1), w)
            old_carry = self.carry
            if m == "rcl":
                nv = Binary("|", Binary("<<", dst, Const(1, 64), w),
                              Binary("&", old_carry, Const(1, 64), w), w)
            else:
                nv = Binary(
                    "|", Binary(">>", dst, Const(1, 64), w),
                    Binary("&",
                           Binary("<<", old_carry, Const(w - 1, 64), w),
                           bit, w),
                    w)
            nv = self._simplify(nv)

            def bit_at(e: Expr, b: Expr) -> Expr:
                return self._simplify(Binary(
                    "&", Binary(">>", e, b, w), Const(1, w), w))

            if m == "rcl":
                cf = bit_at(dst, Const(w - 1, 64))
                of = self._simplify(Binary(
                    "^", bit_at(nv, Const(w - 1, 64)), cf, w))
            else:
                cf = bit_at(dst, Const(0, 64))
                of = self._simplify(Binary(
                    "^", bit_at(nv, Const(w - 1, 64)),
                    bit_at(nv, Const(w - 2, 64)), w))
            self.carry = cf
            self.overflow = of
            return self._write_operand(ops[0], nv, insn)

        if m in ("shl", "sal", "shr", "sar") and len(ops) == 2 \
                and ops[1].kind in ("imm", "reg"):
            w = ops[0].width or width or 64
            if not w:
                return self._asm(insn)
            raw_dst = self._read_operand(ops[0], insn)
            dst_u = (Cast(arg=raw_dst, width=w, signed=False)
                     if w < 64 else raw_dst)

            def bit_at(e: Expr, b: Expr) -> Expr:
                return self._simplify(Binary(
                    "&", Binary(">>", e, b, w), Const(1, w), w))

            if ops[1].kind == "imm":
                k_int = ops[1].imm & sar_mask(w)
                if k_int == 0:
                    self._shift_flags_done = True
                    return []
                if m in ("shl", "sal", "shr") and k_int >= w:
                    nv = Const(0, w)
                elif m == "sar" and k_int >= w:
                    sign = bit_at(dst_u, Const(w - 1, 64))
                    nv = self._simplify(Select(
                        cond=Binary("!=", sign, Const(0, w), w),
                        a=Const((1 << w) - 1, w), b=Const(0, w),
                        width=w))
                else:
                    nv = self._simplify(self._shift(
                        m, raw_dst, Const(k_int, 64), w))
                if m in ("shl", "sal"):
                    cf = (bit_at(dst_u, Const(w - k_int, 64))
                          if k_int <= w else Const(0, w))
                elif m == "shr":
                    cf = (bit_at(dst_u, Const(k_int - 1, 64))
                          if k_int <= w else Const(0, w))
                else:
                    cf = (bit_at(dst_u, Const(k_int - 1, 64))
                          if k_int <= w else bit_at(dst_u, Const(w - 1, 64)))
                self.carry = cf
                if k_int == 1:
                    if m in ("shl", "sal"):
                        self.overflow = self._simplify(Binary(
                            "^", bit_at(nv, Const(w - 1, 64)), cf, w))
                    elif m == "shr":
                        self.overflow = bit_at(dst_u, Const(w - 1, 64))
                    else:
                        self.overflow = Const(0, w)
                else:
                    self.overflow = Const(0, w)
                return self._write_operand(ops[0], nv, insn)

            count = self._read_operand(ops[1], insn)
            k = self._simplify(Binary(
                "&", count, Const(sar_mask(w), 64), 64))
            nonzero = Binary("!=", k, Const(0, 64), 64)
            old_cmp = self.cmp
            old_cmp_fp = self.cmp_fp
            old_cmp_width = self.cmp_width or 64
            old_diff: Optional[Expr] = None
            old_diff_width = w
            old_pre: List[Stmt] = []
            if (old_cmp is not None and not old_cmp_fp
                    and old_cmp[0] is not None and old_cmp[1] is not None):
                old_diff_width = max(w, old_cmp_width)
                oa = self._as_width(self._simplify(old_cmp[0]),
                                    old_cmp_width, False)
                ob = self._as_width(self._simplify(old_cmp[1]),
                                    old_cmp_width, False)
                od = self._simplify(Binary("-", oa, ob, old_cmp_width))
                if old_cmp_width == old_diff_width:
                    od = Cast(arg=od, width=old_diff_width, signed=True)
                else:
                    od = Cast(arg=Cast(arg=od, width=old_cmp_width,
                                       signed=True),
                              width=old_diff_width, signed=True)
                if not isinstance(od, Const):
                    pin = self._new_temp_var(old_diff_width)
                    old_pre.append(Assign(dst=pin, src=od))
                    od = pin
                old_diff = od
            if w <= 16:
                raw = self._simplify(self._shift(m, raw_dst, k, w))
                klt = Binary("<", k, Const(w, 64), 64)
                if m == "sar":
                    sign = bit_at(dst_u, Const(w - 1, 64))
                    fill = Select(
                        cond=Binary("!=", sign, Const(0, w), w),
                        a=Const((1 << w) - 1, w), b=Const(0, w), width=w)
                    nv = self._simplify(Select(
                        cond=klt, a=raw, b=fill, width=w))
                else:
                    nv = self._simplify(Select(
                        cond=klt, a=raw, b=Const(0, w), width=w))
            else:
                nv = self._simplify(self._shift(m, raw_dst, k, w))
            if m in ("shl", "sal"):
                cf_small = bit_at(dst_u, Binary(
                    "-", Const(w, 64), k, 64))
                cf_nz = Select(
                    cond=Binary("<=", k, Const(w, 64), 64),
                    a=cf_small, b=Const(0, w), width=w)
            elif m == "shr":
                cf_small = bit_at(dst_u, Binary(
                    "-", k, Const(1, 64), 64))
                cf_nz = Select(
                    cond=Binary("<=", k, Const(w, 64), 64),
                    a=cf_small, b=Const(0, w), width=w)
            else:
                cf_small = bit_at(dst_u, Binary(
                    "-", k, Const(1, 64), 64))
                cf_nz = Select(
                    cond=Binary("<=", k, Const(w, 64), 64),
                    a=cf_small, b=bit_at(dst_u, Const(w - 1, 64)), width=w)
            old_carry = self.carry
            self.carry = self._simplify(Select(
                cond=nonzero, a=cf_nz,
                b=old_carry if old_carry is not None else Const(0, w),
                width=w))
            if m in ("shl", "sal"):
                of_new = self._simplify(Binary(
                    "^", bit_at(nv, Const(w - 1, 64)),
                    bit_at(dst_u, Const(w - 1, 64)), w))
            elif m == "shr":
                of_new = bit_at(dst_u, Const(w - 1, 64))
            else:
                of_new = Const(0, w)
            old_ovf = self.overflow
            self.overflow = self._simplify(Select(
                cond=Binary("==", k, Const(1, 64), 64),
                a=of_new,
                b=old_ovf if old_ovf is not None else Const(0, w),
                width=w))
            stmts = self._write_operand(ops[0], nv, insn)
            res_expr = self._read_operand(ops[0], insn)
            if old_diff is not None:
                res_inner = Cast(arg=self._simplify(res_expr),
                                 width=w, signed=True)
                if w == old_diff_width:
                    res_m = res_inner
                else:
                    res_m = Cast(arg=res_inner,
                                 width=old_diff_width, signed=True)
                diff = self._simplify(Select(
                    cond=nonzero, a=res_m, b=old_diff,
                    width=old_diff_width))
                self.cmp = (diff, Const(0, old_diff_width))
                self.cmp_width = old_diff_width
                self.cmp_fp = False
            else:
                rv = self._simplify(res_expr)
                self.cmp = (rv, Const(0, w))
                self.cmp_width = w
                self.cmp_fp = False
            self._shift_flags_done = True
            return old_pre + stmts

        if m in self.BIN_MAP and len(ops) == 2:
            if self._has_xmm(ops) and m not in self.FP_BITWISE:
                return self._asm(insn)
            if self._has_xmm(ops) and m in self.FP_BITWISE:
                raw_dst = self._read_operand(ops[0], insn)
                raw_src = self._read_operand(ops[1], insn)
                if any(isinstance(e, Var) and e.width == 128 and e.is_param
                       for e in (raw_dst, raw_src)):
                    if (ops[0].kind == "reg" and ops[1].kind == "reg"
                            and canon_reg(ops[0].reg) == canon_reg(ops[1].reg)
                            and m in ("pxor", "xorps", "xorpd")):
                        return self._write_operand(ops[0], Const(0, 128), insn)
                    vdst = self._vec_operand(ops[0], insn)
                    vsrc = self._vec_operand(ops[1], insn)
                    if vdst is not None and vsrc is not None:
                        nv = self._simplify(Binary(
                            self.BIN_MAP[m], vdst, vsrc, 128))
                        return self._write_operand(ops[0], nv, insn)
            if (m in ("xor", "sub") and ops[0].kind == "reg"
                    and ops[1].kind == "reg"
                    and canon_reg(ops[0].reg) == canon_reg(ops[1].reg)
                    and ops[0].hi8 == ops[1].hi8
                    and (ops[0].width or width) == (ops[1].width or width)):
                w = ops[0].width or width or 64
                zero = Const(0, w)
                self.carry = zero
                self.overflow = zero
                self.mul_flags = False
                return self._write_operand(ops[0], zero, insn)
            w_const = ops[0].width or width or 64
            mask_const = (1 << w_const) - 1
            if (ops[1].kind == "imm" and ops[0].kind == "reg" and m in ("and", "or")
                    and ((m == "and" and (ops[1].imm & mask_const) == 0)
                         or (m == "or" and (ops[1].imm & mask_const) == mask_const))):
                nv = Const(0 if m == "and" else mask_const, w_const)
                zero = Const(0, w_const)
                self.carry = zero
                self.overflow = zero
                self.mul_flags = False
                return self._write_operand(ops[0], nv, insn)
            dst = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            pre: List[Stmt] = []
            if self._pin_before_inplace(insn, ops[0], dst, width):
                pin = Var(key=f"pre:{insn.addr}", name=f"pre_{insn.addr:x}",
                          width=width)
                pre.append(Assign(dst=pin, src=self._simplify(dst)))
                dst = pin
            if pre and isinstance(dst, Var) and dst.key.startswith("pre:"):
                if src == dst:
                    src = dst
                elif isinstance(src, Var) and src.key == self._reg_var(canon_reg(ops[0].reg)).key:
                    src = dst
            val = self._shift(m, dst, src, width)
            nv = self._simplify(val)
            self._track_carry(m, dst, src, nv, width)
            if m in ("add", "sub"):
                self._last_arith = (m, dst, src, nv)
            pre.extend(self._write_operand(ops[0], nv, insn))
            return pre

        if m in ("sbb", "adc") and len(ops) == 2:
            w = ops[0].width or width or 64
            dst = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            if self.carry is None or dst is None or src is None:
                return self._asm(insn)
            cin = self.carry
            if w < 64:
                du = Cast(arg=dst, width=w, signed=False)
                su = Cast(arg=src, width=w, signed=False)
                cu = Cast(arg=cin, width=w, signed=False)
            else:
                du, su, cu = dst, src, cin
            def ult(a: Expr, b: Expr) -> Expr:
                bs = self._simplify(Cast(arg=b, width=w, signed=False))
                if isinstance(bs, Const) and (bs.value & ((1 << w) - 1)) == 0:
                    return Const(0, w)
                return self._simplify(Binary(
                    "<", Cast(arg=a, width=w, signed=False), bs, w))

            if m == "adc":
                t = self._simplify(Binary("+", du, su, w))
                c1 = ult(t, du)
                nv = self._simplify(Binary("+", t, cu, w))
                c2 = ult(nv, t)
                of1 = self._of_expr(du, su, t, w, "add")
                of2 = self._of_expr(t, cu, nv, w, "add")
            else:
                t = self._simplify(Binary("-", du, su, w))
                c1 = ult(du, su)
                nv = self._simplify(Binary("-", t, cu, w))
                c2 = ult(t, cu)
                of1 = self._of_expr(du, su, t, w, "sub")
                of2 = self._of_expr(t, cu, nv, w, "sub")
            self.carry = self._simplify(Binary("|", c1, c2, w))
            self.overflow = self._simplify(Binary("^", of1, of2, w))
            self.cmp = (nv, Const(0, w))
            self.cmp_width = w
            self.cmp_fp = False
            self._last_arith = None
            return self._write_operand(ops[0], nv, insn)

        if m == "xadd" and len(ops) == 2:
            w = ops[0].width or width or 64
            old = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            res: List[Stmt] = []
            if ops[0].kind == "mem":
                snap = self._opaque(insn, "old", w)
                res.append(Assign(dst=snap, src=old))
                old = snap
            total = self._simplify(Binary("+", old, src, w))
            self._track_carry("add", old, src, total, w)
            self.cmp = (total, Const(0, w))
            self.cmp_width = w
            self.cmp_fp = False
            self._last_arith = None
            res.extend(self._write_operand(ops[0], total, insn))
            if ops[1].kind == "reg":
                res.extend(self._write_operand(ops[1], old, insn))
            return res

        if m in ("cmpxchg8b", "cmpxchg16b") and len(ops) == 1 \
                and ops[0].kind == "mem":
            wide16 = m == "cmpxchg16b"
            w = 128 if wide16 else 64
            half = 64 if wide16 else 32
            res: List[Stmt] = []

            def reg_val(reg: str) -> Expr:
                v = self.regs.get(reg)
                if v is None:
                    v = self._read_reg(reg, 64)
                return self._simplify(v)

            pre_rax = reg_val("RAX")
            pre_rdx = reg_val("RDX")
            pre_rbx = reg_val("RBX")
            pre_rcx = reg_val("RCX")
            mat_keys = {self._reg_var(r).key for r in ("RAX", "RDX", "RBX",
                                                       "RCX")
                        if r in self.materialize}

            def pin_reg(tag: str, val: Expr) -> Expr:
                if not self._mentions(val, mat_keys):
                    return val
                tmp = Var(key=f"cx8:{insn.addr:x}:{tag}",
                          name=f"cx8_{tag}_{insn.addr:x}", width=64)
                res.append(Assign(dst=tmp, src=self._simplify(val)))
                return tmp

            pre_rax = pin_reg("rax", pre_rax)
            pre_rdx = pin_reg("rdx", pre_rdx)
            pre_rbx = pin_reg("rbx", pre_rbx)
            pre_rcx = pin_reg("rcx", pre_rcx)

            def to_half(e: Expr) -> Expr:
                e = self._as_width(e, half, False)
                if half == 32:
                    return Cast(arg=e, width=64, signed=False)
                return e

            if wide16:
                def make_pair(hi: Expr, lo: Expr) -> Expr:
                    return self._simplify(Binary(
                        "|",
                        Binary("<<",
                               Cast(arg=self._as_width(hi, 64, False),
                                    width=128, signed=False),
                               Const(64, 128), 128),
                        Cast(arg=self._as_width(lo, 64, False),
                             width=128, signed=False), 128))

                acc = make_pair(pre_rdx, pre_rax)
                new = make_pair(pre_rcx, pre_rbx)
            else:
                def make_pair(hi: Expr, lo: Expr) -> Expr:
                    return self._simplify(Binary(
                        "|",
                        Binary("<<", to_half(hi), Const(32, 64), 64),
                        to_half(lo), 64))

                acc = make_pair(pre_rdx, pre_rax)
                new = make_pair(pre_rcx, pre_rbx)

            old_raw = self._read_operand(ops[0], insn)
            old = self._opaque(insn, "old", w)
            res.append(Assign(dst=old, src=self._simplify(old_raw)))
            acc_tmp = Var(key=f"cx8:{insn.addr:x}:acc",
                          name=f"cx8_acc_{insn.addr:x}", width=w)
            res.append(Assign(dst=acc_tmp, src=acc))
            eq = self._simplify(Binary("==", acc_tmp, old, w))
            res.extend(self._write_operand(
                ops[0], Select(cond=eq, a=new, b=old, width=w), insn))

            if wide16:
                fail_rax = Cast(arg=old, width=64, signed=False)
                fail_rdx = Cast(arg=Binary(">>", old, Const(64, 128), 128),
                                width=64, signed=False)
            else:
                fail_rax = Cast(arg=self._as_width(old, 32, False),
                                width=64, signed=False)
                shifted = Binary(">>", old, Const(32, 64), 64)
                fail_rdx = Cast(arg=self._as_width(shifted, 32, False),
                                width=64, signed=False)
            keep_rax = self._as_width(pre_rax, 64, False)
            keep_rdx = self._as_width(pre_rdx, 64, False)
            new_rax = Select(cond=eq, a=keep_rax, b=fail_rax, width=64)
            new_rdx = Select(cond=eq, a=keep_rdx, b=fail_rdx, width=64)
            res.extend(self._store_reg_value("RAX", new_rax))
            res.extend(self._store_reg_value("RDX", new_rdx))
            self.cmp = (acc_tmp, old)
            self.cmp_width = w
            self.cmp_fp = False
            self.carry = None
            self.overflow = None
            self._last_arith = None
            self._cmp_kind = None
            return res

        if m in ("mul", "imul") and len(ops) == 1:
            w = ops[0].width or width
            signed = (m == "imul")
            src = self._read_operand(ops[0], insn)
            rax = self.regs.get("RAX") or self._read_reg("RAX", w)
            partial_regs = {r for r, pw in (("RAX", w in (8, 16)),
                                            ("RDX", w == 16)) if pw}
            keys = {self._reg_var(r).key for r in ("RAX", "RDX")
                    if r in self.materialize or r in partial_regs}
            if self._mentions(rax, keys):
                pinned_a = Var(key=f"tmp:mul_a:{insn.addr}",
                               name=f"mul_a_{insn.addr:x}", width=w)
                out.append(Assign(dst=pinned_a, src=self._simplify(rax)))
                rax = pinned_a
            if self._mentions(src, keys):
                pinned_b = Var(key=f"tmp:mul_b:{insn.addr}",
                               name=f"mul_b_{insn.addr:x}", width=w)
                out.append(Assign(dst=pinned_b, src=self._simplify(src)))
                src = pinned_b
            if w == 8:
                # AL * r/m8 produces the 16-bit AX result; bits 16-63 of RAX
                # and all of RDX are preserved.
                a8 = Cast(arg=rax, width=8, signed=signed)
                b8 = Cast(arg=src, width=8, signed=signed)
                a16 = Cast(arg=a8, width=16, signed=signed)
                b16 = Cast(arg=b8, width=16, signed=signed)
                prod16 = self._simplify(Binary("*", a16, b16, 16))
                out.extend(self._store_partial("RAX", prod16, 16))
                low8 = self._simplify(Cast(arg=prod16, width=8, signed=False))
                ovf = self._mul_overflow(rax, src, low8, 8, signed)
            elif w == 16:
                # mulw/imulw write AX and DX and preserve bits 16-63 of
                # RAX and RDX. Evaluate the product in a 64-bit C type so the
                # 16-bit unsigned multiply cannot overflow a promoted int.
                a16 = self._as_width(rax, 16, signed)
                b16 = self._as_width(src, 16, signed)
                prod = self._simplify(Binary("*", a16, b16, 64))
                low16 = self._simplify(Cast(arg=prod, width=16,
                                            signed=False))
                hi = Call(target=f"__mulhi_{'s' if signed else 'u'}16",
                          args=[a16, b16], width=16)
                out.extend(self._store_partial("RAX", low16, 16))
                out.extend(self._store_partial("RDX", hi, 16))
                ovf = self._mul_overflow(rax, src, low16, 16, signed)
            elif w == 32:
                # mull/imull write EAX and EDX, zero-extending both to
                # RAX and RDX. The 64-bit product only supplies the low half.
                a32 = self._as_width(rax, 32, signed)
                b32 = self._as_width(src, 32, signed)
                prod = self._simplify(Binary("*", a32, b32, 64))
                low32 = self._simplify(Cast(arg=prod, width=32,
                                            signed=False))
                hi = Call(target=f"__mulhi_{'s' if signed else 'u'}32",
                          args=[a32, b32], width=32)
                hi32 = self._simplify(Cast(arg=hi, width=32, signed=False))
                out.extend(self._store_reg_value("RAX", low32))
                out.extend(self._store_reg_value("RDX", hi32))
                ovf = self._mul_overflow(rax, src, low32, 32, signed)
            else:
                out.extend(self._store_reg_value(
                    "RAX", self._simplify(Binary("*", rax, src, w))))
                hi = Call(target=f"__mulhi_{'s' if signed else 'u'}{w}",
                          args=[self._simplify(rax), self._simplify(src)], width=w)
                out.extend(self._store_reg_value("RDX", hi))
                ovf = self._mul_overflow(
                    rax, src, self._simplify(Binary("*", rax, src, w)), w, signed)
            self.cmp = None
            self.overflow = ovf
            self.carry = ovf
            self.mul_flags = ovf is not None
            return out

        if m == "int" and ops and ops[0].kind == "imm":
            if ops[0].imm == 0x29:
                out.append(CallStmt(call=Call(target="br_fastfail", args=[Const(0x29, 32)],
                                              width=64, addr=0, site=insn.addr)))
                return out
            out.extend(self._asm(insn))
            return out

        if m == "cpuid":
            call = Call(target="br_cpuid", args=self._probe_args(("RAX", "RCX")),
                        width=32, addr=0, site=insn.addr)
            out.append(CallStmt(call=call))
            for reg in ("RAX", "RBX", "RCX", "RDX"):
                self.regs[reg] = self._opaque(insn, "cpuid_" + reg.lower(), 32)
            self.cmp = None
            self.carry = None
            return out

        if m in ("rdtsc", "rdtscp"):
            self.regs["RAX"] = self._opaque(insn, "tsc", 64)
            self.regs["RDX"] = Const(0, 64)
            self.cmp = None
            return out

        if m == "xgetbv":
            call = Call(target="br_xgetbv", args=self._probe_args(("RCX",)), width=64,
                        addr=0, site=insn.addr)
            out.append(CallStmt(call=call))
            self.regs["RAX"] = self._opaque(insn, "xcr", 64)
            self.regs["RDX"] = Const(0, 64)
            self.cmp = None
            return out

        if m == "imul" and len(ops) == 3:
            a = self._read_operand(ops[1], insn)
            b = self._read_operand(ops[2], insn)
            w = ops[0].width or width
            pre: List[Stmt] = []
            if self._pin_before_inplace(insn, ops[0], a, w):
                pin = Var(key=f"pre:{insn.addr}", name=f"pre_{insn.addr:x}", width=w)
                pre.append(Assign(dst=pin, src=self._simplify(a)))
                a = pin
            res = self._simplify(Binary("*", a, b, w))
            ovf = self._mul_overflow(a, b, res, w, True)
            self.cmp = None
            self.overflow = ovf
            self.carry = ovf
            self.mul_flags = ovf is not None
            pre.extend(self._write_operand(ops[0], res, insn))
            return pre

        if m == "cmpxchg" and len(ops) == 2:
            old_raw = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            rax = self.regs.get("RAX")
            if rax is None:
                rax = self._read_reg("RAX", 64)
            rax_key = self._reg_var("RAX").key
            res: List[Stmt] = []
            pre_rax: Expr = rax
            if self._mentions(rax, {rax_key}):
                saved = Var(key=f"cas_rax:{insn.addr:x}",
                            name=f"cas_rax_{insn.addr:x}", width=64)
                res.append(Assign(dst=saved, src=self._simplify(rax)))
                pre_rax = saved
            tmp = Var("cas:" + hex(insn.addr), "old_" + hex(insn.addr)[2:], width)
            res.append(Assign(dst=tmp, src=self._simplify(old_raw)))
            cmp_acc = self._as_width(self._simplify(pre_rax), width, False)
            cmp_mem = self._as_width(tmp, width, False)
            eq = self._simplify(Binary("==", cmp_acc, cmp_mem, width))
            if width == 64:
                failed = self._simplify(tmp)
            elif width == 32:
                failed = Cast(arg=tmp, width=64, signed=False)
            else:
                mask = (1 << width) - 1
                high = Binary("&", self._simplify(pre_rax),
                              Const((~mask) & 0xFFFFFFFFFFFFFFFF, 64), 64)
                low = Cast(arg=tmp, width=64, signed=False)
                failed = Binary("|", high, low, 64)
            new_rax = Select(cond=eq, a=self._simplify(pre_rax),
                             b=self._simplify(failed), width=64)
            self.regs["RAX"] = self._simplify(new_rax)
            self.cmp = (cmp_acc, cmp_mem)
            self.cmp_width = width
            self.cmp_fp = False
            self.carry = self._simplify(Binary("<", cmp_acc, cmp_mem, width))
            diff = self._simplify(Binary("-", cmp_acc, cmp_mem, width))
            self.overflow = self._simplify(
                self._of_expr(cmp_acc, cmp_mem, diff, width, "sub"))
            res.extend(self._write_operand(
                ops[0], Select(cond=eq, a=src, b=tmp, width=width), insn))
            return res

        if m in ("movsd", "movss") and len(ops) == 2 and self._has_xmm(ops):
            w = 32 if m == "movss" else 64
            return self._write_fp(ops[0], self._fp_operand(ops[1], insn, w), w, insn)

        if m == "movd" and len(ops) == 2:
            is_xmm = (ops[0].kind == "reg" and ops[0].reg.startswith("XMM")) or \
                     (ops[1].kind == "reg" and ops[1].reg.startswith("XMM"))
            if not is_xmm:
                return out
            v = self._read_operand(ops[1], insn)
            if v is None:
                return out
            if ops[0].kind == "reg" and ops[0].reg.startswith("XMM"):
                var = self._xmm_var(ops[0].reg)
                self._note_write(ops[0].reg, 32)
                return self._xmm_write(var, ops[0].reg, v)
            if ops[1].kind == "reg" and ops[1].reg.startswith("XMM"):
                src = self._xmm_var(ops[1].reg)
                value = Call(target="__v_pextrd", args=[src, Const(0, 8)],
                             width=32)
                return self._write_operand(ops[0], value, insn)
            return self._write_operand(ops[0], self._simplify(v), insn)

        if m in ("mov", "movabs", "movups", "movaps", "movapd", "movupd",
                 "movdqu", "lddqu", "movdqa", "movntdqa", "movq", "movss", "movsd"):
            if len(ops) != 2:
                return out
            if self._is_xmm_self_move(insn):
                return out
            if ops[0].kind == "reg" and ops[0].reg.startswith("XMM"):
                var = self._xmm_var(ops[0].reg)
                if m == "movss":
                    xw = 32
                elif m in ("movq", "movsd"):
                    xw = 64
                else:
                    xw = 128
                    if ops[1].kind == "reg" and ops[1].reg.startswith("XMM"):
                        sw = self._xmm_reg_widths.get(canon_reg(ops[1].reg))
                        if sw in (32, 64):
                            xw = sw
                self._note_write(ops[0].reg, xw)
                if (xw == 128 and ops[1].kind == "reg"
                        and ops[1].reg.startswith("XMM")):
                    val = self._vec_operand(ops[1], insn)
                    if val is None:
                        val = self._read_operand(ops[1], insn)
                else:
                    val = self._read_operand(ops[1], insn)
                pair = self._pair_exprs.pop(id(val), None)
                stmts = self._xmm_write(var, ops[0].reg, val)
                if pair is not None:
                    self._pair_var_src[var.key] = pair
                return stmts
            if ops[1].kind == "reg" and ops[1].reg.startswith("XMM"):
                src = self._xmm_var(ops[1].reg)
                if m == "movq":
                    value = Call(target="__v_pextrq", args=[src, Const(0, 8)],
                                 width=64)
                    return self._write_operand(ops[0], value, insn)
                return self._write_operand(ops[0], src, insn)
            return self._write_operand(ops[0], self._read_operand(ops[1], insn), insn)

        if m in ("movzx", "movzbl", "movzwl", "movzbq", "movzwq"):
            src = self._read_operand(ops[1], insn)
            src_w = ops[1].width or width
            if src_w < width:
                src = Cast(arg=src, width=src_w, signed=False)
            return self._write_operand(ops[0], Cast(arg=src, width=width, signed=False), insn)

        if m in ("movsx", "movsxd", "movsbq", "movswq", "movslq"):
            src = self._read_operand(ops[1], insn)
            src_w = ops[1].width or width
            if src_w < width:
                src = Cast(arg=src, width=src_w, signed=True)
            return self._write_operand(ops[0], Cast(arg=src, width=width, signed=True), insn)

        if m == "lea" and len(ops) == 2 and ops[1].kind == "mem":
            addr_expr = self._address_of(ops[1].mem, insn)
            if isinstance(addr_expr, Var):
                addr_expr = AddrOf(target=addr_expr)
            if addr_expr is not None:
                return self._write_operand(ops[0], addr_expr, insn)
            return out

        if m == "xchg" and len(ops) == 2:
            a = self._read_operand(ops[0], insn)
            b = self._read_operand(ops[1], insn)
            swap: List[Stmt] = []
            if ops[0].kind == "mem" and ops[1].kind == "reg":
                snap = self._opaque(insn, "old", width)
                swap.append(Assign(dst=snap, src=a))
                a = snap
            swap.extend(self._write_operand(ops[0], b, insn))
            swap.extend(self._write_operand(ops[1], a, insn))
            return swap

        if m.startswith("set") and len(ops) == 1:
            cond = self._cc_condition(m[3:])
            if cond is None:
                return out
            return self._write_operand(ops[0], cond, insn)

        if m.startswith("cmov") and len(ops) == 2:
            cond = self._cc_condition(m[4:])
            if cond is None:
                return out
            cur = self._read_operand(ops[0], insn)
            src = self._read_operand(ops[1], insn)
            return self._write_operand(
                ops[0], Select(cond=cond, a=src, b=cur, width=width), insn
            )

        if m in ("div", "idiv") and len(ops) == 1:
            w = ops[0].width or width
            signed = (m == "idiv")
            divisor = Cast(arg=self._read_operand(ops[0], insn), width=w, signed=signed)
            rax = self.regs.get("RAX") or self._read_reg("RAX", w)
            if w == 8:
                hi = None
            else:
                hi = self.regs.get("RDX")
                if hi is None:
                    # RDX is an implicit input for DX:AX / EDX:EAX / RDX:RAX.
                    # Reading it through _read_reg also marks the incoming
                    # argument slot as used so the signature keeps a3.
                    hi = self._read_reg("RDX", 64)
                hi = self._simplify(hi)
            form = self.cdq_form
            dividend: Expr
            if w == 8:
                # div/idiv r/m8 divides AX by the byte operand; the upper
                # half of the dividend is AH inside RAX, not RDX.
                dividend = Cast(arg=rax, width=16, signed=bool(signed))
                dw = 16
            elif form is not None and rax == form[0] and self.regs.get("RDX") == form[1]:
                if w == 64 and signed:
                    # cqo only sign-extends rax into rdx: the dividend is a
                    # plain signed 64-bit value, not a real 128-bit operand.
                    dividend = Cast(arg=rax, width=64, signed=True)
                    dw = 64
                else:
                    dividend, dw = form[2], w * 2 if w < 64 else 128
            else:
                # DX:AX / EDX:EAX / RDX:RAX are the only dividend bits the
                # hardware reads.  Truncate both halves to the operand width
                # before combining them, otherwise high bits from the full
                # 64-bit register expressions leak into the quotient.
                rax_w = self._simplify(Cast(
                    arg=rax, width=w, signed=False))
                hi_w = (None if hi is None else self._simplify(Cast(
                    arg=hi, width=w, signed=False)))
                if hi_w is None or (isinstance(hi_w, Const) and hi_w.value == 0):
                    if signed and w < 64:
                        # A zero high half makes the 2w-bit signed dividend
                        # the positive value 0:low_w(rax), not a sign-extended
                        # w-bit operand.
                        dw = w * 2
                        dividend = self._simplify(Cast(
                            arg=rax_w, width=dw, signed=False))
                    else:
                        dividend, dw = rax_w, w
                else:
                    dw = w * 2
                    dividend = Binary(
                        "|",
                        Binary("<<", self._widen(hi_w, dw, False),
                               Const(w, 64), dw),
                        self._widen(rax_w, dw, False),
                        dw,
                    )
            partial_write = w < 32
            keys = {self._reg_var(r).key for r in ("RAX", "RDX")
                    if r in self.materialize or partial_write}
            if self._mentions(dividend, keys):
                pinned = Var(key=f"tmp:dividend:{insn.addr}",
                             name=f"dividend_{insn.addr:x}", width=dw)
                out.append(Assign(dst=pinned, src=self._simplify(dividend)))
                dividend = pinned
            if self._mentions(divisor, keys):
                pinned_d = Var(key=f"tmp:divisor:{insn.addr}",
                               name=f"divisor_{insn.addr:x}", width=dw)
                out.append(Assign(dst=pinned_d, src=self._simplify(divisor)))
                divisor = pinned_d
            if signed:
                dividend = Cast(arg=dividend, width=dw, signed=True)
                divisor = Cast(arg=divisor, width=dw, signed=True)
            quot = self._simplify(Binary("/", dividend, divisor, dw))
            rem = self._simplify(Binary("%", dividend, divisor, dw))
            if dw > w:
                # 32-bit div/idiv writes EAX/EDX, which zero-extend the upper
                # halves of RAX/RDX.  Keep the bit pattern 32-bit for signed
                # divisions too; otherwise a negative remainder sign-extends
                # and its OR with a shifted quotient clears the quotient bits.
                zext = (w == 32)
                quot = Cast(arg=quot, width=w, signed=(False if zext else signed))
                rem = Cast(arg=rem, width=w, signed=(False if zext else signed))
            if w == 8:
                # div/idiv r/m8 leaves AL=quotient, AH=remainder in AX and
                # does not write RDX.  Only AX is written: the upper half of
                # RAX keeps its previous value.
                q8 = Cast(arg=quot, width=8, signed=False)
                r8 = Cast(arg=rem, width=8, signed=False)
                q16 = Cast(arg=q8, width=16, signed=False)
                r16 = Cast(arg=r8, width=16, signed=False)
                packed = Binary("|", q16,
                                Binary("<<", r16, Const(8, 16), 16), 16)
                out.extend(self._store_partial(
                    "RAX", self._simplify(packed), 16))
                return out
            if w == 16:
                # div/idiv r/m16 writes only AX and DX; bits 16-63 of RAX
                # and RDX are preserved.
                out.extend(self._store_partial("RAX", quot, 16))
                out.extend(self._store_partial("RDX", rem, 16))
                return out
            out.extend(self._store_reg_value("RAX", quot))
            out.extend(self._store_reg_value("RDX", rem))
            return out

        if m in ("cdq", "cqo", "cdqe", "cwde") and not ops:
            rax = self.regs.get("RAX") or self._read_reg("RAX", 64)
            if m == "cwde":
                out.extend(self._store_reg_value(
                    "RAX", Cast(arg=Cast(arg=rax, width=16, signed=True),
                                width=32, signed=True)))
            elif m == "cdqe":
                out.extend(self._store_reg_value(
                    "RAX", Cast(arg=Cast(arg=rax, width=32, signed=True),
                                width=64, signed=True)))
            elif m == "cdq":
                wide = Cast(arg=Cast(arg=rax, width=32, signed=True), width=64, signed=True)
                hi = Binary(">>", wide, Const(32, 64), 64)
                out.extend(self._store_reg_value("RAX", wide))
                out.extend(self._store_reg_value("RDX", hi))
                self.cdq_form = (wide, hi, wide)
            else:
                hi = Binary(">>", Cast(arg=rax, width=64, signed=True), Const(63, 64), 64)
                out.extend(self._store_reg_value("RDX", hi))
                dividend = Binary("|", Binary("<<", Cast(arg=hi, width=128, signed=True),
                                              Const(64, 128), 128),
                                  Cast(arg=rax, width=128, signed=True), 128)
                self.cdq_form = (rax, hi, dividend)
            return out

        if m in ("cvtsi2sd", "cvtsi2ss") and len(ops) == 2:
            w = 32 if m.endswith("ss") else 64
            src = self._read_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            sw = ops[1].width or 32
            if sw not in (8, 16, 32, 64):
                sw = 32
            src = Cast(arg=src, width=sw, signed=True)
            return self._write_fp(ops[0], Cast(arg=self._simplify(src), width=w, fp=True),
                                  w, insn)

        if m in ("cvtsd2si", "cvtss2si") and len(ops) == 2:
            sw = 64 if m == "cvtsd2si" else 32
            src = self._fp_operand(ops[1], insn, sw)
            dw = ops[0].width or 32
            if sw == 32:
                src = Cast(arg=src, width=64, fp=True)
            helper = "br_rnd_i64" if dw == 64 else "br_rnd_i32"
            val = Call(target=helper, args=[self._simplify(src)], width=dw)
            return self._write_operand(
                ops[0], Cast(arg=val, width=dw, signed=True), insn)

        if m in ("cvttsd2si", "cvttss2si") and len(ops) == 2:
            sw = 64 if m == "cvttsd2si" else 32
            src = self._fp_operand(ops[1], insn, sw)
            dw = ops[0].width or 32
            if sw == 32:
                src = Cast(arg=src, width=64, fp=True)
            helper = "br_trunc_i64" if dw == 64 else "br_trunc_i32"
            val = Call(target=helper, args=[self._simplify(src)], width=dw)
            return self._write_operand(
                ops[0], Cast(arg=val, width=dw, signed=True), insn)

        if m in ("cvtsd2ss", "cvtss2sd") and len(ops) == 2:
            sw = 64 if m == "cvtsd2ss" else 32
            dw = 32 if m == "cvtsd2ss" else 64
            src = self._fp_operand(ops[1], insn, sw)
            return self._write_fp(ops[0], Cast(arg=src, width=dw, fp=True), dw, insn)

        if m in ("sqrtsd", "sqrtss") and len(ops) == 2:
            w = 32 if m == "sqrtss" else 64
            src = self._fp_operand(ops[1], insn, w)
            helper = "br_sqrtf" if w == 32 else "br_sqrt"
            return self._write_fp(ops[0], Call(target=helper, args=[src], width=w), w, insn)

        if m in ("rsqrtss", "rcpss") and len(ops) == 2:
            src = self._fp_operand(ops[1], insn, 32)
            helper = "br_rsqrtf" if m == "rsqrtss" else "br_rcpf"
            return self._write_fp(ops[0], Call(target=helper, args=[src], width=32), 32, insn)

        if m in ("rep", "movs", "stos", "lods", "cmps", "scas", "syscall", "cpuid", "rdtsc"):
            out.extend(self._asm(insn))
            return out

        out.extend(self._asm(insn))
        return out

    def _string_op(self, insn: Insn, m: str) -> List[Stmt]:
        """
        Lift movs/stos/lods, honouring the direction flag.

        rep forms become library calls (memcpy / memset); the single form
        becomes one load or store plus the pointer step. scas/cmps are
        compare loops whose flags feed the following jcc, so they stay as
        comments instead of being guessed.
        """
        bits = STRING_MNEMS[m]
        size = bits // 8
        rep = insn.mnem.startswith(("rep", "repe", "repne"))
        w = 64
        rdi = self.regs.get("RDI") or self._read_reg("RDI", w)
        rsi = self.regs.get("RSI") or self._read_reg("RSI", w)
        rcx = self.regs.get("RCX") or self._read_reg("RCX", w)
        cnt = Binary("*", rcx, Const(size, w), w) if size > 1 else rcx
        step = Const(-size, w) if self.df else Const(size, w)
        out: List[Stmt] = []

        if m.startswith(("scas", "cmps")):
            return self._asm(insn)

        if m.startswith("lods"):
            val = Cast(arg=Load(addr=rsi, width=bits), width=bits, signed=False)
            out.append(Assign(dst=self._reg_var("RAX"), src=val))
            self.regs["RAX"] = val
            self.regs["RSI"] = self._simplify(Binary("+", rsi, step, w))
            return out

        if m.startswith("stos"):
            rax = self.regs.get("RAX") or self._reg_var("RAX")
            val = Cast(arg=rax, width=bits, signed=False) if bits < 64 else rax
            if not rep:
                out.append(Assign(dst=Load(addr=rdi, width=bits), src=val))
                self.regs["RDI"] = self._simplify(Binary("+", rdi, step, w))
                return out
            dst = self._descend(rdi, rcx, size, w) if self.df else rdi
            if self.df:
                out.append(Comment(text="std: fill runs downward"))
            self._imported_raw.add("memset")
            out.append(CallStmt(call=Call(target="memset", args=[dst, val, cnt],
                                          width=w, addr=0, site=insn.addr)))
            self._finish_string(rdi, rsi, cnt, w)
            return out

        if not rep:
            out.append(Assign(dst=Load(addr=rdi, width=bits), src=Load(addr=rsi, width=bits)))
            self.regs["RDI"] = self._simplify(Binary("+", rdi, step, w))
            self.regs["RSI"] = self._simplify(Binary("+", rsi, step, w))
            return out
        dst = self._descend(rdi, rcx, size, w) if self.df else rdi
        src = self._descend(rsi, rcx, size, w) if self.df else rsi
        if self.df:
            out.append(Comment(text="std: copy runs downward"))
        self._imported_raw.add("memcpy")
        out.append(CallStmt(call=Call(target="memcpy", args=[dst, src, cnt],
                                      width=w, addr=0, site=insn.addr)))
        self._finish_string(rdi, rsi, cnt, w)
        return out

    def _descend(self, ptr: Expr, count: Expr, size: int, w: int) -> Expr:
        """Start pointer of a descending rep block: ptr - (count - 1) * size."""
        last = Binary("-", count, Const(1, w), w)
        off = Binary("*", last, Const(size, w), w) if size > 1 else last
        return self._simplify(Binary("-", ptr, off, w))

    def _finish_string(self, rdi: Expr, rsi: Expr, cnt: Expr, w: int) -> None:
        """Apply the pointer and counter updates a string instruction performs."""
        sign = "-" if self.df else "+"
        self.regs["RDI"] = self._simplify(Binary(sign, rdi, cnt, w))
        self.regs["RSI"] = self._simplify(Binary(sign, rsi, cnt, w))
        self.regs["RCX"] = Const(0, w)

    @staticmethod
    def _has_xmm(ops) -> bool:
        """True when any operand is an XMM register."""
        return any(op.kind == "reg" and op.reg.startswith("XMM") for op in ops)

    def _vec_operand(self, op: Operand, insn: Insn) -> Optional[Expr]:
        """Operand as a whole vector: the register bucket, or a wide memory read."""
        if op.kind == "reg" and op.reg.startswith("XMM"):
            expr = self._read_reg(op.reg, 128)
            canon = canon_reg(op.reg)
            is_fp_param = (isinstance(expr, Var) and expr.is_param
                           and (expr.key.startswith("argf:")
                                or self.xmm_params.get(canon) is expr))
            if is_fp_param and getattr(expr, "width", 0) == 128:
                return Call(target="br_v16_to_bits", args=[expr], width=128)
            if self._expr_is_fp(expr) or is_fp_param:
                width = getattr(expr, "width", 64)
                if width not in (32, 64):
                    width = self._fp_known.get(canon, 64)
                if width not in (32, 64):
                    width = 64
                helper = "br_f32_to_bits" if width == 32 else "br_f64_to_bits"
                return Call(target=helper, args=[expr], width=width)
            return expr
        if op.kind == "mem":
            target = self._address_of(op.mem, insn)
            if target is None:
                return None
            width = op.width or 128
            if isinstance(target, Global) and width == 128:
                raw = self._read_only_bytes(target.addr, 16)
                if raw is not None:
                    return Const(int.from_bytes(raw, "little"), 128)
            return Load(addr=self._fp_addr(target), width=width)
        return None

    @staticmethod
    def _pcmp_flags_var(cmp) -> Optional[Var]:
        if (cmp is not None and isinstance(cmp[0], Var)
                and cmp[0].key.startswith("pcmpflags:")):
            return cmp[0]
        return None

    def _pcmp_flag_bit(self, var: Var, mask: int) -> Expr:
        return self._simplify(Binary(
            "!=", Binary("&", var, Const(mask, 64), 64),
            Const(0, 64), 64))

    def _new_pcmp_flag_var(self) -> Var:
        self._tmp_seq += 1
        return Var(key=f"pcmpflags:{self._tmp_seq}",
                   name=f"pf{self._tmp_seq}", width=64)

    def _set_pcmp_flags(self, var: Var) -> None:
        self.cmp = (var, Const(0, 64))
        self.cmp_width = 64
        self.cmp_fp = False
        self._cmp_kind = "other"
        self.carry = self._pcmp_flag_bit(var, 1)
        self.overflow = self._pcmp_flag_bit(var, 8)

    def _pcmp_flag_condition(self, var: Var, cc: str) -> Optional[Expr]:
        cc = cc.lower()
        if cc.startswith("j"):
            cc = cc[1:]
        cf = self._pcmp_flag_bit(var, 1)
        zf = self._pcmp_flag_bit(var, 2)
        sf = self._pcmp_flag_bit(var, 4)
        of = self._pcmp_flag_bit(var, 8)

        def neg(e: Expr) -> Expr:
            return self._simplify(Unary("!", e, 64))

        def land(a: Expr, b: Expr) -> Expr:
            return self._simplify(Binary("&&", a, b, 64))

        def lor(a: Expr, b: Expr) -> Expr:
            return self._simplify(Binary("||", a, b, 64))

        if cc == "o":
            return of
        if cc == "no":
            return neg(of)
        if cc in ("b", "c", "nae"):
            return cf
        if cc in ("ae", "nb", "nc"):
            return neg(cf)
        if cc in ("e", "z"):
            return zf
        if cc in ("ne", "nz"):
            return neg(zf)
        if cc in ("be", "na"):
            return lor(cf, zf)
        if cc in ("a", "nbe"):
            return land(neg(cf), neg(zf))
        if cc == "s":
            return sf
        if cc == "ns":
            return neg(sf)
        if cc in ("p", "pe"):
            return Const(0, 64)
        if cc in ("np", "po"):
            return Const(1, 64)
        xor_so = lor(land(sf, neg(of)), land(neg(sf), of))
        if cc in ("l", "nge"):
            return xor_so
        if cc in ("ge", "nl"):
            return neg(xor_so)
        if cc in ("le", "ng"):
            return lor(zf, xor_so)
        if cc in ("g", "nle"):
            return land(neg(zf), neg(xor_so))
        return None

    def _pcmp_string_compare(self, insn: Insn, m: str, ops) -> List[Stmt]:
        if (len(ops) != 3 or ops[0].kind != "reg"
                or not ops[0].reg.startswith("XMM")
                or ops[2].kind != "imm"):
            return self._asm(insn)
        a = self._vec_operand(ops[0], insn)
        b = self._vec_operand(ops[1], insn)
        if a is None or b is None:
            return self._asm(insn)
        explicit = m in ("pcmpestri", "pcmpestrm")
        args: List[Expr] = [a, b]
        if explicit:
            la = Cast(arg=self._read_reg("RAX", 32), width=32, signed=False)
            lb = Cast(arg=self._read_reg("RDX", 32), width=32, signed=False)
            args.extend([la, lb])
        args.append(Const(ops[2].imm & 255, 8))
        flag_var = self._new_pcmp_flag_var()
        if m in ("pcmpistrm", "pcmpestrm"):
            flags_name = ("br_pcmpestrm_flags" if explicit
                          else "br_pcmpistrm_flags")
            mask_name = ("br_pcmpestrm_mask" if explicit
                         else "br_pcmpistrm_mask")
            stmts: List[Stmt] = [Assign(
                dst=flag_var,
                src=Call(target=flags_name, args=list(args), width=64,
                         addr=insn.addr, site=0))]
            mask_expr = Call(target=mask_name, args=list(args), width=128,
                             addr=insn.addr, site=0)
            dstvar = self._xmm_var("XMM0")
            self._note_write("XMM0", 128)
            stmts.extend(self._xmm_write(dstvar, "XMM0", mask_expr))
        else:
            meta_name = ("br_pcmpestri_meta" if explicit
                         else "br_pcmpistri_meta")
            meta_var = self._new_temp_var(64)
            stmts = [Assign(
                dst=meta_var,
                src=Call(target=meta_name, args=list(args), width=64,
                         addr=insn.addr, site=0))]
            flag_expr = Binary(
                "&", Binary(">>", meta_var, Const(32, 64), 64),
                Const(15, 64), 64)
            stmts.append(Assign(dst=flag_var, src=self._simplify(flag_expr)))
            idx_expr = Cast(arg=meta_var, width=32, signed=False)
            ecx_op = Operand(kind="reg", reg="RCX", width=32)
            stmts.extend(self._write_operand(ecx_op, idx_expr, insn))
        self._set_pcmp_flags(flag_var)
        return stmts

    def _packed(self, insn: Insn, m: str, ops) -> List[Stmt]:
        """
        Lane-wise SSE lifts to dst = __v_<insn>(dst[, src][, imm]).

        The helper keeps the instruction's own operand order and exact lane
        semantics (see the README table), which is the only honest way to expose
        a 128-bit lane operation through a model that has no lane types.
        """
        dst_reg = ops[0]
        if m in ("pextrb", "pextrw", "pextrd", "pextrq", "extractps") \
                and len(ops) == 3:
            if ops[1].kind != "reg" or not ops[1].reg.startswith("XMM") \
                    or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            lane = {"pextrb": 8, "pextrw": 16, "pextrd": 32, "pextrq": 64,
                    "extractps": 32}[m]
            target_name = "__v_pextrd" if m == "extractps" else "__v_" + m
            value = Call(target=target_name, args=[src, Const(ops[2].imm, 8)],
                         width=lane)
            return self._write_operand(ops[0], value, insn)
        if dst_reg.kind != "reg" or not dst_reg.reg.startswith("XMM"):
            if m in ("movlps", "movlpd", "movhps", "movhpd") \
                    and dst_reg.kind == "mem" and len(ops) == 2:
                target = self._address_of(dst_reg.mem, insn)
                src = self._vec_operand(ops[1], insn)
                if target is not None and src is not None:
                    if m in ("movhps", "movhpd"):
                        src = Binary(">>", Cast(arg=src, width=128,
                                                signed=False),
                                     Const(64, 128), 128)
                    return [Assign(dst=Load(addr=self._fp_addr(target), width=64),
                                   src=self._simplify(src))]
            return self._asm(insn)

        dst = self._xmm_var(dst_reg.reg)
        prev_w = self._xmm_reg_widths.get(canon_reg(dst_reg.reg))
        write_w = 128
        if (m in ("andps", "andpd", "orps", "orpd", "xorps", "xorpd",
                  "andnps", "andnpd") or m in self.SSE_COMPARE_SCALAR) \
                and prev_w in (32, 64):
            write_w = prev_w
        self._note_write(dst_reg.reg, write_w)
        if m in self.PACKED_INSERT:
            if len(ops) != 3 or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._read_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            iw = {"pinsrb": 8, "pinsrw": 16,
                  "pinsrd": 32, "pinsrq": 64}[m]
            value = Call(target="__v_" + m,
                         args=[dst, Cast(arg=src, width=iw, signed=False),
                               Const(ops[2].imm, 8)], width=128)
            return self._xmm_write(dst, dst_reg.reg, value)
        if m in self.PACKED_SHIFT:
            if len(ops) != 2:
                return self._asm(insn)
            if ops[1].kind == "imm":
                count: Expr = Const(ops[1].imm, 8)
            elif m in ("psrldq", "pslldq"):
                return self._asm(insn)
            else:
                raw = self._vec_operand(ops[1], insn)
                if raw is None:
                    return self._asm(insn)
                count = Cast(arg=raw, width=64, signed=False)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m,
                                        args=[dst, count], width=128))
        if m in self.PACKED_UNARY_IMM:
            if len(ops) != 3 or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m,
                                        args=[src, Const(ops[2].imm, 8)],
                                        width=128))
        if m in self.PACKED_UNARY:
            if len(ops) != 2:
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m, args=[src], width=128))
        if m in self.PACKED_IMM_BIN:
            if len(ops) != 3 or ops[2].kind != "imm":
                return self._asm(insn)
            src = self._vec_operand(ops[1], insn)
            if src is None:
                return self._asm(insn)
            return self._xmm_write(dst, dst_reg.reg,
                                   Call(target="__v_" + m,
                                        args=[dst, src, Const(ops[2].imm, 8)],
                                        width=128))
        if len(ops) != 2:
            return self._asm(insn)
        if m in ("movhps", "movhpd") and ops[1].kind == "mem":
            scalar = self._read_operand(ops[1], insn)
            if scalar is None:
                return self._asm(insn)
            high = Binary("<<", Cast(arg=scalar, width=128, signed=False),
                          Const(64, 128), 128)
            return self._xmm_write(
                dst, dst_reg.reg,
                Call(target="__v_" + m, args=[dst, self._simplify(high)],
                     width=128))
        src = self._vec_operand(ops[1], insn)
        if src is None:
            return self._asm(insn)
        return self._xmm_write(dst, dst_reg.reg,
                               Call(target="__v_" + m, args=[dst, src], width=128))

    def _lift_passes(self, cfg: CFG) -> Dict[int, LiftedBlock]:
        """
        Lift the blocks, repeating the walk while a merge reads a stale slot.

        A merge can only be trusted with named slots when every predecessor
        actually wrote them. That is not known before the walk reaches the
        predecessor, and a predecessor may itself be a merge whose entry was
        unknown, so the walk runs again with the offending merges demoted to
        "unknown stack". Three rounds is enough for the shapes real code has.
        """
        lifted: Dict[int, LiftedBlock] = {}
        self._x87_bad = set()
        for _ in range(3):
            lifted = self._pass(cfg)
            if not self.x87_enabled:
                break
            failed = self._x87_failed_pins
            by_id = {blk.id: blk for blk in cfg.blocks.values()}
            bad = {bid for bid in self._x87_pin_depth
                   if any(p in failed for p in by_id[bid].pred)}
            if not bad - self._x87_bad:
                break
            self._x87_bad |= bad
        return lifted

    def _raw_call_target_ld(self, blk: Block, idx: int) -> bool:
        """Resolve a simple indirect call in a block before lifting state exists."""
        insn = blk.insns[idx]
        ops = insn.ops
        if not ops:
            return False
        op = ops[0]
        target: Optional[int] = None
        if op.kind == "imm":
            target = self._probe_local_target(op.imm)
        elif op.kind == "mem":
            slot = self._mem_absolute(op.mem, insn)
            if slot is not None:
                add = self.image.reloc_addends.get(slot)
                if add is not None and self.image.is_executable(add):
                    target = self._probe_local_target(add)
        elif op.kind == "reg":
            reg = canon_reg(op.reg)
            for prev in reversed(blk.insns[:idx]):
                m = (prev.mnem or "").lower()
                pops = prev.ops
                if not pops or pops[0].kind != "reg":
                    continue
                dst = canon_reg(pops[0].reg)
                if dst != reg and dst not in op.reg:
                    continue
                if m == "mov" and len(pops) == 2 and pops[1].kind == "mem":
                    slot = self._mem_absolute(pops[1].mem, prev)
                    if slot is not None:
                        add = self.image.reloc_addends.get(slot)
                        if add is not None and self.image.is_executable(add):
                            target = self._probe_local_target(add)
                    break
                if m == "lea" and len(pops) == 2 and pops[1].kind == "mem":
                    slot = self._mem_absolute(pops[1].mem, prev)
                    if slot is not None:
                        add = self.image.reloc_addends.get(slot)
                        if add is not None and self.image.is_executable(add):
                            target = self._probe_local_target(add)
                    break
                if dst == reg:
                    break
        return bool(target is not None and self._probe_target_ret_ld(target))

    def _x87_delta(self, blk: Block) -> int:
        """Net change in x87 stack depth caused by one block."""
        delta = 0
        for index, insn in enumerate(blk.insns):
            m = self._mnem(insn)
            if m in X87_PUSH_MNEMS:
                delta += 1
            elif m in X87_POP_MNEMS:
                delta -= 1
            elif m == "call":
                ret_x87 = 0
                ops = insn.ops
                if ops and ops[0].kind == "imm":
                    tgt = self._probe_local_target(ops[0].imm)
                    tname = self.image.name_at(tgt) if tgt is not None else ""
                    if tname in LDC_RET_HELPERS:
                        ret_x87 = 2
                    elif tgt is not None and self._probe_target_ret_ldc(tgt):
                        ret_x87 = 2
                    elif self._external_ld_returns(ops[0].imm):
                        ret_x87 = 1
                    elif tgt is not None and self._probe_target_ret_ld(tgt):
                        ret_x87 = 1
                if not ret_x87 and self._call_returns_x87_at(insn.end):
                    ret_x87 = 1
                if not ret_x87 and self._raw_call_target_ld(blk, index):
                    ret_x87 = 1
                delta += ret_x87
        return delta

    def _x87_plan(self, cfg: CFG) -> None:
        """
        Depth of the x87 stack at every block entry, and which merges get slots.

        The depth is a forward data flow with a conflict rule: two paths that
        arrive with different depths make the entry unknown, and unknown spreads
        to everything it feeds, so a block is only ever trusted when every path
        to it agrees.
        """
        self._x87_pin_depth: Dict[int, int] = {}
        self._x87_entry_depth: Dict[int, int] = {}
        if not self.x87_enabled:
            return
        by_id = {blk.id: blk for blk in cfg.blocks.values()}
        delta = {bid: self._x87_delta(blk) for bid, blk in by_id.items()}
        if cfg.entry_block is None or cfg.entry_block not in by_id:
            return
        depth: Dict[int, int] = {by_id[cfg.entry_block].id: 0}
        bad: set = set()
        for _ in range(8):
            changed = False
            for va in cfg.order:
                bid = cfg.blocks[va].id
                if bid in bad or bid not in depth:
                    continue
                out = depth[bid] + delta[bid]
                if out < 0 or out > 8:
                    depth.pop(bid, None)
                    bad.add(bid)
                    changed = True
                    continue
                for succ in by_id[bid].succ:
                    if succ in bad or succ not in by_id:
                        continue
                    if succ not in depth:
                        depth[succ] = out
                        changed = True
                    elif depth[succ] != out:
                        depth.pop(succ, None)
                        bad.add(succ)
                        changed = True
            if not changed:
                break
        self._x87_entry_depth = dict(depth)
        pos = {cfg.blocks[va].id: i for i, va in enumerate(cfg.order)}
        for bid, d in depth.items():
            if not (0 < d <= 8) or bid in self._x87_bad:
                continue
            preds = by_id[bid].pred
            if len(preds) > 1:
                self._x87_pin_depth[bid] = d
            elif len(preds) == 1 and pos.get(preds[0], -1) > pos[bid]:
                self._x87_pin_depth[bid] = d

    @staticmethod
    def _replace_subexpr(e: Optional[Expr], target: Expr,
                         repl: Expr) -> Optional[Expr]:
        """Replace every subtree structurally equal to target with repl."""
        if e is None:
            return None
        if e == target:
            return repl
        if isinstance(e, Unary):
            return replace(e, arg=Lifter._replace_subexpr(e.arg, target, repl))
        if isinstance(e, Cast):
            return replace(e, arg=Lifter._replace_subexpr(e.arg, target, repl))
        if isinstance(e, AddrOf):
            return replace(e, target=Lifter._replace_subexpr(
                e.target, target, repl))
        if isinstance(e, Select):
            return replace(
                e,
                cond=Lifter._replace_subexpr(e.cond, target, repl),
                a=Lifter._replace_subexpr(e.a, target, repl),
                b=Lifter._replace_subexpr(e.b, target, repl))
        if isinstance(e, Binary):
            return replace(
                e,
                left=Lifter._replace_subexpr(e.left, target, repl),
                right=Lifter._replace_subexpr(e.right, target, repl))
        if isinstance(e, Load):
            return replace(e, addr=Lifter._replace_subexpr(
                e.addr, target, repl))
        if isinstance(e, Call):
            return replace(
                e,
                args=[Lifter._replace_subexpr(a, target, repl)
                      for a in e.args],
                refs=[Lifter._replace_subexpr(r, target, repl)
                      for r in e.refs],
                target_expr=Lifter._replace_subexpr(
                    e.target_expr, target, repl))
        return e

    def _emit_x87_slot_writes(self, stmts: List[Stmt],
                              pairs: List[Tuple[Var, Expr]]) -> None:
        """Assign several x87 slots without clobbering a value still needed.

        The symbolic stack can hold expressions that name st0 while st1 is
        being written (and vice versa). Assigning in index order would read the
        freshly overwritten slot; snapshot every dependent value first.
        """
        if not pairs:
            return
        dest_keys = {var.key for var, _ in pairs}
        staged: List[Tuple[Var, Expr]] = []
        for var, value in pairs:
            src = self._simplify(value)
            if self._mentions(src, dest_keys):
                tmp = self._new_temp_var(
                    getattr(src, "width", 0) or X87_WIDTH)
                stmts.append(Assign(dst=tmp, src=src))
                src = tmp
            staged.append((var, src))
        for var, src in staged:
            stmts.append(Assign(dst=var, src=src))

    def _x87_pin_exit(self, lb: LiftedBlock, blk: Block) -> None:
        """Write the named slots a merge reads, just before the jump to it."""
        if not self.x87_enabled or not self._x87_pin_depth:
            return
        need = 0
        for succ in blk.succ:
            depth = self._x87_pin_depth.get(succ)
            if depth is not None and depth > need:
                need = depth
        if not need:
            return
        for succ in blk.succ:
            depth = self._x87_pin_depth.get(succ)
            if depth is not None and depth > 0:
                vals = list(self._x87_comp[:depth])
                vals += [False] * (depth - len(vals))
                self._x87_pin_deliveries.setdefault(succ, []).append(vals)
        pairs: List[Tuple[Var, Expr]] = []
        subs: List[Tuple[Var, Expr]] = []
        for i in range(need):
            var = self._st_var(i)
            value = self.x87[i] if i < len(self.x87) else None
            if value is None:
                self._x87_failed_pins.add(blk.id)
                return
            if isinstance(value, Var) and value.key == var.key:
                continue
            pairs.append((var, value))
            subs.append((var, self._simplify(value)))
        self._emit_x87_slot_writes(lb.stmts, pairs)
        if lb.cond is not None:
            cond = lb.cond
            for var, src in subs:
                cond = self._replace_subexpr(cond, src, var)
            lb.cond = cond
        written = {var.key: var for var, _src in pairs}
        for i in range(need):
            var = self._st_var(i)
            if var.key in written:
                self.x87[i] = var

    def _x87_pin(self, lb: LiftedBlock) -> None:
        """
        Give every live x87 slot a name at the start of a block.

        A value pushed in one block is read by faddp in the next, so the stack
        has to survive a block boundary. Naming the slots at the entry makes
        that explicit in the output, and stops an expression from pointing at a
        stack variable that a later block overwrites.
        """
        if not self.x87_enabled or not self.x87:
            return
        pinned: List[Optional[Expr]] = []
        pairs: List[Tuple[Var, Expr]] = []
        for i, e in enumerate(self.x87):
            if e is None:
                pinned.append(None)
                continue
            var = self._st_var(i)
            if isinstance(e, Var) and e.key == var.key:
                pinned.append(e)
                continue
            pairs.append((var, e))
            pinned.append(var)
        self._emit_x87_slot_writes(lb.stmts, pairs)
        self.x87 = pinned

    @staticmethod
    def _st_var(i: int) -> Var:
        """The named slot that holds ST(i) across a block boundary."""
        return Var(key=f"x87:{i}", name=f"st{i}", width=X87_WIDTH)

    @staticmethod
    def _st_index(op: Operand) -> Optional[int]:
        """Register number of an st(i) operand, or None for anything else."""
        if op.kind != "reg" or not op.reg:
            return None
        name = op.reg.strip().upper()
        if not (name.startswith("ST(") and name.endswith(")")):
            return None
        try:
            return int(name[3:-1])
        except ValueError:
            return None

    def _x87_top(self, i: int = 0) -> Optional[Expr]:
        """Value of ST(i), or None when it is not known to be live."""
        if i < 0 or i >= len(self.x87):
            return None
        return self.x87[i]

    def _x87_push(self, value: Optional[Expr], computed: bool = False) -> None:
        """Push a value, giving up on the whole function when the stack overflows."""
        if value is None:
            self.x87_ok = False
            return
        if len(self.x87) >= 8:
            self.x87_ok = False
            self.x87 = [None] * 8
            self._x87_comp = [False] * 8
            return
        self.x87.insert(0, value)
        self._x87_comp.insert(0, computed)
        self._x87_write_at = self._cur_addr

    def _x87_pop(self) -> Optional[Expr]:
        """Pop the top of the stack, giving up when it is empty."""
        if not self.x87:
            self.x87_ok = False
            return None
        self._x87_write_at = self._cur_addr
        if self._x87_comp:
            self._x87_comp.pop(0)
        return self.x87.pop(0)

    def _x87_mem(self, op: Operand, insn: Insn, fp: bool) -> Optional[Expr]:
        """Memory operand of an x87 instruction, as a load of the right width."""
        if op.kind != "mem" or op.mem is None:
            return None
        width = op.width or 0
        if fp:
            if width not in (32, 64, X87_WIDTH):
                return None
            target = self._address_of(op.mem, insn, fp_width=width)
        else:
            if width not in (16, 32, 64):
                return None
            target = self._address_of(op.mem, insn)
        if target is None:
            return None
        if isinstance(target, Global):
            if fp:
                call = self._fp_const_call(target.addr, width)
                if call is not None:
                    return call
            else:
                value = self._read_only_scalar(target.addr, width)
                if value is not None:
                    return value
        return Load(addr=self._fp_addr(target), width=width, fp=fp)

    def _handle_x87(self, insn: Insn) -> Optional[List[Stmt]]:
        """Lift one x87 instruction, or return None so it prints as unmodeled."""
        m = insn.mnem
        if not self.x87_ok:
            return None
        if m not in X87_CMP and m not in X87_CMP_SW:
            self.x87_sw = None
        if m in ("fld", "fild"):
            return self._x87_load(insn)
        if m in ("fst", "fstp", "fist", "fistp", "fisttp"):
            return self._x87_store(insn)
        if m == "fxch":
            return self._x87_fxch(insn)
        if m in X87_ARITH:
            return self._x87_arith(insn)
        if m in X87_CMP or m in X87_CMP_SW:
            return self._x87_compare(insn)
        if m in X87_FCMOV_CC:
            return self._x87_fcmov(insn)
        return self._x87_simple(insn)

    def _sahf_follows(self, blk: Block, idx: int) -> bool:
        """
        Is this fcom/fcomp immediately read back by fnstsw %ax; sahf?

        The status word is the only way to see an x87 comparison that did not
        use fcomi, and sahf is what moves C0/C2/C3 into CF/PF/ZF. The two
        instructions have to be the next two in the block: anything between
        them would mean the status word is being consumed some other way, and
        the flags this lifter would set no longer describe what the code tests.
        """
        if idx + 2 >= len(blk.insns):
            return False
        store, load = blk.insns[idx + 1], blk.insns[idx + 2]
        if self._mnem(store) not in ("fnstsw", "fstsw"):
            return False
        if not store.ops or store.ops[0].kind != "reg":
            return False
        if canon_reg(store.ops[0].reg) != "RAX":
            return False
        return self._mnem(load) == "sahf"

    def _x87_load(self, insn: Insn) -> Optional[List[Stmt]]:
        """fld and fild: push a value, widening it to 80-bit on the way."""
        m = insn.mnem
        if not insn.ops:
            return None
        op = insn.ops[0]
        idx = self._st_index(op)
        if idx is not None:
            value = self._x87_top(idx)
            if value is None:
                return None
            comp = bool(idx < len(self._x87_comp) and self._x87_comp[idx])
            self._x87_push(value, comp)
            return []
        value = self._x87_mem(op, insn, fp=(m == "fld"))
        if value is None:
            return None
        if m == "fild":
            signed = Cast(arg=value, width=value.width, signed=True)
            value = Cast(arg=signed, width=X87_WIDTH, fp=True)
        elif value.width != X87_WIDTH:
            value = Cast(arg=value, width=X87_WIDTH, fp=True)
        self._x87_push(self._simplify(value))
        return []

    def _x87_store(self, insn: Insn) -> Optional[List[Stmt]]:
        """fst/fstp/fist/fistp: write the top of the stack somewhere."""
        m = insn.mnem
        if not insn.ops:
            return None
        op = insn.ops[0]
        value = self._x87_top(0)
        pop = m.endswith("p")
        idx = self._st_index(op)
        if value is None:
            if idx is not None and pop:
                if self.x87:
                    self._x87_pop()
                return []
            return None
        if idx is not None:
            if idx >= len(self.x87):
                return None
            self.x87[idx] = value
            if idx < len(self._x87_comp):
                self._x87_comp[idx] = bool(
                    self._x87_comp[0] if self._x87_comp else False)
            if pop:
                self._x87_pop()
            return []
        out: List[Stmt]
        if m in ("fist", "fistp", "fisttp"):
            target = self._x87_mem(op, insn, fp=False)
            if target is None:
                return None
            call = Call(target=f"br_x87_fistp_{target.width}", args=[value],
                        width=target.width)
            out = [Assign(dst=target, src=call)]
        else:
            target = self._x87_mem(op, insn, fp=True)
            if target is None:
                return None
            src = value if target.width == X87_WIDTH else Cast(
                arg=value, width=target.width, fp=True)
            out = [Assign(dst=target, src=self._simplify(src))]
            if target.width == X87_WIDTH and isinstance(target, Load) \
                    and isinstance(target.addr, AddrOf) \
                    and isinstance(target.addr.target, Var) \
                    and target.addr.target.key.startswith("stk:"):
                try:
                    off = int(target.addr.target.key.split(":", 1)[1])
                except ValueError:
                    off = None
                if off is not None and off in self._push_slots:
                    self._push_slots[off] = self._simplify(Call(
                        target="br_f80_lo", args=[value], width=64))
                    if off + 8 in self._push_slots:
                        self._push_slots[off + 8] = self._simplify(Call(
                            target="br_f80_hi", args=[value], width=64))
        if pop:
            self._x87_pop()
        pre: List[Stmt] = self._snapshot_indirect_store(target, value)
        slot = self._stack_var_of_load(target)
        if slot is not None:
            pre = pre + self._snapshot_stack_slot(slot)
        if self._frame_array_size:
            pre = pre + self._snapshot_frame_reads()
        else:
            pre = pre + self._snapshot_memory_reads()
        return pre + out

    def _x87_fxch(self, insn: Insn) -> Optional[List[Stmt]]:
        """fxch: swap the top with ST(i). The stack is symbolic, so nothing prints."""
        if not insn.ops:
            return None
        idx = self._st_index(insn.ops[-1])
        if idx is None:
            return None
        if idx == 0:
            return []
        if idx >= len(self.x87):
            return None
        top, other = self.x87[0], self.x87[idx]
        if top is None or other is None:
            return None
        self.x87[0], self.x87[idx] = other, top
        if idx < len(self._x87_comp) and self._x87_comp:
            self._x87_comp[0], self._x87_comp[idx] = (
                self._x87_comp[idx], self._x87_comp[0])
        self._x87_write_at = self._cur_addr
        return []

    def _x87_arith(self, insn: Insn) -> Optional[List[Stmt]]:
        """Add, subtract, multiply and divide, including the reversed and popping forms."""
        op, reverse, pop = X87_ARITH[insn.mnem]
        int_mem = insn.mnem.startswith("fi")
        mem = [o for o in insn.ops if o.kind == "mem"]
        if mem:
            rhs = self._x87_mem(mem[0], insn, fp=not int_mem)
            top = self._x87_top(0)
            if rhs is None or top is None:
                return None
            if int_mem:
                signed = Cast(arg=rhs, width=rhs.width, signed=True)
                rhs = Cast(arg=signed, width=X87_WIDTH, fp=True)
            elif rhs.width != X87_WIDTH:
                rhs = Cast(arg=rhs, width=X87_WIDTH, fp=True)
            left, right = (rhs, top) if reverse else (top, rhs)
            self.x87[0] = self._simplify(Binary(op, left, right, X87_WIDTH))
            if self._x87_comp:
                self._x87_comp[0] = True
            self._x87_write_at = self._cur_addr
            return []
        regs = [i for i in (self._st_index(o) for o in insn.ops) if i is not None]
        if not regs:
            if not pop:
                return None
            dst_i, src_i = 1, 0
        elif len(regs) == 1:
            dst_i, src_i = (regs[0], 0) if pop else (0, regs[0])
        else:
            dst_i, src_i = regs[0], regs[1]
        if pop and dst_i == 0:
            return None
        dst = self._x87_top(dst_i)
        src = self._x87_top(src_i)
        if dst is None or src is None:
            return None
        left, right = (src, dst) if reverse else (dst, src)
        self.x87[dst_i] = self._simplify(Binary(op, left, right, X87_WIDTH))
        if dst_i < len(self._x87_comp):
            self._x87_comp[dst_i] = True
        self._x87_write_at = self._cur_addr
        if pop:
            self._x87_pop()
        return []

    def _x87_fcmov(self, insn: Insn) -> Optional[List[Stmt]]:
        """fcmovcc st(0), st(i): conditionally copy ST(i) over ST(0).

        The condition reads the integer flags left by a previous fcomi/
        fucomi (or an integer compare, which is already in the same state).
        If no flag-setting instruction is pending the destination would be
        guessed, so the instruction stays unmodeled instead.
        """
        if len(insn.ops) < 2:
            return None
        dst_i = self._st_index(insn.ops[0])
        src_i = self._st_index(insn.ops[1])
        if dst_i != 0 or src_i is None:
            return None
        if src_i == 0:
            return []
        top = self._x87_top(0)
        src = self._x87_top(src_i)
        if top is None or src is None:
            return None
        cond = self._flag_condition(X87_FCMOV_CC[insn.mnem])
        if cond is None:
            return None
        self.x87[0] = self._simplify(Select(cond=cond, a=src, b=top,
                                            width=X87_WIDTH))
        if self._x87_comp:
            self._x87_comp[0] = True
        self._x87_write_at = self._cur_addr
        return []

    def _x87_compare(self, insn: Insn, sw: bool = False) -> Optional[List[Stmt]]:
        """
        fcomi/fucomi set the integer flags; fcom/fcomp only set C0/C2/C3
        in the x87 status word.

        Both write the status word, so self.x87_sw is recorded either way and
        a later fnstsw can hand out the real bits -- test $0x400, %ax is how
        compilers ask "is this unordered?" without going through sahf. The
        integer flags are only touched when the caller has checked that
        fnstsw %ax; sahf follows (sw=True), because otherwise a jcc in
        between would be tested against a comparison that never reached the
        flags it reads.
        """
        m = insn.mnem
        idx = 0
        if insn.ops:
            got = self._st_index(insn.ops[0])
            if got is None:
                return None
            idx = got
        a = self._x87_top(0)
        b = self._x87_top(idx)
        if a is None or b is None:
            return None
        self.x87_sw = self._x87_status_word(a, b)
        popping = (m in X87_CMP_SW_POP) if m in X87_CMP_SW else (m in X87_CMP_POP)
        if m in X87_CMP_SW and not sw:
            if popping:
                self._x87_pop()
            return []
        self.cmp = (self._simplify(a), self._simplify(b))
        self.cmp_width = X87_WIDTH
        self.cmp_fp = True
        carry = Binary("<", a, b, X87_WIDTH)
        carry.fp = True
        self.carry = self._simplify(carry)
        self.overflow = Const(0, 64)
        self.mul_flags = False
        if popping:
            self._x87_pop()
        return []

    def _x87_status_word(self, a: Expr, b: Expr) -> Expr:
        """
        The bits an x87 compare leaves in the status word, as an expression.

        C0 (bit 8) is "below or unordered", C2 (bit 10) is "unordered" and
        C3 (bit 14) is "equal or unordered"; those three are exactly what
        sahf copies out, and exactly what a test/and sequence reads.
        C1 and the low byte stay zero, which is what the hardware leaves after
        a compare.
        """
        unord = Binary("!=", Call(target="br_x87_unordered", args=[a, b], width=32),
                       Const(0, 32), 32)
        below_or = Binary("||", Binary("<", a, b, X87_WIDTH), unord, 32)
        equal_or = Binary("||", Binary("==", a, b, X87_WIDTH), unord, 32)

        def bit(cond: Expr, shift: int) -> Expr:
            """One condition code, placed at its status-word position."""
            return Binary("<<", Cast(arg=cond, width=64, signed=False),
                          Const(shift, 64), 64)

        return self._simplify(Binary(
            "|", Binary("|", bit(below_or, 8), bit(unord, 10), 64),
            bit(equal_or, 14), 64))

    def _x87_simple(self, insn: Insn) -> Optional[List[Stmt]]:
        """The unary and constant-push forms that need no other operand."""
        m = insn.mnem
        if m in ("fld1", "fldz"):
            self._x87_push(Cast(arg=Const(1 if m == "fld1" else 0, 32),
                                width=X87_WIDTH, fp=True), True)
            return []
        if m == "fldpi":
            self._x87_push(Call(target="br_x87_pi", args=[], width=X87_WIDTH,
                                fp_width=X87_WIDTH), True)
            return []
        top = self._x87_top(0)
        if top is None:
            return None
        if m == "fxam":
            self.x87_sw = Call(target="br_fxam_status", args=[top],
                               width=64)
            return []
        if m == "fchs":
            self.x87[0] = self._simplify(Unary("-", top, X87_WIDTH))
            if self._x87_comp:
                self._x87_comp[0] = True
            self._x87_write_at = self._cur_addr
            return []
        if m == "fabs":
            self.x87[0] = Call(target="__builtin_fabsl", args=[top],
                               width=X87_WIDTH, fp_width=X87_WIDTH)
            if self._x87_comp:
                self._x87_comp[0] = True
            self._x87_write_at = self._cur_addr
            return []
        if m == "fsqrt":
            self.x87[0] = Call(target="__builtin_sqrtl", args=[top],
                               width=X87_WIDTH, fp_width=X87_WIDTH)
            if self._x87_comp:
                self._x87_comp[0] = True
            self._x87_write_at = self._cur_addr
            return []
        return None

    def _note_unmodeled(self, insn: Insn) -> str:
        """Record an instruction the model cannot express, and return its text."""
        text = f"{insn.mnem} {insn.op_str}".strip()
        self.unmodeled.append((insn.addr, text, insn.mnem))
        if self.strict:
            raise UnmodeledInstruction(insn.mnem, insn.addr)
        return text

    def _asm(self, insn: Insn, dests=None) -> List[Stmt]:
        """
        Keep an instruction we cannot lift as a comment -- and mark what it wrote.

        Leaving the previous value in the register model makes every later read
        silently wrong: cvtdq2pd xmm0, xmm1; movq rax, xmm0 used to hand back
        the old xmm0 through rax with no hint that anything was missing.
        """
        if dests is None:
            dests = insn.ops[:1] if insn.ops else []
        for op in dests:
            if op.kind != "reg":
                continue
            w = 128 if op.reg.startswith("XMM") else (op.width or 64)
            self.regs[op.reg] = self._opaque(insn, "unk_" + op.reg.lower(), w)
        return [AsmHint(text=self._note_unmodeled(insn))]

    def _fp_view(self, e: Expr, width: int) -> Expr:
        """Project an XMM bit bucket onto a float/double view."""
        if isinstance(e, Load) and e.fp:
            return e
        if isinstance(e, Var):
            if e.is_param and e.width == width:
                return e
            return Load(addr=AddrOf(target=e), width=width, fp=True)
        return Cast(arg=e, width=width, fp=True)

    def _fp_operand(self, op: Operand, insn: Insn, width: int) -> Expr:
        """Operand as a float view: memory read, or the XMM bucket reinterpreted."""
        if op.kind == "mem":
            target = self._address_of(op.mem, insn, fp_width=width)
            if isinstance(target, Global):
                call = self._fp_const_call(target.addr, width)
                if call is not None:
                    return call
            if target is not None:
                return Load(addr=self._fp_addr(target), width=width, fp=True)
        if op.kind == "reg" and op.reg.startswith("XMM"):
            canon = canon_reg(op.reg)
            if self.regs.get(canon) is None:
                seeded = self.xmm_params.get(canon)
                if seeded is None:
                    idx = self._xmm_arg_index(canon)
                    if idx is not None and self._first_xmm_is_read(canon):
                        seeded = self._float_param(idx, width)
                        self.xmm_params[canon] = seeded
                        self._fp_known[canon] = width
                        self._xmm_reg_widths[canon] = width
                        self.regs[canon] = seeded
                        self._xmm_arg_active.add(canon)
                if seeded is not None:
                    if seeded.width == width:
                        return seeded
                    return Load(addr=AddrOf(target=seeded), width=width, fp=True)
        return self._fp_view(self._read_operand(op, insn), width)

    @staticmethod
    def _fp_addr(target: Expr) -> Expr:
        """
        A stack slot is an object with an address, not a pointer: the float view of
        v9 has to be *(double*)(&v9), otherwise the emitted C dereferences the
        slot's contents as a pointer.
        """
        if isinstance(target, Var) and target.key.startswith("stk:"):
            return AddrOf(target=target)
        return target

    def _write_fp(self, op: Operand, value: Expr, width: int, insn: Insn) -> List[Stmt]:
        """Store a float value back into a register slot or into memory."""
        if op.kind == "reg":
            var = self.regs.get(canon_reg(op.reg))
            if not isinstance(var, Var) or (var.is_param and var.key.startswith("argf:")):
                var = self._xmm_var(op.reg)
            self._note_write(op.reg, width)
            canon = canon_reg(op.reg)
            if (canon in self.abi.float_args
                    and width in (32, 64)):
                self._xmm_arg_active.add(canon)
            pre = self._snapshot_dependents(var, canon_reg(op.reg))
            return pre + [Assign(dst=Load(addr=AddrOf(target=var), width=width, fp=True),
                                 src=self._simplify(value))]
        if op.kind == "mem":
            target = self._address_of(op.mem, insn, fp_width=width)
            if target is None:
                return self._asm(insn)
            self._note_win_stack_store(
                target, Load(addr=self._fp_addr(target), width=width, fp=True))
            pre = self._snapshot_indirect_store(target, value)
            if self._is_stack_var(target):
                pre = pre + self._snapshot_stack_slot(target)
            if self._frame_array_size:
                pre = pre + self._snapshot_frame_reads()
            else:
                pre = pre + self._snapshot_memory_reads()
            return pre + [Assign(dst=Load(addr=self._fp_addr(target), width=width, fp=True),
                                 src=self._simplify(value))]
        return self._asm(insn)

    def _describe(self, e: Expr) -> str:
        """Short human-readable form of an address expression, for comments."""
        if isinstance(e, Var):
            return e.name or e.key.replace(":", "_")
        if isinstance(e, Global):
            return e.name or f"g_{e.addr:x}"
        if isinstance(e, Const):
            return hex(e.value)
        if isinstance(e, Binary) and e.right is not None:
            left = self._describe(e.left) if e.left is not None else "?"
            right = self._describe(e.right)
            if left == "?" or right == "?":
                return "?"
            if e.op == "+":
                return f"{left} + {right}"
            if e.op == "*":
                return f"{left} * {right}"
        return "?"
        if isinstance(e, Load) and e.addr is not None:
            return f"*({self._describe(e.addr)})"
        return "?"

    def _probe_args(self, regs: Tuple[str, ...]) -> List[Expr]:
        """Current values of the argument registers, used to build a call."""
        vals: List[Expr] = []
        for r in regs:
            v = self.regs.get(r)
            if v is not None:
                vals.append(self._simplify(v))
        return vals

    def _opaque(self, insn: Insn, tag: str, width: int) -> Expr:
        """A value the hardware produces but the model cannot know (cpuid, tsc)."""
        key = f"op:{insn.addr:x}:{tag}"
        return Var(key, f"{tag}_{insn.addr:x}", width)

    def _forward_cc(self, blk: Block, idx: int) -> str:
        """
        The condition code a later branch in this block will consume.

        Flags outlive instructions that do not write them, so a multiply can be
        followed by a mov and only then by jo. Anything that does write
        flags (or is a compare) shields the branch from this instruction, so
        the search stops there.
        """
        for j in range(idx + 1, len(blk.insns)):
            m = self._mnem(blk.insns[j])
            if m in JCC_MNEMS:
                return m
            if m in FLAG_WRITE_MNEMS or m in CMP_MNEMS:
                return ""
        return ""

    def _pin_before_inplace(self, insn: Insn, op: Operand, dst: Expr,
                            width: int) -> bool:
        """
        True when a flag expression would read a register after it is rewritten.

        imul rdx, rax puts the product in rdx, and the jo that follows tests
        CF/OF against that same register. Without copying rdx into a temporary
        first, the emitted predicate multiplies the product by rax again. Only
        a materialised destination needs the copy: symbolic values are already
        snapshots because writing the register rebinds the expression.
        """
        cc = self.nxt_cc[1:] if self.nxt_cc.startswith("j") else self.nxt_cc
        if cc not in ("o", "no", "a", "ae", "b", "be", "c", "nc",
                      "na", "nb", "nae", "nbe"):
            return False
        if op.kind != "reg" or not op.reg:
            return False
        canon = canon_reg(op.reg)
        if canon not in self.materialize:
            return False
        return isinstance(dst, Var) and dst.key == self._reg_var(canon).key

    def _track_carry(self, m: str, dst: Expr, src: Expr, res: Expr, width: int) -> None:
        """Keep expressions for CF and OF so that sbb / jo have something to test."""
        if width < 64:
            # Force C operands back to the instruction width before comparing:
            # uint32_t + uint64_t is promoted in C and loses the carry.
            dst_w: Expr = Cast(arg=dst, width=width, signed=False)
            src_w: Expr = Cast(arg=src, width=width, signed=False)
            res_w: Expr = Cast(arg=res, width=width, signed=False)
        else:
            dst_w, src_w, res_w = dst, src, res
        if m == "sub":
            self.cmp = (dst, src)
            self.cmp_width = width
            self.carry = self._simplify(Binary("<", dst_w, src_w, width))
            self.overflow = self._of_expr(dst, src, res, width, "sub")
        elif m == "add":
            self.carry = self._simplify(Binary("<", res_w, dst_w, width))
            self.overflow = self._of_expr(dst, src, res, width, "add")
        elif m == "imul":
            ovf = self._mul_overflow(dst, src, res, width, True)
            self.overflow = ovf
            self.carry = ovf
            self.mul_flags = ovf is not None
        elif m in ("and", "or", "xor"):
            self.carry = Const(0, width)
            self.overflow = Const(0, width)
        elif m in ("shl", "sal", "shr", "sar") and isinstance(src, Const) and 0 < src.value < width:
            if m in ("shr", "sar"):
                bit = src.value - 1
            else:
                bit = width - src.value
            self.carry = self._simplify(
                Binary("&", Binary(">>", dst, Const(bit, width), width),
                       Const(1, width), width))
            self.overflow = None
        else:
            self.carry = None
            self.overflow = None

    def _of_expr(self, a: Expr, b: Expr, res: Expr, width: int, op: str) -> Expr:
        """
        Signed overflow as a bit expression: the sign bit of (a ^ res) & (b ^ res)
        for addition, (a ^ b) & (a ^ res) for subtraction.
        """
        top = Const(width - 1, width)
        if op == "add":
            bits = Binary("&", Binary("^", a, res, width), Binary("^", b, res, width), width)
        else:
            bits = Binary("&", Binary("^", a, b, width), Binary("^", a, res, width), width)
        return self._simplify(Binary("&", Binary(">>", bits, top, width), Const(1, width), width))

    def _mul_overflow(self, a: Expr, b: Expr, res: Expr, width: int,
                      signed: bool) -> Optional[Expr]:
        """
        CF/OF of a multiply, as a bit predicate: the product does not fit the
        destination, i.e. the high half of the 2*width product is not just the
        sign (or zero, unsigned) extension of the truncated result. imul sets
        both CF and OF to this value, which is what a trailing jo tests.
        """
        if width not in (8, 16, 32, 64):
            return None
        a = self._as_width(a, width, signed)
        b = self._as_width(b, width, signed)
        res = self._as_width(res, width, signed)
        if a is None or b is None or res is None:
            return None
        hi = Call(target=f"__mulhi_{'s' if signed else 'u'}{width}",
                  args=[a, b], width=width)
        if not signed:
            return self._simplify(Binary("!=", hi, Const(0, width), width))
        hi_u = Cast(arg=hi, width=width, signed=False)
        sign = Binary("&", res, Const(1 << (width - 1), width), width)
        negative = Binary("!=", sign, Const(0, width), width)
        return self._simplify(Unary("!", Select(
            cond=negative,
            a=Binary("==", hi_u, Const((1 << width) - 1, width), width),
            b=Binary("==", hi_u, Const(0, width), width),
            width=width), width))

    def _read_operand(self, op: Operand, insn: Insn) -> Expr:
        """Read any operand kind into an expression."""
        if op.kind == "reg":
            if op.hi8:
                inner = self._read_reg(op.reg, 64)
                return Binary("&", Binary(">>", inner, Const(8, 64), 64),
                              Const(0xFF, 64), 64)
            return self._read_reg(op.reg, op.width)
        if op.kind == "imm":
            width = op.width or 64
            return Const(op.imm & ((1 << min(width, 64)) - 1), width)
        if op.kind == "mem":
            w = op.width or 64
            if op.mem is not None and w in (8, 16, 32, 64) \
                    and not self._frame_array_size \
                    and op.mem.base in ("RBP", "EBP", "RSP", "ESP") \
                    and not op.mem.index:
                if op.mem.base in ("RBP", "EBP"):
                    if not self.uses_fp:
                        soff = None
                    else:
                        soff = op.mem.disp + self.fp_off
                else:
                    soff = ((self.rsp_rel or 0) + op.mem.disp
                            if self.rsp_rel is not None else None)
                if soff is not None:
                    base_var = self.stackvars.get(f"stk:{soff - 8}")
                    if base_var is not None and base_var.width == X87_WIDTH:
                        hi = Call(target="br_f80_hi",
                                  args=[Load(addr=AddrOf(target=base_var),
                                             width=X87_WIDTH, fp=True)],
                                  width=64)
                        if w < 64:
                            return Cast(arg=hi, width=w, signed=False)
                        return hi
            if (w == 128 and self.abi.name == "win64"
                    and not self._frame_array_size and op.mem is not None
                    and op.mem.base in ("RBP", "EBP", "RSP", "ESP")
                    and not op.mem.index):
                if op.mem.base in ("RBP", "EBP") and not self.uses_fp \
                        and op.mem.disp > 0 and not self._rbp_mutated:
                    self.uses_fp = True
                start = self._stack_arg_start(op.mem)
                if op.mem.base in ("RBP", "EBP"):
                    off = op.mem.disp + self.fp_off
                else:
                    off = (self.rsp_rel or 0) + op.mem.disp
                if (start is not None and off >= start
                        and (off - start) % 8 == 0
                        and (off - start) // 8 < MAX_STACK_PARAM_SLOTS):
                    lo_mem = MemRef(base=op.mem.base, index=op.mem.index,
                                    scale=op.mem.scale, disp=op.mem.disp,
                                    width=64, rip_relative=op.mem.rip_relative)
                    hi_mem = MemRef(base=op.mem.base, index=op.mem.index,
                                    scale=op.mem.scale, disp=op.mem.disp + 8,
                                    width=64, rip_relative=op.mem.rip_relative)
                    lo = self._get_stack_var(lo_mem, 64, is_read=True)
                    hi = self._get_stack_var(hi_mem, 64, is_read=True)
                    if lo.is_param and hi.is_param:
                        lo_bits = Load(addr=AddrOf(target=lo), width=64)
                        hi_bits = Load(addr=AddrOf(target=hi), width=64)
                        expr = Binary(
                            "|",
                            Binary("<<", Cast(arg=hi_bits, width=128,
                                              signed=False),
                                   Const(64, 128), 128),
                            Cast(arg=lo_bits, width=128, signed=False), 128)
                        self._pair_exprs[id(expr)] = (lo, hi)
                        return expr
            addr = self._address_of(op.mem, insn)
            if isinstance(addr, Global):
                value = self._read_only_scalar(addr.addr, w)
                if value is not None:
                    return value
                if w == 128:
                    raw = self._read_only_bytes(addr.addr, 16)
                    if raw is not None:
                        return Const(int.from_bytes(raw, "little"), 128)
                return Load(addr=addr, width=w)
            if self._frame_array_size:
                if isinstance(addr, Var) and addr.key.startswith("stk:") \
                        and not addr.is_param:
                    tmp = self._new_temp_var(w)
                    self._pending.append(Assign(
                        dst=tmp, src=Load(addr=AddrOf(target=addr), width=w)))
                    return tmp
                if self._is_frame_address(addr):
                    tmp = self._new_temp_var(w)
                    self._pending.append(Assign(
                        dst=tmp, src=Load(addr=addr, width=w)))
                    return tmp
            if self._is_stack_var(addr):
                if isinstance(addr, Var) and addr.key.startswith("stk:") \
                        and w <= 64:
                    try:
                        off = int(addr.key.split(":", 1)[1])
                    except ValueError:
                        off = None
                    if off is not None:
                        bytes_w = max(1, (w + 7) // 8)
                        for delta in range(1, 16):
                            base_var = self.stackvars.get(
                                f"stk:{off - delta}")
                            if base_var is None or base_var is addr \
                                    or base_var.width != 128:
                                continue
                            if delta * 8 + bytes_w * 8 > 128:
                                break
                            expr: Expr = base_var
                            if delta:
                                expr = Binary(">>", expr,
                                              Const(delta * 8, 128), 128)
                            return Cast(arg=expr, width=w, signed=False)
                if addr.key in self._fp_slot_keys:
                    return Load(addr=AddrOf(target=addr), width=w)
                return addr
            if self._frame_array_size:
                tmp = self._new_temp_var(w)
                self._pending.append(Assign(
                    dst=tmp, src=Load(addr=addr, width=w)))
                return tmp
            return Load(addr=addr, width=w)
        return Const(0)

    def _read_only_scalar(self, addr: int, width: int) -> Optional[Const]:
        """Constant a fixed read-only data load carries, or None.

        .rdata / .rodata never changes at run time, so a scalar load whose
        address is fixed is the bytes the image holds. Without this a byte
        load such as movsx eax, byte ptr [rip+x] collapsed into the global
        symbol and the emitted C read the placeholder's low byte rather than
        the string's first character. Relocation targets, import slots and
        writable or executable sections stay globals: their contents are not
        a compile-time constant.
        """
        if width not in (8, 16, 32, 64):
            return None
        raw = self._read_only_bytes(addr, width // 8)
        if raw is None:
            return None
        return Const(int.from_bytes(raw, "little"), width)

    def _fp_const_call(self, addr: int, width: int) -> Optional[Expr]:
        """Read-only floating constant as a bit-exact prelude helper call."""
        if width in (32, 64):
            raw = self._read_only_bytes(addr, width // 8)
            if raw is None:
                return None
            fn = "br_f32_bits" if width == 32 else "br_f64_bits"
            return Call(target=fn,
                        args=[Const(int.from_bytes(raw, "little"), width)],
                        width=width)
        if width == X87_WIDTH:
            raw = self._read_only_bytes(addr, 10)
            if raw is None:
                return None
            lo = int.from_bytes(raw[:8], "little")
            hi = int.from_bytes(raw[8:10], "little")
            return Call(target="br_f80_bits",
                        args=[Const(lo, 64), Const(hi, 16)], width=width)
        return None

    def _read_only_bytes(self, addr: int, nbytes: int) -> Optional[bytes]:
        """Raw bytes of a fixed read-only data address, or None.

        Relocation targets, import slots and writable or executable sections
        are rejected: their contents are not a compile-time constant.
        """
        if addr in self.image.imports:
            return None
        sec = self.image.section_of(addr)
        if sec is None or sec.executable or sec.writable:
            return None
        name = sec.name.lower()
        if not (name.startswith(".rdata") or name.startswith(".rodata")):
            return None
        if self._reloc_keys is None:
            self._reloc_keys = sorted(self.image.relocs)
        i = bisect_left(self._reloc_keys, addr)
        if i < len(self._reloc_keys) and self._reloc_keys[i] < addr + nbytes:
            return None
        raw = self.image.read(addr, nbytes)
        if raw is None or len(raw) != nbytes:
            return None
        return raw

    @staticmethod
    def _is_stack_var(e: Optional[Expr]) -> bool:
        """True when the expression is a stack slot variable."""
        return isinstance(e, Var) and e.key.startswith("stk:")

    @classmethod
    def _stack_var_of_load(cls, e: Optional[Expr]) -> Optional[Var]:
        """Stack slot addressed by a Load(AddrOf(slot)) expression, if any."""
        if (isinstance(e, Load) and isinstance(e.addr, AddrOf)
                and cls._is_stack_var(e.addr.target)):
            return e.addr.target
        return None

    def _protect_value(self, value: Optional[Expr], pre: List[Stmt]
                       ) -> Tuple[Optional[Expr], List[Stmt]]:
        """Pin variables read by value before snapshot stores overwrite them.

        A snapshot preamble can freeze another register into its named variable
        (for example r_rdx = remainder) before the destination assignment runs.
        If value already reads that variable, it would observe the new frozen
        value instead of the old one; copy the referenced variables first.
        """
        if value is None or not pre:
            return value, pre
        assigned: Dict[str, Var] = {}
        for st in pre:
            if isinstance(st, Assign) and isinstance(st.dst, Var):
                assigned.setdefault(st.dst.key, st.dst)
        if not assigned or not self._mentions(value, set(assigned)):
            return value, pre
        pins: List[Stmt] = []
        mapping: Dict[str, Expr] = {}
        for key, var in assigned.items():
            if not self._mentions(value, {key}):
                continue
            tmp = self._new_temp_var(var.width or 64)
            pins.append(Assign(dst=tmp, src=var))
            mapping[key] = tmp
        if not pins:
            return value, pre
        return self._replace_vars(value, mapping), pins + pre

    @staticmethod
    def _replace_vars(expr: Optional[Expr],
                      mapping: Dict[str, Expr]) -> Optional[Expr]:
        """Replace Var nodes from mapping throughout an expression."""
        if expr is None:
            return None
        if isinstance(expr, Var):
            return mapping.get(expr.key, expr)
        if is_dataclass(expr):
            updates = {}
            for f in fields(expr):
                val = getattr(expr, f.name)
                if isinstance(val, list):
                    new_list = []
                    changed = False
                    for item in val:
                        if is_dataclass(item) or isinstance(item, Expr):
                            new_item = Lifter._replace_vars(item, mapping)
                        else:
                            new_item = item
                        if new_item is not item:
                            changed = True
                        new_list.append(new_item)
                    if changed:
                        updates[f.name] = new_list
                elif is_dataclass(val) or isinstance(val, Expr):
                    new_val = Lifter._replace_vars(val, mapping)
                    if new_val is not val:
                        updates[f.name] = new_val
            if updates:
                return replace(expr, **updates)
        return expr

    def _write_operand(self, op: Operand, value: Expr, insn: Insn) -> List[Stmt]:
        """Store a value into an operand, spilling first when needed."""
        if value is None:
            return []
        pre: List[Stmt] = []
        value = self._spill(value, pre, op.width or 64)
        return pre + self._store_operand(op, value, insn)

    def _update_push_slot(self, target: Expr, value: Expr, width: int) -> None:
        """Fold a stack store into an overlapping pending push slot."""
        if not (isinstance(target, Var) and target.key.startswith("stk:")):
            return
        try:
            off = int(target.key.split(":", 1)[1])
        except ValueError:
            return
        nbytes = max(1, (width or 64) // 8)
        if nbytes > 8:
            return
        for p_off in list(self._push_slots):
            if p_off <= off and off + nbytes <= p_off + 8:
                old = self._push_slots[p_off]
                if nbytes == 8 and off == p_off:
                    self._push_slots[p_off] = self._simplify(value)
                    return
                bits = min(width or 64, 64)
                mask = (1 << bits) - 1
                low = Binary("&", Cast(arg=value, width=bits, signed=False),
                             Const(mask, 64), 64)
                shift = (off - p_off) * 8
                if shift:
                    low = Binary("<<", low, Const(shift, 64), 64)
                lane_mask = (mask << shift) & ((1 << 64) - 1)
                clear = ((1 << 64) - 1) & ~lane_mask
                merged = Binary(
                    "|",
                    Binary("&", old, Const(clear, 64), 64),
                    low,
                    64,
                )
                self._push_slots[p_off] = self._simplify(merged)
                return

    def _store_operand(self, op: Operand, value: Expr, insn: Insn) -> List[Stmt]:
        """The store itself, without the spill preamble."""
        if value is None:
            return []
        if op.kind == "reg":
            if op.reg.startswith("XMM"):
                var = self._xmm_var(op.reg)
                prev_w = self._xmm_reg_widths.get(canon_reg(op.reg))
                m = (getattr(insn, "mnem", "") or "").lower()
                write_w = 128
                if m in ("andps", "andpd", "orps", "orpd", "xorps",
                         "xorpd", "andnps", "andnpd") \
                        and prev_w in (32, 64):
                    write_w = prev_w
                self._note_write(op.reg, write_w)
                return self._xmm_write(var, op.reg, value)
            if op.reg in self._arg_regs:
                self._arg_written.add(op.reg)
            if op.reg in ("RBP", "EBP"):
                self._rbp_mutated = True
            w = op.width or 64
            self._note_write(op.reg, w)
            if op.hi8:
                return self._store_partial(op.reg, value, 8, shift=8)
            if w < 32:
                return self._store_partial(op.reg, value, w)
            if w == 32:
                value = Cast(arg=value, width=32, signed=False)
            if op.reg in self.materialize:
                var = self._reg_var(op.reg)
                var.width = max(var.width, w)
                pre = self._snapshot_dependents(var, op.reg)
                value, pre = self._protect_value(value, pre)
                self.regs[op.reg] = var
                return pre + [Assign(dst=var, src=self._simplify(value))]
            mat = {self._reg_var(r).key for r in self.materialize}
            if mat and self._mentions(value, mat) and not (
                    isinstance(value, Var) and value.key == self._reg_var(op.reg).key):
                var = self._reg_var(op.reg)
                pre = self._snapshot_dependents(var, op.reg)
                value, pre = self._protect_value(value, pre)
                self.regs[op.reg] = var
                if op.reg == "RAX":
                    self.regs["EAX"] = var
                return pre + [Assign(dst=var, src=self._simplify(value))]
            pre = []
            rv = self.regvars.get(f"r:{op.reg}")
            if rv is not None:
                pre = self._snapshot_pending_regvar(rv)
            self.regs[op.reg] = value
            if op.reg == "RAX":
                self.regs["EAX"] = value
            return pre
        if op.kind == "mem":
            w = op.width or 64
            if op.mem is not None and w in (8, 16, 32, 64) \
                    and not self._frame_array_size \
                    and op.mem.base in ("RBP", "EBP", "RSP", "ESP") \
                    and not op.mem.index:
                if op.mem.base in ("RBP", "EBP"):
                    soff = ((op.mem.disp + self.fp_off)
                            if self.uses_fp else None)
                else:
                    soff = ((self.rsp_rel or 0) + op.mem.disp
                            if self.rsp_rel is not None else None)
                if soff is not None:
                    base_var = self.stackvars.get(f"stk:{soff - 8}")
                    if base_var is not None and base_var.width == X87_WIDTH:
                        mem_pre = (self._snapshot_frame_reads()
                                   if self._frame_array_size
                                   else self._snapshot_memory_reads())
                        pre = mem_pre + self._snapshot_stack_slot(base_var)
                        hi_val = Cast(arg=self._simplify(value), width=64,
                                      signed=False)
                        src = Call(target="br_f80_set_hi_ptr",
                                   args=[AddrOf(target=base_var), hi_val],
                                   width=X87_WIDTH)
                        return pre + [Assign(dst=base_var, src=src)]
                    low_var = self.stackvars.get(f"stk:{soff}")
                    if low_var is not None and low_var.width == X87_WIDTH \
                            and w == 64:
                        mem_pre = (self._snapshot_frame_reads()
                                   if self._frame_array_size
                                   else self._snapshot_memory_reads())
                        pre = mem_pre + self._snapshot_stack_slot(low_var)
                        lo_val = Cast(arg=self._simplify(value), width=64,
                                      signed=False)
                        src = Call(target="br_f80_set_lo_ptr",
                                   args=[AddrOf(target=low_var), lo_val],
                                   width=X87_WIDTH)
                        return pre + [Assign(dst=low_var, src=src)]
            target = self._address_of(op.mem, insn)
            if target is None:
                return []
            self._note_win_stack_store(target, target)
            mem_pre = (self._snapshot_frame_reads()
                       if self._frame_array_size
                       else self._snapshot_memory_reads())
            if isinstance(target, Global):
                width = op.width or 64
                pre = mem_pre + self._snapshot_global(target.addr)
                value, pre = self._protect_value(value, pre)
                return pre + [Assign(dst=Load(addr=target, width=width),
                                     src=self._simplify(value))]
            if self._is_stack_var(target):
                pre = mem_pre + self._snapshot_stack_slot(target)
                value, pre = self._protect_value(value, pre)
                width = op.width or 64
                self._update_push_slot(target, value, width)
                if (width == 128 and self.abi.name == "win64"
                        and isinstance(target, Var)
                        and target.key.startswith("stk:")):
                    try:
                        off = int(target.key.split(":", 1)[1])
                    except ValueError:
                        off = None
                    if off is not None:
                        pair = None
                        if isinstance(value, Var):
                            pair = self._pair_var_src.get(value.key)
                        if pair is not None:
                            low, high = pair
                        else:
                            full = self._simplify(value)
                            low = Cast(arg=full, width=64, signed=False)
                            high = Cast(
                                arg=Binary(">>", full, Const(64, 128), 128),
                                width=64, signed=False)
                        self._win_stack_vals[f"stk:{off}"] = (
                            self._simplify(low), self._cur_addr)
                        self._win_stack_vals[f"stk:{off + 8}"] = (
                            self._simplify(high), self._cur_addr)
                vw = getattr(value, "width", 0) or 0
                if vw and vw < width and width <= 64:
                    value = Cast(arg=value, width=width, signed=False)
                if target.key in self._fp_slot_keys or (
                        width in (8, 16, 32) and target.width > width):
                    return pre + [Assign(dst=Load(addr=AddrOf(target=target),
                                                 width=width),
                                        src=self._simplify(value))]
                store = Assign(dst=target, src=self._simplify(value))
                store.width = width
                return pre + [store]
            pre = mem_pre + self._snapshot_indirect_store(target, value)
            value, pre = self._protect_value(value, pre)
            return pre + [Assign(dst=Load(addr=target, width=op.width), src=self._simplify(value))]
        return []

    def _store_partial(self, reg: str, value: Expr, w: int,
                       shift: int = 0) -> List[Stmt]:
        """Write a byte/word lane and keep the rest of the register.

        shift is 8 for the legacy high-byte registers (ah, bh, ch,
        dh): they address the second byte of the same register al names the
        first byte of, and were modelled as if they were that first byte.
        """
        canon = canon_reg(reg)
        if canon == "RBP":
            self._rbp_mutated = True
        var = self._reg_var(canon)
        var.width = 64
        stmts: List[Stmt] = self._snapshot_dependents(var, canon)
        old = self.regs.get(canon)
        base: Expr = var
        if old is not None and old is not var:
            if self._mentions(old, {var.key}):
                base = self._simplify(old)
            else:
                stmts.append(Assign(dst=var, src=self._simplify(old)))
        mask = (1 << w) - 1
        lane = mask << shift
        value, stmts = self._protect_value(value, stmts)
        low = Binary("&", Cast(arg=value, width=w, signed=False), Const(mask, 64), 64)
        if shift:
            low = Binary("<<", low, Const(shift, 64), 64)
        merged = Binary(
            "|",
            Binary("&", base, Const((1 << 64) - 1 - lane, 64), 64),
            low,
            64,
        )
        stmts.append(Assign(dst=var, src=self._simplify(merged)))
        self.regs[canon] = var
        self.regs[reg] = var
        if canon == "RAX":
            self.regs["EAX"] = var
        return stmts

    def _mentions(self, e: Optional[Expr], keys: Set[str]) -> bool:
        """True when the expression references any of these variable keys."""
        if e is None:
            return False
        for node in walk_expr(e):
            if isinstance(node, Var) and node.key in keys:
                return True
        return False

    def _new_temp_var(self, width: int) -> Var:
        """Fresh local temporary for a value that must be pinned across a store."""
        self._tmp_seq += 1
        return Var(key=f"t:{self._tmp_seq}", name=f"t{self._tmp_seq}",
                   width=width or 64)

    def _pin_if_mentions(self, expr: Optional[Expr], key: str,
                         out: List[Stmt]) -> Optional[Expr]:
        """Materialize expr into a temporary when it reads the given slot."""
        if expr is None or not self._mentions(expr, {key}):
            return expr
        tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
        out.append(Assign(dst=tmp, src=self._simplify(expr)))
        return tmp

    def _snapshot_stack_slot(self, var: Var) -> List[Stmt]:
        """Pin deferred reads of a stack slot before overwriting it.

        A stack slot is mutable storage, but register values, pending flags and
        x87 stack entries hold expressions rather than copied values. If a stale
        expression mentions the slot (for example fild [rsp-0x10]) and a later
        store reuses the same address, evaluating the expression after the store
        reads the new contents. Snapshot the affected expressions first.
        """
        out: List[Stmt] = []
        key = var.key
        done: Set[str] = set()
        for reg, expr in list(self.regs.items()):
            if expr is None or reg in self.materialize or canon_reg(reg) != reg:
                continue
            if not self._mentions(expr, {key}):
                continue
            self._freeze_reg_value(reg, expr, out, done)
        for i, expr in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(expr, key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, key, out),
                        self._pin_if_mentions(b, key, out))
        self.carry = self._pin_if_mentions(self.carry, key, out)
        self.overflow = self._pin_if_mentions(self.overflow, key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, key, out)
        return out

    @staticmethod
    def _mentions_global(e: Optional[Expr], addr: int) -> bool:
        """True when an expression reads or names a global at this address."""
        if e is None:
            return False
        return any(isinstance(node, Global) and node.addr == addr
                   for node in walk_expr(e))

    def _snapshot_global(self, addr: int) -> List[Stmt]:
        """Pin deferred reads of a global before overwriting its storage.

        Registers hold expressions, not values. When add [g], a leaves the
        sum in a register, a following store to [g] must first copy that sum
        to a temporary; otherwise a later return re-reads the updated global
        and adds the operand twice.
        """
        out: List[Stmt] = []
        done: Set[str] = set()
        for reg, expr in list(self.regs.items()):
            if expr is None or reg in self.materialize or canon_reg(reg) != reg:
                continue
            if not self._mentions_global(expr, addr):
                continue
            self._freeze_reg_value(reg, expr, out, done)
        for i, expr in enumerate(self.x87):
            if self._mentions_global(expr, addr):
                tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
                out.append(Assign(dst=tmp, src=self._simplify(expr)))
                self.x87[i] = tmp
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions_global(a, addr, out),
                        self._pin_if_mentions_global(b, addr, out))
        self.carry = self._pin_if_mentions_global(self.carry, addr, out)
        self.overflow = self._pin_if_mentions_global(self.overflow, addr, out)
        self.x87_sw = self._pin_if_mentions_global(self.x87_sw, addr, out)
        return out

    def _pin_if_mentions_global(self, expr: Optional[Expr], addr: int,
                                out: List[Stmt]) -> Optional[Expr]:
        """Materialize an expression into a temporary before a global write."""
        if not self._mentions_global(expr, addr):
            return expr
        tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
        out.append(Assign(dst=tmp, src=self._simplify(expr)))
        return tmp

    def _is_frame_value_expr(self, e: Optional[Expr]) -> bool:
        """True when an expression reads a value that lives in the local frame."""
        if e is None:
            return False
        if isinstance(e, AddrOf):
            return False
        if isinstance(e, Var):
            return e.key.startswith("stk:")
        if isinstance(e, Load):
            if isinstance(e.addr, Global):
                return False
            return True
        for child in self._children(e):
            if self._is_frame_value_expr(child):
                return True
        return False

    def _is_indirect_value_expr(self, e: Optional[Expr]) -> bool:
        """True when an expression holds a load through an unknown address."""
        if e is None:
            return False
        if isinstance(e, AddrOf):
            return False
        if isinstance(e, Load):
            return not isinstance(e.addr, Global)
        for child in self._children(e):
            if self._is_indirect_value_expr(child):
                return True
        return False

    def _snapshot_value_reads(self, include_stack: bool) -> List[Stmt]:
        """Pin deferred loads before a store that may alias them."""
        wanted = (self._is_frame_value_expr if include_stack
                  else self._is_indirect_value_expr)
        out: List[Stmt] = []

        def pin(expr: Optional[Expr]) -> Optional[Expr]:
            if expr is None or not wanted(expr):
                return expr
            tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
            out.append(Assign(dst=tmp, src=self._simplify(expr)))
            return tmp

        for reg, expr in list(self.regs.items()):
            if expr is None or reg in self.materialize or canon_reg(reg) != reg:
                continue
            new = pin(expr)
            if new is not expr:
                self.regs[reg] = new
        for i, expr in enumerate(self.x87):
            self.x87[i] = pin(expr)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (pin(a), pin(b))
        self.carry = pin(self.carry)
        self.overflow = pin(self.overflow)
        self.x87_sw = pin(self.x87_sw)
        return out

    def _snapshot_frame_reads(self) -> List[Stmt]:
        """Pin deferred frame reads before an aliasing pointer store.

        In frame mode a computed pointer can reach any slot of br_frame, so a
        store through that pointer may overwrite a value another register or
        the x87 stack still refers to as a deferred Load. Materialise those
        reads first; otherwise the later use re-reads the slot after the write.
        """
        return self._snapshot_value_reads(True)

    def _snapshot_memory_reads(self) -> List[Stmt]:
        """Pin deferred unknown-address loads before any store may alias them."""
        return self._snapshot_value_reads(False)

    def _snapshot_indirect_store(self, target: Expr, value: Expr) -> List[Stmt]:
        """Pin deferred reads before a store through a computed address.

        A PIC load-modify-store reaches the target through a GOT slot, so the
        store destination is a pointer expression rather than a Global node.
        Both the address expression and the value may hold deferred reads of
        that slot or of the pointee; snapshot every global they mention so a
        later return re-reads the saved value, not the updated storage.
        """
        addrs: Set[int] = set()
        for expr in (target, value):
            for node in walk_expr(expr):
                if isinstance(node, Global):
                    addrs.add(node.addr)
        if not addrs:
            pending: List[Optional[Expr]] = list(self.regs.values())
            pending.extend(self.x87)
            if self.cmp is not None:
                pending.extend(self.cmp)
            pending.extend((self.carry, self.overflow, self.x87_sw))
            for expr in pending:
                for node in walk_expr(expr):
                    if isinstance(node, Global):
                        addrs.add(node.addr)
        out: List[Stmt] = []
        for addr in sorted(addrs):
            out.extend(self._snapshot_global(addr))
        return out

    def _freeze_reg_value(self, reg: str, expr: Expr, out: List[Stmt],
                          done: Set[str], skip: str = "") -> Expr:
        """Freeze one register expression before any variable it names changes."""
        if reg in done:
            val = self.regs.get(reg)
            return val if isinstance(val, Var) else self._reg_var(reg)
        done.add(reg)
        tgt = self._reg_var(reg)
        if self._mentions(expr, {tgt.key}):
            tmp = self._new_temp_var(getattr(expr, "width", 0) or 64)
            out.append(Assign(dst=tmp, src=self._simplify(expr)))
            self.regs[reg] = tmp
            return tmp
        for other, oexpr in list(self.regs.items()):
            if other in (reg, skip) or other in self.materialize or other in done:
                continue
            if canon_reg(other) != other or oexpr is None:
                continue
            if self._mentions(oexpr, {tgt.key}):
                self._freeze_reg_value(other, oexpr, out, done, skip)
        for i, e in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(e, tgt.key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, tgt.key, out),
                        self._pin_if_mentions(b, tgt.key, out))
        self.carry = self._pin_if_mentions(self.carry, tgt.key, out)
        self.overflow = self._pin_if_mentions(self.overflow, tgt.key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, tgt.key, out)
        out.append(Assign(dst=tgt, src=self._simplify(expr)))
        self.regs[reg] = tgt
        return tgt

    def _snapshot_pending_regvar(self, var: Var) -> List[Stmt]:
        """Pin deferred non-register state before a named register is reused.

        x87 stack entries and pending flags may still mention an earlier
        materialised register variable. Overwriting it without pinning those
        expressions leaves them reading the new value.
        """
        out: List[Stmt] = []
        key = var.key
        for i, expr in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(expr, key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, key, out),
                        self._pin_if_mentions(b, key, out))
        self.carry = self._pin_if_mentions(self.carry, key, out)
        self.overflow = self._pin_if_mentions(self.overflow, key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, key, out)
        return out

    def _snapshot_dependents(self, var: Var, skip: str) -> List[Stmt]:
        """Copy values that alias var before it is overwritten.

        A register holding an expression that mentions a materialised variable
        does not hold a value, it holds a promise: mov r8, rdx followed by
        xor edx, edx made the divisor zero. The fix is the same one a compiler
        does -- spilling the aliased value before the store. A spill into a
        named register can in turn invalidate another expression that already
        reads that named register, so dependents are frozen recursively.
        """
        out: List[Stmt] = []
        keys = {var.key}
        done: Set[str] = set()
        for reg, expr in list(self.regs.items()):
            if reg == skip or reg in self.materialize or canon_reg(reg) != reg:
                continue
            if expr is None or not self._mentions(expr, keys):
                continue
            self._freeze_reg_value(reg, expr, out, done, skip)
        for i, expr in enumerate(self.x87):
            self.x87[i] = self._pin_if_mentions(expr, var.key, out)
        if self.cmp is not None:
            a, b = self.cmp
            self.cmp = (self._pin_if_mentions(a, var.key, out),
                        self._pin_if_mentions(b, var.key, out))
        self.carry = self._pin_if_mentions(self.carry, var.key, out)
        self.overflow = self._pin_if_mentions(self.overflow, var.key, out)
        self.x87_sw = self._pin_if_mentions(self.x87_sw, var.key, out)
        return out

    def _store_reg_value(self, reg: str, value: Expr) -> List[Stmt]:
        """Set a register the instruction writes implicitly (div, mul, cdq).

        A materialised register is a variable, so the result has to become an
        assignment: writing it into self.regs alone was lost at the next read.
        """
        value = self._simplify(value)
        if reg in self.materialize:
            var = self._reg_var(reg)
            pre = self._snapshot_dependents(var, reg)
            self.regs[reg] = var
            return pre + [Assign(dst=var, src=value)]
        self.regs[reg] = value
        return []

    def _read_reg(self, name: str, width: int) -> Expr:
        """Current value of a register, as an expression of the right width."""
        name = canon_reg(name)
        if name.startswith("XMM"):
            known = self.regs.get(name)
            return known if known is not None else self._xmm_var(name)
        if self._frame_array_size and name in ("RBP", "EBP") and self.uses_fp \
                and not self._rbp_mutated:
            return self._frame_ptr_expr(self.fp_off)
        if self._frame_array_size and name in ("RSP", "ESP") \
                and self.rsp_rel is not None:
            return self._frame_ptr_expr(self.rsp_rel)
        if name in self.regs:
            return self.regs[name]
        if name in self.materialize:
            var = self._reg_var(name)
            self.regs[name] = var
            return var
        if name in self._arg_regs and name != "RAX":
            idx = self._arg_slot.get(name)
            if idx is not None and idx < self.abi.capacity and name not in self._arg_written:
                var = self._param(idx)
                self.regs[name] = var
                return var
            if (idx is not None and idx < self.abi.capacity and width < 64
                    and self._last_write.get(name, -1) > self._cur_addr):
                return Cast(arg=self._param(idx), width=width, signed=False)
        var = Var(key=f"reg:{name}", name=name.lower(), width=width)
        self.regs[name] = var
        return var

    def _scan_first_writes(self, cfg) -> Dict[str, int]:
        """Lowest address that writes each register, ignoring reads and branches."""
        no_write = CMP_MNEMS | JCC_MNEMS | {"test", "jmp", "call", "push", "pop", "nop",
                                            "ret", "leave", "endbr64", "endbr32", "cld",
                                            "std", "ud2", "int3", "hlt"}
        out: Dict[str, int] = {}
        for va in cfg.order:
            for insn in cfg.blocks[va].insns:
                if not insn.ops or insn.ops[0].kind != "reg":
                    continue
                if self._mnem(insn) in no_write:
                    continue
                reg = canon_reg(insn.ops[0].reg)
                if len(insn.ops) == 2 and insn.ops[1].kind == "reg" \
                        and self._mnem(insn) in ("mov", "movabs") \
                        and canon_reg(insn.ops[1].reg) == reg:
                    continue
                if reg not in out or insn.addr < out[reg]:
                    out[reg] = insn.addr
        return out

    def _param(self, idx: int) -> Var:
        """The argument variable for slot idx, created once.

        Callers take idx from _assign_arg_slots and check it against
        Abi.capacity first, so a register outside the convention's table can
        never be printed as a parameter that does not exist.
        """
        self.params_used.add(idx)
        var = self.regvars.get(f"arg:{idx}")
        if var is None:
            var = Var(key=f"arg:{idx}", name=f"a{idx + 1}", width=64, is_param=True)
            self.regvars[f"arg:{idx}"] = var
        return var

    def _first_xmm_is_read(self, reg: str) -> bool:
        """Does the earliest instruction touching reg read it rather than write it?"""
        if reg in self._incoming_arg_info():
            return True
        return self._first_xmm_read_pos(reg) is not None

    def _xmm_arg_index(self, name: str) -> Optional[int]:
        """Parameter slot an SSE register stands for, or None when unknown.

        Both conventions are resolved in _assign_arg_slots; this is only the
        bounds-checked lookup, so a slot beyond the register capacity never
        becomes a7/a15.
        """
        idx = self._arg_slot.get(name)
        if idx is None or idx >= self.abi.capacity:
            return None
        return idx

    def _float_param(self, idx: int, width: int) -> Var:
        """Seed a float/double argument that arrives in xmm<idx>."""
        self.params_used.add(idx)
        if width not in (32, 64):
            width = 32
        var = Var(key=f"argf:{idx}", name=f"a{idx + 1}", width=width, is_param=True)
        self.float_params[idx] = width
        return var

    def _thunk_param(self, idx: int, cat: str, width: int) -> Var:
        """Create or reuse a parameter forwarded to a tail-call target."""
        if idx >= 4:
            key = f"argstk:{idx}"
        else:
            key = f"arg:{idx}"
        existing = self.regvars.get(key)
        if existing is not None:
            return existing
        if idx >= 4 and cat == "F" and width in (32, 64):
            var = Var(key=key, name=f"a{idx + 1}", width=width, is_param=True)
            self._stack_param_fp[idx] = width
            self._stack_param_widths[idx] = width
        else:
            var = Var(key=key, name=f"a{idx + 1}", width=64, is_param=True)
            if idx >= 4:
                self._stack_param_widths[idx] = 64
        self.params_used.add(idx)
        self.regvars[key] = var
        return var

    def _note_write(self, reg: str, width: int) -> None:
        """Remember where the return registers were last written, and how wide."""
        canon = canon_reg(reg)
        if canon in self._GPR_NAMES and self._cur_addr in self._canary_addrs:
            self._canary_clobbered.add(canon)
            return
        if canon in self._GPR_NAMES:
            self._canary_clobbered.discard(canon)
        self._write_at[canon] = self._cur_addr
        if canon.startswith("XMM"):
            self._xmm_reg_widths[canon] = width
        if canon == "XMM0":
            self._xmm0_width = width

    def _capture_xmm_ret(self, reg: str) -> Optional[Expr]:
        """Low 64 raw bits currently held in an XMM return register."""
        if self._xmm_reg_widths.get(reg) not in (32, 64, 128):
            return None
        var = self.regs.get(reg)
        if not isinstance(var, Var) or var.is_param or var.key.startswith("reg:"):
            var = self._xmm_var(reg)
        return Load(addr=AddrOf(target=var), width=64, fp=True)

    def _new_struct_var(self, kind: str) -> Var:
        self._tmp_seq += 1
        return Var(key=f"t:{self._tmp_seq}", name=f"t{self._tmp_seq}",
                   width=64, struct_kind=kind)

    def _new_ldc_var(self) -> Var:
        return self._new_struct_var("ldc")

    _SSE64_DEST = {
        "movsd", "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "movq",
        "cvtsi2sd", "cvtss2sd", "minsd", "maxsd", "roundsd",
    }
    _SSE32_DEST = {
        "movss", "addss", "subss", "mulss", "divss", "sqrtss", "movd",
        "cvtsi2ss", "cvtsd2ss", "minss", "maxss", "roundss",
    }
    _SSE_COPY_DEST = {
        "movapd", "movaps", "movups", "movupd", "movdqa", "movdqu", "lddqu",
        "movntdqa",
    }
    _SSE_PACK64_DEST = {
        "unpcklps", "unpcklpd", "movlhps", "movhlps", "shufps",
        "shufpd", "insertps", "blendps", "blendpd",
    }
    _SSE_PACK_OP_DEST = {
        "addps", "addpd", "subps", "subpd", "mulps", "mulpd",
        "divps", "divpd", "sqrtps", "sqrtpd", "minps", "minpd",
        "maxps", "maxpd", "addsubps", "addsubpd", "haddps", "haddpd",
        "hsubps", "hsubpd", "rcpps", "rsqrtps", "cmpps", "cmppd",
        "andps", "andpd", "orps", "orpd", "xorps", "xorpd",
        "andnps", "andnpd", "paddb", "paddw", "paddd", "paddq",
        "psubb", "psubw", "psubd", "psubq", "pmullw", "pmuludq",
        "pminub", "pminsw", "pmaxub", "pmaxsw", "psubusw",
        "paddsb", "paddsw", "paddusb", "paddusw",
        "psubsb", "psubsw", "psubusb",
        "pmulhw", "pmulhuw", "pmaddwd", "psadbw",
        "pcmpeqb", "pcmpeqd",
        "pcmpeqw", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pand", "pandn",
        "por", "pxor", "punpcklbw", "punpckhbw", "punpcklwd",
        "punpckhwd", "punpckldq", "punpckhdq", "punpcklqdq",
        "punpckhqdq", "packuswb", "packsswb", "packssdw", "palignr", "pblendw",
        "pshufd", "pshuflw", "pshufhw", "psrlq", "psllq", "psrld",
        "pslld", "psrlw", "psllw", "psraw", "psrad", "psrldq",
        "pslldq", "movmskps", "movmskpd", "pmovmskb",
        "pminsb", "pminsd", "pminuw", "pminud",
        "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud",
        "pmulld", "pmuldq", "packusdw", "pcmpeqq", "pcmpgtq",
        "blendps", "blendpd", "blendvps", "blendvpd", "pblendvb",
        "insertps", "pinsrb", "pinsrw", "pinsrd", "pinsrq",
        "phminposuw", "roundps", "roundpd",
        "pmovsxbw", "pmovsxbd", "pmovsxbq",
        "pmovsxwd", "pmovsxwq", "pmovsxdq",
        "pmovzxbw", "pmovzxbd", "pmovzxbq",
        "pmovzxwd", "pmovzxwq", "pmovzxdq",
        "dpps", "dppd", "mpsadbw", "ptest", "pcmpistrm", "pcmpestrm",
    }

    def _struct_ret_writes_return_reg(self, ins: Insn) -> bool:
        """True when an instruction overwrites a return register."""
        m = (ins.mnem or "").lower()
        if m in ("call", "jmp", "ret", "retf", "iret", "iretq",
                 "cmp", "test", "comisd", "comiss", "ucomisd", "ucomiss",
                 "push", "pop", "nop", "endbr64"):
            return False
        if m in ("pcmpistrm", "pcmpestrm"):
            return True
        if m in ("pcmpistri", "pcmpestri"):
            return False
        ops = ins.ops
        if not ops or ops[0].kind != "reg" or not ops[0].reg:
            return False
        dst = canon_reg(ops[0].reg)
        if dst in ("RAX", "RDX"):
            return self._writes_reg_direct(ins, dst)
        if dst in ("XMM0", "XMM1"):
            return (m in self._SSE64_DEST or m in self._SSE32_DEST
                    or m in self._SSE_COPY_DEST
                    or m in self._SSE_PACK_OP_DEST
                    or m.startswith(("p", "v", "cvt", "movdq", "movap",
                                     "movup", "xorps", "xorpd", "andps",
                                     "andpd", "orps", "orpd")))
        return False

    def _struct_xmm_is_written(self, ins: Insn, reg: str) -> bool:
        m = (ins.mnem or "").lower()
        if m in ("pcmpistrm", "pcmpestrm"):
            return reg == "XMM0"
        if m in ("pcmpistri", "pcmpestri"):
            return False
        ops = ins.ops
        if not ops or ops[0].kind != "reg" or not ops[0].reg:
            return False
        if canon_reg(ops[0].reg) != reg:
            return False
        m = (ins.mnem or "").lower()
        prefixes = (
            "p", "v", "cvt", "movdq", "movap", "movup", "xorps",
            "xorpd", "andps", "andpd", "orps", "orpd", "unpck",
            "shuf", "blend", "insert", "extract", "round",
        )
        return (m in self._SSE64_DEST or m in self._SSE_COPY_DEST
                or m in self._SSE_PACK_OP_DEST or m in self._SSE32_DEST
                or m.startswith(prefixes))

    @staticmethod
    def _struct_block_successors(ins: Insn, idx: int,
                                 by_addr: Dict[int, int], count: int) -> List[int]:
        m = (ins.mnem or "").lower()
        ops = ins.ops
        if m in ("ret", "retf", "iret", "iretq"):
            return []
        if m == "jmp":
            if ops and ops[0].kind == "imm":
                j = by_addr.get(ops[0].imm)
                return [j] if j is not None else []
            return []
        out: List[int] = []
        if m.startswith("j"):
            if ops and ops[0].kind == "imm":
                j = by_addr.get(ops[0].imm)
                if j is not None:
                    out.append(j)
            if idx + 1 < count:
                out.append(idx + 1)
            return out
        if idx + 1 < count:
            out.append(idx + 1)
        return out

    def _struct_reg_read_after(self, insns: List[Insn], write_addr: int,
                               reg: str) -> bool:
        """Whether reg is read after write_addr before being overwritten.

        A linear scan over instruction addresses misses reads that happen
        across a loop backedge (the loop condition is laid out before the
        induction update, and a loop-carried scratch register is read in a
        block placed earlier in memory).  Treat those reads as real uses so
        a loop counter or scratch XMM is not mistaken for a return lane.
        """
        by_addr = {ins.addr: i for i, ins in enumerate(insns)}
        wi = by_addr.get(write_addr)
        if wi is None:
            return False
        count = len(insns)
        work = list(self._struct_block_successors(
            insns[wi], wi, by_addr, count))
        seen: Set[int] = set()
        while work:
            i = work.pop()
            if i in seen or i < 0 or i >= count:
                continue
            seen.add(i)
            ins = insns[i]
            m = (ins.mnem or "").lower()
            if m == "call":
                continue
            ops = ins.ops
            if reg in ("XMM0", "XMM1"):
                if self._struct_xmm_is_written(ins, reg):
                    continue
                if any(o.kind == "reg" and o.reg
                       and canon_reg(o.reg) == reg for o in ops):
                    return True
            else:
                if self._writes_reg_direct(ins, "RAX"):
                    continue
                for o in ops:
                    if o.kind == "reg" and o.reg \
                            and canon_reg(o.reg) == "RAX":
                        return True
                    if o.kind == "mem" and o.mem is not None:
                        if (o.mem.base and canon_reg(o.mem.base) == "RAX") \
                                or (o.mem.index
                                    and canon_reg(o.mem.index) == "RAX"):
                            return True
            work.extend(self._struct_block_successors(
                ins, i, by_addr, count))
        return False

    def _classify_struct_ret_chunk_state(self, insns: List[Insn],
                                         all_insns: Optional[List[Insn]] = None
                                         ) -> dict:
        """Analyze one straight-line return path ending at a ret."""
        xmm0_64 = False
        xmm1_64 = False
        wrote_xmm0 = False
        wrote_xmm1 = False
        read_xmm0 = False
        read_xmm1 = False
        has_ret = False
        canary_addrs = self._canary_set_from_insns(insns)
        last_xmm0 = -1
        last_xmm1 = -1
        last_xmm0_mnem = ""
        used_xmm0 = False
        used_xmm1 = False
        last_rax = -1
        rax_int = False
        rax_from_xmm = False
        used_rax = False
        wrote_rax = False
        xmm0_from_gpr: Optional[str] = None
        xmm0_reads_rax = False
        post_call_rax_addr = -1
        post_call_rax_copy = False
        post_call_rax_int = False
        keep_derived_ops = {
            "add", "sub", "and", "or", "xor", "not", "neg", "inc", "dec",
            "shl", "shr", "sar", "sal", "rol", "ror", "btc", "btr", "bts",
            "imul", "lea", "adc", "sbb",
        }
        sse_write_prefixes = (
            "p", "v", "cvt", "movdq", "movap", "movup", "xorps", "xorpd",
            "andps", "andpd", "orps", "orpd", "unpck", "shuf", "blend",
            "insert", "extract", "round",
        )
        for ins in insns:
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if m in ("ret", "retf", "iret", "iretq"):
                has_ret = True
                continue
            if ins.addr in canary_addrs:
                if self._writes_reg_direct(ins, "RAX"):
                    rax_int = False
                    rax_from_xmm = False
                    last_rax = -1
                    used_rax = False
                continue
            if m == "call":
                cname = ""
                if ops and ops[0].kind == "imm":
                    cname = self._import_raw_name(ops[0].imm)
                if cname in ("__stack_chk_fail",
                             "__stack_chk_fail_local"):
                    continue
                xmm0_64 = xmm1_64 = False
                wrote_xmm0 = wrote_xmm1 = False
                read_xmm0 = read_xmm1 = False
                last_xmm0 = last_xmm1 = last_rax = -1
                used_xmm0 = used_xmm1 = used_rax = False
                rax_int = False
                rax_from_xmm = False
                wrote_rax = False
                xmm0_from_gpr = None
                xmm0_reads_rax = False
                post_call_rax_addr = ins.addr
                post_call_rax_copy = False
                post_call_rax_int = False
                if ops and ops[0].kind == "imm":
                    tgt = self._probe_local_target(ops[0].imm)
                    syms = getattr(self.image, "symbols", {})
                    if tgt is not None and (tgt in syms
                                            or tgt in self.image.symbol_sizes):
                        try:
                            tstruct = self._probe_target_ret_struct(tgt)
                            tfp = self._probe_target_ret_fp(tgt)
                        except Exception:
                            tstruct, tfp = "", 0
                        if not tstruct and tfp not in (32, 64, 80, 128):
                            post_call_rax_int = True
                continue
            wrote_xmm = None
            if m in ("pcmpistrm", "pcmpestrm"):
                wrote_xmm = "XMM0"
                if m == "pcmpestrm":
                    rax_int = False
                    rax_from_xmm = False
                    last_rax = -1
                    used_rax = False
            elif m in ("pcmpistri", "pcmpestri"):
                wrote_xmm = "none"
                if m == "pcmpestri":
                    rax_int = False
                    rax_from_xmm = False
                    last_rax = -1
                    used_rax = False
            elif ops and ops[0].kind == "reg" and ops[0].reg:
                dst = canon_reg(ops[0].reg)
                if dst in ("XMM0", "XMM1"):
                    if m in self._SSE64_DEST or m in self._SSE_COPY_DEST \
                            or m in self._SSE_PACK_OP_DEST:
                        wrote_xmm = dst
                    elif m in self._SSE32_DEST or m.startswith(sse_write_prefixes):
                        wrote_xmm = dst
            # Reads of an XMM return register after its last write mean that
            # value was a temporary, not a second live return register.
            for pos, op in enumerate(ops):
                if op.kind != "reg" or not op.reg:
                    continue
                r = canon_reg(op.reg)
                if r == wrote_xmm:
                    continue
                if r == "XMM0":
                    read_xmm0 = True
                    if last_xmm0 >= 0:
                        used_xmm0 = True
                elif r == "XMM1":
                    read_xmm1 = True
                    if last_xmm1 >= 0:
                        used_xmm1 = True
            wrote_rax = self._writes_reg_direct(ins, "RAX")
            if post_call_rax_addr >= 0:
                if wrote_rax:
                    post_call_rax_addr = -1
                    post_call_rax_copy = False
                    post_call_rax_int = False
                elif len(ops) >= 2 and ops[0].kind == "reg" \
                        and ops[1].kind == "reg" \
                        and canon_reg(ops[1].reg) == "RAX" \
                        and canon_reg(ops[0].reg) in (
                            "RBX", "RBP", "R12", "R13", "R14", "R15"):
                    post_call_rax_copy = True
            if wrote_rax:
                used_rax = False
            else:
                for op in ops:
                    if op.kind == "reg" and op.reg \
                            and canon_reg(op.reg) in ("RAX", "EAX", "AX", "AL") \
                            and last_rax >= 0:
                        used_rax = True
                    elif op.kind == "mem" and op.mem is not None \
                            and last_rax >= 0:
                        if (op.mem.base
                                and canon_reg(op.mem.base) in ("RAX", "EAX")) \
                                or (op.mem.index and canon_reg(op.mem.index)
                                    in ("RAX", "EAX")):
                            used_rax = True
            if wrote_xmm == "XMM0":
                wrote_xmm0 = True
                xmm0_from_gpr = None
                xmm0_reads_rax = False
                if (m in self._SSE64_DEST or m in self._SSE_COPY_DEST
                        or m in self._SSE_PACK64_DEST
                        or m in self._SSE_PACK_OP_DEST) \
                        and m not in ("pcmpistrm", "pcmpestrm"):
                    xmm0_64 = True
                    last_xmm0 = ins.addr
                    last_xmm0_mnem = m
                    for op in ops[1:]:
                        if op.kind == "reg" and op.reg \
                                and canon_reg(op.reg) == "RAX":
                            xmm0_reads_rax = True
                        if op.kind == "mem" and op.mem is not None:
                            if (op.mem.base
                                    and canon_reg(op.mem.base) == "RAX") \
                                    or (op.mem.index
                                        and canon_reg(op.mem.index) == "RAX"):
                                xmm0_reads_rax = True
                    if len(ops) >= 2 and ops[0].kind == "reg" \
                            and ops[1].kind == "reg" \
                            and canon_reg(ops[0].reg) == "XMM0":
                        srcr = canon_reg(ops[1].reg)
                        if srcr in ("RAX", "RBX", "RCX", "RDX", "RSI",
                                    "RDI", "RBP", "R8", "R9", "R10",
                                    "R11", "R12", "R13", "R14", "R15"):
                            xmm0_from_gpr = srcr
                else:
                    xmm0_64 = False
                    last_xmm0 = -1
                    last_xmm0_mnem = ""
                used_xmm0 = False
            elif wrote_xmm == "XMM1":
                wrote_xmm1 = True
                if m in self._SSE64_DEST or m in self._SSE_COPY_DEST \
                        or m in self._SSE_PACK64_DEST \
                        or m in self._SSE_PACK_OP_DEST:
                    xmm1_64 = True
                    last_xmm1 = ins.addr
                else:
                    xmm1_64 = False
                    last_xmm1 = -1
                used_xmm1 = False
            if wrote_rax:
                reads_xmm = any(
                    op.kind == "reg" and op.reg
                    and canon_reg(op.reg).startswith("XMM")
                    for op in ops)
                if m in ("movmskpd", "movmskps"):
                    reads_xmm = True
                if reads_xmm:
                    rax_from_xmm = True
                    rax_int = False
                    last_rax = ins.addr
                elif rax_from_xmm and m in keep_derived_ops:
                    rax_int = False
                    last_rax = ins.addr
                else:
                    rax_from_xmm = False
                    rax_int = True
                    last_rax = ins.addr
        post_call_lane = (post_call_rax_addr >= 0
                          and (post_call_rax_copy or post_call_rax_int)
                          and xmm0_64 and not xmm0_reads_rax
                          and xmm0_from_gpr != "RAX")
        if post_call_lane:
            rax_int = True
            wrote_rax = True
            last_rax = post_call_rax_addr
            used_rax = False
        if all_insns is not None:
            if xmm0_64 and last_xmm0 >= 0 and not used_xmm0:
                used_xmm0 = self._struct_reg_read_after(
                    all_insns, last_xmm0, "XMM0")
            if xmm1_64 and last_xmm1 >= 0 and not used_xmm1:
                used_xmm1 = self._struct_reg_read_after(
                    all_insns, last_xmm1, "XMM1")
            if not post_call_lane and (rax_int or rax_from_xmm) \
                    and last_rax >= 0 and not used_rax:
                used_rax = self._struct_reg_read_after(
                    all_insns, last_rax, "RAX")
        kind = ""
        if xmm0_64 and xmm1_64 and not used_xmm0 and not used_xmm1:
            kind = "sse2"
        elif (xmm0_64 and (rax_int or rax_from_xmm)
                and not used_xmm0 and not used_rax):
            kind = "sse_int"
        return {
            "kind": kind, "xmm0_64": xmm0_64, "xmm1_64": xmm1_64,
            "wrote_xmm0": wrote_xmm0, "wrote_xmm1": wrote_xmm1,
            "read_xmm0": read_xmm0, "read_xmm1": read_xmm1,
            "used_xmm0": used_xmm0, "used_xmm1": used_xmm1,
            "rax_int": rax_int, "rax_from_xmm": rax_from_xmm,
            "used_rax": used_rax, "wrote_rax": wrote_rax,
            "last_rax": last_rax, "last_xmm0": last_xmm0,
            "last_xmm0_mnem": last_xmm0_mnem, "has_ret": has_ret,
        }

    def _classify_struct_ret_chunk(self, insns: List[Insn]) -> str:
        return self._classify_struct_ret_chunk_state(insns)["kind"]

    def _jmp_tail_reaches_ret(self, start: int, by_addr: Dict[int, Insn],
                              ret_addrs: set) -> bool:
        """True when a branch tail reaches ret without clobbering return lanes."""
        work = [start]
        seen: set = set()
        canary = self._canary_set_from_insns(list(by_addr.values()))
        while work and len(seen) < 64:
            va = work.pop()
            if va in seen:
                continue
            seen.add(va)
            ins = by_addr.get(va)
            if ins is None:
                ins = self.dis.decode_one(va)
                if ins is None:
                    continue
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if m in ("ret", "retf", "iret", "iretq"):
                return True
            if m == "call":
                if self._call_is_noreturn(ins):
                    continue
                continue
            if ins.addr not in canary:
                if self._struct_ret_writes_return_reg(ins) \
                        or self._writes_reg_direct(ins, "RAX"):
                    continue
            if m == "jmp":
                if ops and ops[0].kind == "imm":
                    work.append(ops[0].imm)
                continue
            if m.startswith("j"):
                if ops and ops[0].kind == "imm":
                    work.append(ops[0].imm)
                work.append(ins.end)
                continue
            work.append(ins.end)
        return False

    def _classify_struct_ret_insns(self, insns: List[Insn]) -> str:
        """Classify a small SysV aggregate return over all return paths."""
        chunks: List[List[Insn]] = []
        cur: List[Insn] = []
        for ins in insns:
            cur.append(ins)
            if (ins.mnem or "").lower() in (
                    "ret", "retf", "iret", "iretq"):
                chunks.append(cur)
                cur = []
        if cur:
            chunks.append(cur)
        ret_addrs = {
            ins.addr for ins in insns
            if (ins.mnem or "").lower() in ("ret", "retf", "iret", "iretq")
        }
        by_addr = {ins.addr: ins for ins in insns}
        states = []
        for ch in chunks:
            st = self._classify_struct_ret_chunk_state(ch, insns)
            if not st["has_ret"]:
                for term in reversed(ch):
                    if (term.mnem or "").lower() != "jmp" \
                            or not term.ops or term.ops[0].kind != "imm":
                        continue
                    tgt = term.ops[0].imm
                    if tgt in ret_addrs or self._jmp_tail_reaches_ret(
                            tgt, by_addr, ret_addrs):
                        st["has_ret"] = True
                    break
            states.append(st)
        kinds = {st["kind"] for st in states
                 if st["kind"] and st["has_ret"]}
        if "sse2" in kinds:
            return "sse2"
        if "sse_int" in kinds:
            return "sse_int"
        # Conditional D2 functions can return an untouched incoming XMM lane
        # on one branch and an updated other lane on another branch: neither
        # flat chunk writes both registers, but together they cover both.
        rets = [st for st in states if st["has_ret"]]
        active = [st for st in rets
                  if st["wrote_xmm0"] or st["wrote_xmm1"]
                  or st["wrote_rax"] or st["read_xmm0"] or st["read_xmm1"]]
        if len(active) >= 2 and len(active) == len(rets) \
                and any(st["xmm0_64"] for st in active) \
                and any(st["xmm1_64"] for st in active):
            ok = True
            for st in active:
                if st["used_xmm0"] or st["used_xmm1"]:
                    ok = False
                    break
                if st["wrote_xmm0"] and not st["xmm0_64"]:
                    ok = False
                    break
                if st["wrote_xmm1"] and not st["xmm1_64"]:
                    ok = False
                    break
                if not st["xmm0_64"] and st["read_xmm0"]:
                    ok = False
                    break
                if not st["xmm1_64"] and st["read_xmm1"]:
                    ok = False
                    break
                if not st["xmm0_64"] and not st["xmm1_64"]:
                    ok = False
                    break
            if ok:
                return "sse2"
        return ""

    def _last_xmm0_write_mnem(self, insns: List[Insn]) -> str:
        last = ""
        for ins in insns:
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if not ops or ops[0].kind != "reg" or not ops[0].reg:
                continue
            if canon_reg(ops[0].reg) != "XMM0":
                continue
            if (m in self._SSE64_DEST or m in self._SSE_COPY_DEST
                    or m in self._SSE32_DEST or m.startswith((
                        "p", "v", "cvt", "movdq", "movap", "movup",
                        "xorps", "xorpd", "andps", "andpd", "orps", "orpd"))):
                last = m
        return last

    def _probe_target_ret_sse_int_identity(self, addr: int) -> bool:
        """True for the SysV move-arg-to-RAX leaf used by mixed returns.

        Compilers optimize a function returning a two-eightbyte aggregate
        whose SSE lane comes from an incoming double and INTEGER lane from an
        incoming integer register into a leaf that leaves XMM0 untouched and
        only copies the integer argument to RAX.
        """
        cached = getattr(self, "_ret_ident_cache", None)
        if cached is None:
            cached = {}
            self._ret_ident_cache = cached
        if addr in cached:
            return cached[addr]
        ints = set(self.abi.int_args)
        va = addr
        saw_ret = False
        wrote_rax = False
        steps = 0
        ok = True
        while steps < 16:
            ins = self.dis.decode_one(va)
            if ins is None:
                ok = False
                break
            steps += 1
            m = (ins.mnem or "").lower()
            ops = ins.ops
            if m in ("ret", "retf", "iret", "iretq"):
                saw_ret = True
                break
            if m in ("endbr64", "endbr32", "nop"):
                va = ins.end
                continue
            if m != "mov" or len(ops) != 2 \
                    or ops[0].kind != "reg" or ops[1].kind != "reg" \
                    or not ops[0].reg or not ops[1].reg:
                ok = False
                break
            dst = canon_reg(ops[0].reg)
            src = canon_reg(ops[1].reg)
            if dst.startswith("XMM") or src.startswith("XMM") \
                    or dst != "RAX" or src not in ints:
                ok = False
                break
            wrote_rax = True
            va = ins.end
        out = ok and saw_ret and wrote_rax
        cached[addr] = out
        return out

    def _probe_target_ret_struct(self, addr: Optional[int]) -> str:
        """Probe a local direct target for a 2-register struct return."""
        if addr is None:
            return ""
        addr = self._probe_code_addr(addr)
        if addr in self.image.imports or addr in self.image.plt_imports:
            ext_spec = self._external_fp_sig(addr)
            return ext_spec[3] if ext_spec is not None \
                and isinstance(ext_spec[3], str) else ""
        cache = getattr(self, "_ret_struct_cache", None)
        if cache is not None and addr in cache:
            return cache[addr]
        active = getattr(self, "_ret_struct_active", None)
        if active is None:
            active = set()
            self._ret_struct_active = active
        if addr in active:
            return ""
        active.add(addr)
        try:
            out = self._probe_target_ret_struct_inner(addr)
        finally:
            active.discard(addr)
        if cache is not None:
            cache[addr] = out
        return out

    def _struct_ret_has_fp_compare(self, insns: List[Insn]) -> bool:
        """True when an FP compare reads XMM0/XMM1 (loop condition evidence)."""
        for ins in insns:
            m = (ins.mnem or "").lower()
            if m not in self.FP_COMPARE:
                continue
            for op in ins.ops:
                if op.kind == "reg" and op.reg \
                        and canon_reg(op.reg) in ("XMM0", "XMM1"):
                    return True
        return False

    def _struct_call_suffix_preserves(self, kind: str,
                                      suffix: List[Insn]) -> bool:
        """Check whether post-call code keeps both aggregate result lanes."""
        used_x0 = False
        used_second = False
        x0_ok = True
        second_ok = True
        canary_addrs = self._canary_set_from_insns(suffix)
        for ins in suffix:
            m = (ins.mnem or "").lower()
            if m in ("ret", "retf", "iret", "iretq"):
                break
            if ins.addr in canary_addrs:
                continue
            if m == "call":
                if self._call_is_noreturn(ins):
                    continue
                return False
            ops = ins.ops
            wrote_x0 = False
            wrote_x1 = False
            if ops and ops[0].kind == "reg" and ops[0].reg:
                dst = canon_reg(ops[0].reg)
                if dst == "XMM0" and (m in self._SSE64_DEST
                                      or m in self._SSE_COPY_DEST):
                    wrote_x0 = True
                if dst == "XMM1" and (m in self._SSE64_DEST
                                      or m in self._SSE_COPY_DEST):
                    wrote_x1 = True
            wrote_second = (self._writes_reg_direct(ins, "RAX")
                            if kind == "sse_int" else wrote_x1)
            second_reg = "RAX" if kind == "sse_int" else "XMM1"

            def reads(r: str, own_write: bool) -> bool:
                for pos, op in enumerate(ops):
                    if op.kind == "reg" and op.reg \
                            and canon_reg(op.reg) == r:
                        if own_write and pos == 0:
                            continue
                        return True
                    if r == "RAX" and op.kind == "mem" and op.mem is not None:
                        if op.mem.base and canon_reg(op.mem.base) == "RAX":
                            return True
                        if op.mem.index and canon_reg(op.mem.index) == "RAX":
                            return True
                return False

            reads_x0 = reads("XMM0", wrote_x0)
            reads_second = reads(second_reg, wrote_second)
            if wrote_x0:
                if reads_second:
                    return False
                used_x0 = False
                x0_ok = True
            elif reads_x0:
                used_x0 = True
            if wrote_second:
                if reads_x0:
                    return False
                if kind == "sse_int":
                    for op in ops:
                        if op.kind == "reg" and op.reg \
                                and canon_reg(op.reg).startswith("XMM"):
                            return False
                used_second = False
                second_ok = True
            elif reads_second:
                used_second = True
        return x0_ok and second_ok and not used_x0 and not used_second

    def _probe_target_ret_struct_inner(self, addr: int) -> str:
        size = self.image.symbol_sizes.get(addr, 0)
        had_size = 0 < size <= 8192
        if not had_size:
            size = 512
        end = addr + size
        va = addr
        insns: List[Insn] = []
        steps = 0
        while va < end and steps < 1024:
            ins = self.dis.decode_one(va)
            if ins is None:
                break
            steps += 1
            insns.append(ins)
            va = ins.end
            if not had_size and (ins.mnem or "").lower() in (
                    "ret", "retf", "iret", "iretq"):
                break
        kind = self._classify_struct_ret_insns(insns)
        if kind:
            fpw = self._probe_target_ret_fp(addr)
            if kind == "sse_int":
                if fpw in (32, 80, 128):
                    return ""
            elif fpw in (32, 80):
                return ""
            return kind
        symbols = getattr(self.image, "symbols", {})
        # A tail jump to a known function inherits that function's aggregate
        # return ABI (compilers emit this for trivial forwarding wrappers).
        for ins in insns:
            m = (ins.mnem or "").lower()
            if m == "jmp" and ins.ops and ins.ops[0].kind == "imm":
                tgt = self._probe_local_target(ins.ops[0].imm)
                if tgt is None or tgt == addr:
                    continue
                if tgt not in symbols and tgt not in self.image.symbol_sizes:
                    continue
                k = self._probe_target_ret_struct(tgt)
                if k:
                    return k
        # A direct call to a struct-returning function followed only by
        # epilogue instructions (no writes to a return register) forwards it.
        for idx, ins in enumerate(insns):
            m = (ins.mnem or "").lower()
            if m == "call" and ins.ops and ins.ops[0].kind == "imm":
                tgt = self._probe_local_target(ins.ops[0].imm)
                if tgt is None or tgt == addr:
                    continue
                if tgt not in symbols and tgt not in self.image.symbol_sizes:
                    continue
                k = self._probe_target_ret_struct(tgt)
                if not k:
                    continue
                if self._struct_call_suffix_preserves(k, insns[idx + 1:]):
                    return k
        return ""

    def _has_struct_call_target(self, insns: List[Insn], kind: str) -> bool:
        """True when a direct local call/jmp targets a function of this kind."""
        symbols = getattr(self.image, "symbols", {})
        for ins in insns:
            m = (ins.mnem or "").lower()
            if m not in ("call", "jmp") or not ins.ops \
                    or ins.ops[0].kind != "imm":
                continue
            tgt = self._probe_local_target(ins.ops[0].imm)
            if tgt is None:
                continue
            if tgt not in symbols and tgt not in self.image.symbol_sizes:
                continue
            if self._probe_target_ret_struct(tgt) == kind:
                return True
        return False

    def _fix_struct_returns(self, lifted: Dict[int, LiftedBlock]) -> None:
        """Rewrite SysV D2/DX aggregate returns once scalar fixes have run."""
        self.struct_ret = ""
        if self.abi.name != "sysv":
            return
        if self.fp_ret_width in (32, 128) or self._x87_return:
            return
        rets = []
        for bid, lb in lifted.items():
            for s in lb.stmts:
                if isinstance(s, Return):
                    rets.append((bid, s))
        if not rets:
            return
        # A function can forward both lanes of an aggregate-returning call
        # through the XMM0 and RAX registers without touching them.  The call
        # lowering split the result into a struct temporary and field stores;
        # recognise that pair before the scalar return classifier runs, or the
        # wrapper is emitted as double and its integer lane is lost.
        cfg = getattr(self, "_cfg", None)

        def block_assignment(bid, key):
            lb = lifted.get(bid)
            if lb is None:
                return None
            for st in reversed(lb.stmts):
                if not isinstance(st, Assign):
                    continue
                dst = st.dst
                if isinstance(dst, Var) and dst.key == key:
                    return st.src
                if isinstance(dst, Load) and isinstance(dst.addr, AddrOf) \
                        and isinstance(dst.addr.target, Var) \
                        and dst.addr.target.key == key:
                    return st.src
            return None

        def field_source(expr, bid, depth=0):
            if expr is None or depth > 12:
                return None
            if isinstance(expr, StructField):
                return expr
            key = None
            if isinstance(expr, Var):
                key = expr.key
            elif isinstance(expr, Load) and isinstance(expr.addr, AddrOf) \
                    and isinstance(expr.addr.target, Var):
                key = expr.addr.target.key
            if key is None:
                return None
            src = block_assignment(bid, key)
            if src is not None:
                return field_source(src, bid, depth + 1)
            if cfg is None:
                return None
            blk = cfg.id_map.get(bid)
            if blk is None or not blk.pred:
                return None
            resolved = []
            for pid in blk.pred:
                fs = field_source(expr, pid, depth + 1)
                if fs is None:
                    return None
                resolved.append(fs)
            first = resolved[0]
            for fs in resolved[1:]:
                if fs.base.key != first.base.key \
                        or fs.field_name != first.field_name:
                    return None
            return first

        for bid, s in rets:
            if isinstance(s.value, (Call, StructMake)):
                continue
            stmts = lifted[bid].stmts
            x0 = self._ret_xmm0_map.get(bid) or s.value
            rax = self._ret_rax_map.get(bid)
            fx = field_source(x0, bid)
            fy = field_source(rax, bid)
            if fx is None or fy is None:
                continue
            if not isinstance(fx.base, Var) or not isinstance(fy.base, Var) \
                    or fx.base.key != fy.base.key:
                continue
            if fx.field_name != "x" or fy.field_name != "y":
                continue
            call_kind = ""
            for other in lifted.values():
                for st in other.stmts:
                    if isinstance(st, Assign) and isinstance(st.dst, Var) \
                            and st.dst.key == fx.base.key \
                            and isinstance(st.src, Call) \
                            and st.src.abi_struct in ("sse2", "sse_int"):
                        call_kind = st.src.abi_struct
                        break
                if call_kind:
                    break
            if not call_kind:
                continue
            s.value = StructMake(kind=call_kind, fields=[fx, fy], width=128)
        agg_kind = ""
        agg_ok = True
        for _, s in rets:
            v = s.value
            k = ""
            if isinstance(v, Call) \
                    and getattr(v, "abi_struct", "") in ("sse2", "sse_int"):
                k = v.abi_struct
            elif isinstance(v, StructMake) \
                    and v.kind in ("sse2", "sse_int"):
                k = v.kind
            else:
                agg_ok = False
                break
            if agg_kind and agg_kind != k:
                agg_ok = False
                break
            agg_kind = k
        if agg_ok and agg_kind:
            self.struct_ret = agg_kind
            if self.fp_ret_width in (32, 64):
                self.fp_ret_width = None
            return
        kind = self._classify_struct_ret_insns(self.fn.insns)
        if kind not in ("sse2", "sse_int"):
            start = getattr(self.fn, "start", None)
            if start is not None:
                pstart = self._probe_local_target(start) or start
                kind = self._probe_target_ret_struct(pstart)
        if kind not in ("sse2", "sse_int"):
            return
        fpw = self.fp_ret_width
        if fpw in (32, 80):
            return
        rewrites = []
        if kind == "sse2":
            for bid, s in rets:
                if isinstance(s.value, Call) and s.value.abi_struct == "sse2":
                    continue
                if isinstance(s.value, StructMake) and s.value.kind == "sse2":
                    continue
                x0 = self._ret_xmm0_map.get(bid)
                x1 = self._ret_xmm1_map.get(bid)
                if x0 is None and s.value is not None:
                    x0 = s.value
                if x0 is None or x1 is None:
                    if isinstance(s.value, Call) and s.value.abi_struct:
                        return
                    return
                rewrites.append((s, x0, x1))
            for s, x0, x1 in rewrites:
                s.value = StructMake(kind="sse2", fields=[x0, x1], width=128)
        else:
            for bid, s in rets:
                if isinstance(s.value, Call) and s.value.abi_struct == "sse_int":
                    continue
                if isinstance(s.value, StructMake) and s.value.kind == "sse_int":
                    continue
                if not self._ret_xmm0_written.get(bid) \
                        and self._struct_ret_has_fp_compare(self.fn.insns):
                    return
                x0 = self._ret_xmm0_map.get(bid)
                rax = self._ret_rax_map.get(bid)
                if x0 is None and s.value is not None:
                    x0 = s.value
                if x0 is None or rax is None:
                    if isinstance(s.value, Call) and s.value.abi_struct:
                        return
                    return
                rewrites.append((s, x0, rax))
            for s, x0, rax in rewrites:
                s.value = StructMake(kind="sse_int", fields=[x0, rax], width=128)
        self.struct_ret = kind
        # The aggregate now defines the ABI; it is not a scalar double return.
        if self.fp_ret_width in (32, 64):
            self.fp_ret_width = None

    def _return_value(self) -> Optional[Expr]:
        """Expression the current ret really hands back."""
        if self.x87_enabled:
            top = self._x87_top(0)
            if top is not None:
                rax_w = self._write_at.get("RAX", -1)
                computed = bool(self._x87_comp and self._x87_comp[0])
                if getattr(self, "ret_ldc", False) \
                        and len(self.x87) >= 2 and self.x87[1] is not None:
                    if self._x87_write_at > rax_w or computed:
                        self._x87_return = True
                        real = self._simplify(self.x87[0])
                        imag = self._simplify(self.x87[1])
                        return Call(target="br_ldc_make",
                                    args=[real, imag], width=64, ldc=True)
                if self._x87_write_at > rax_w or computed:
                    self._x87_return = True
                    return top
                cur = getattr(self, "_cur_block", None)
                if cur is not None and cur.id in self._x87_unknown:
                    self._pending_x87_candidate = top
        width = self._fp_return_width()
        if width:
            var = self.regs.get("XMM0")
            if not isinstance(var, Var) or var.is_param or var.key.startswith("reg:"):
                var = self._xmm_var("XMM0")
            return Load(addr=AddrOf(target=var), width=width, fp=True)
        tmp128 = getattr(self, "_ret128_tmp", None)
        if tmp128 is not None:
            lo = self.regs.get("RAX")
            hi = self.regs.get("RDX")
            if (isinstance(lo, Cast) and lo.arg is tmp128
                    and isinstance(hi, Cast) and hi.width == 64
                    and isinstance(hi.arg, Binary) and hi.arg.op == ">>"
                    and hi.arg.left is tmp128):
                return tmp128
        if getattr(self.fn, "name", "") in HELPER_RET128:
            lo = self.regs.get("RAX")
            hi = self.regs.get("RDX")
            if lo is None:
                lo = self._read_reg("RAX", 64)
            if hi is None:
                hi = self._read_reg("RDX", 64)
            wide = Binary("|", Binary("<<", Cast(arg=hi, width=128, signed=False),
                                      Const(64, 128), 128),
                          Cast(arg=lo, width=128, signed=False), 128)
            return self._simplify(wide)
        return self.regs.get("RAX")

    def _rax_pure_param_copy(self) -> bool:
        """True when RAX is a copy of an incoming integer argument.

        Compilers emit mov %rdi,%rax solely to return the pointer in RAX
        while the original argument register remains available for a later
        store.  Floating results in the same block do not overwrite RAX, so
        this copy is decisive pointer-return evidence; a copy whose value is
        also used as a memory base is ordinary address bookkeeping.
        """
        blk = getattr(self, "_cur_block", None)
        idx = getattr(self, "_cur_idx", -1)
        if blk is None or idx < 0 or idx >= len(blk.insns):
            return False
        insns = blk.insns[:idx + 1]
        last = -1
        for i, ins in enumerate(insns):
            if self._writes_reg_direct(ins, "RAX"):
                last = i
        if last < 0:
            return False
        ins = insns[last]
        if (ins.mnem or "").lower() != "mov" or len(ins.ops) != 2:
            return False
        dst, src = ins.ops[0], ins.ops[1]
        if dst.kind != "reg" or src.kind != "reg":
            return False
        if canon_reg(dst.reg) != "RAX":
            return False
        if canon_reg(src.reg) not in self.abi.int_args:
            return False
        for cur in insns[last + 1:]:
            m = (cur.mnem or "").lower()
            if m in ("ret", "retf", "iret", "iretq"):
                continue
            for op in cur.ops:
                if op.kind == "reg" and canon_reg(op.reg) == "RAX":
                    return False
                if op.kind == "mem" and op.mem is not None:
                    if op.mem.base and canon_reg(op.mem.base) == "RAX":
                        return False
                    if op.mem.index and canon_reg(op.mem.index) == "RAX":
                        return False
        return True

    def _fp_return_width(self) -> Optional[int]:
        """32/64 when the last scalar xmm0 write came after the last write to rax."""
        if self._xmm0_width not in (32, 64):
            return None
        if self._write_at.get("XMM0", -1) <= self._write_at.get("RAX", -1):
            return None
        if self._rax_pure_param_copy():
            return None
        return self._xmm0_width

    def _address_of(self, mem: Optional[MemRef], insn: Insn,
                    fp_width: Optional[int] = None) -> Optional[Expr]:
        """Address expression for a memory operand: stack slot, global or computed."""
        if mem is None:
            return None
        base = mem.base
        if base in ("RBP", "EBP") and not self.uses_fp and mem.disp > 0 \
                and not self._frame_array_size and not self._rbp_mutated:
            self.uses_fp = True

        if base and base not in ("RSP", "ESP", "RBP", "EBP") \
                and not mem.index and self._stack_alias:
            alias_off = self._stack_alias.get(canon_reg(base))
            if alias_off is not None:
                off = alias_off + mem.disp
                fake = MemRef(base="RSP", disp=off - (self.rsp_rel or 0),
                              width=mem.width)
                m = (insn.mnem or "").lower()
                is_read: Optional[bool] = None
                for i, op in enumerate(insn.ops):
                    if op.kind == "mem" and op.mem is mem:
                        if m == "lea":
                            is_read = True
                        elif m in X87_MEM_WRITE:
                            is_read = False
                        elif m in X87_MEM_READ:
                            is_read = True
                        elif i == 0 and m not in CMP_MNEMS and m not in (
                                "test", "push", "call", "jmp"):
                            is_read = False
                        else:
                            is_read = True
                        break
                return self._get_stack_var(fake, mem.width,
                                           is_read=is_read,
                                           fp_width=fp_width)

        if base in ("RSP", "ESP") or (base in ("RBP", "EBP") and self.uses_fp
                                      and not self._rbp_mutated):
            if mem.index and self._frame_array_size:
                return self._frame_address_expr(mem)
            m = (insn.mnem or "").lower()
            is_read: Optional[bool] = None
            for i, op in enumerate(insn.ops):
                if op.kind == "mem" and op.mem is mem:
                    if m == "lea":
                        is_read = True
                    elif m in X87_MEM_WRITE:
                        is_read = False
                    elif m in X87_MEM_READ:
                        is_read = True
                    elif i == 0 and m not in CMP_MNEMS and m not in (
                            "test", "push", "call", "jmp"):
                        is_read = False
                    else:
                        is_read = True
                    break
            if fp_width in (32, 64) and is_read:
                m = (insn.mnem or "").lower()
                if m in ("movss", "movsd", "movapd", "movaps",
                         "movups", "movupd"):
                    ops = insn.ops
                    src_mem = any(i > 0 and op.kind == "mem" and op.mem is mem
                                  for i, op in enumerate(ops))
                    if src_mem and ops and ops[0].kind == "reg" \
                            and canon_reg(ops[0].reg).startswith("XMM"):
                        if self._xmm_load_used_as_bits(
                                insn.end, canon_reg(ops[0].reg)):
                            fp_width = None
            return self._get_stack_var(mem, mem.width, is_read=is_read,
                                       fp_width=fp_width)

        if base == "RIP":
            return self._global(insn.end + mem.disp)

        if not base and not mem.index:
            return self._global(mem.disp & 0xFFFFFFFF if self.bits == 32 else mem.disp)

        parts: List[Expr] = []
        if base:
            parts.append(self._read_reg(base, 64))
        if mem.index:
            idx = self._read_reg(mem.index, 64)
            if mem.scale != 1:
                idx = Binary("*", idx, Const(mem.scale), 64)
            parts.append(idx)
        addr: Expr = parts[0] if parts else Const(0)
        for p in parts[1:]:
            addr = Binary("+", addr, p, 64)
        if mem.disp:
            if mem.disp < 0:
                addr = Binary("-", addr, Const(-mem.disp, 64), 64)
            else:
                addr = Binary("+", addr, Const(mem.disp), 64)
        if self._is_stack_var(addr):
            addr = Cast(arg=addr, width=64, signed=False)
        return addr

    def _get_stack_var(self, mem: MemRef, width_bits: int,
                       is_read: Optional[bool] = None,
                       fp_width: Optional[int] = None) -> Var:
        """Variable for a stack slot, promoted to an argument on first read.

        An rbp frame has fixed positive offsets above the saved frame pointer
        and return address. A leaf function without rbp instead uses the
        entry-relative rsp_rel to recover the same slots, but only while the
        instruction stream is linear and still inside the argument window. In
        both cases a slot is promoted when the first access is a read, matching
        the register rule; a slot written first is a local or a parameter spill
        and stays a local. fp_width marks a scalar floating-point access so
        the promoted parameter can be typed as float or double.

        Promotion stops after MAX_STACK_PARAM_SLOTS slots. A read far above
        the incoming window is a local inside a very large frame, not argument
        number 32765: without the cap one 357-instruction function in
        big_o0.dll recovered 32,797 parameters and the emitted file could not
        be compiled at all.
        """
        disp = mem.disp
        if mem.base in ("RBP", "EBP"):
            off = disp + self.fp_off
        else:
            off = (self.rsp_rel or 0) + disp
        key = f"stk:{off}"
        var = self.stackvars.get(key)
        if var is None:
            var = Var(key=key, name=f"v_{abs(off):x}", width=width_bits or 64)
            self.stackvars[key] = var
        if fp_width is not None and fp_width > 64:
            var.width = max(var.width, min(fp_width, 128))
            self._fp_slot_keys.add(key)
        elif (width_bits or 0) > 64:
            var.width = max(var.width, min(width_bits, 128))
            self._fp_slot_keys.add(key)
        elif width_bits in (8, 16, 32, 64):
            var.width = max(var.width, width_bits)
        first_access = off not in self._stack_access
        if is_read is not None:
            self._stack_access.setdefault(off, is_read)
            if first_access and fp_width in (32, 64):
                self._stack_fp[off] = fp_width
        start = self._stack_arg_start(mem)
        if (self._stack_access.get(off) is True and start is not None
                and off >= start
                and (off - start) % self.abi.stack_slot_size == 0):
            fp = self._stack_fp.get(off)
            slot = (off - start) // self.abi.stack_slot_size
            if slot >= MAX_STACK_PARAM_SLOTS:
                return var
            if self.abi.name == "win64":
                self._mark_stack_param(var, 4 + slot, width_bits, fp)
            else:
                self._stack_arg_offsets.add(off)
                self._stack_arg_slots[off] = slot
                self._stack_arg_rel[off] = off - start
                var.is_param = True
        if (is_read is True and self.abi.name == "sysv"
                and start is not None and off >= start
                and (off - start) % self.abi.stack_slot_size != 0):
            slot = (off - start) // self.abi.stack_slot_size
            if slot < MAX_STACK_PARAM_SLOTS:
                self._stack_sub_offsets.add(off)
        return var

    def _stack_arg_start(self, mem: MemRef) -> Optional[int]:
        """Offset of the first incoming stack slot for this memory base.

        An rbp frame uses the fixed after-frame offset. An rsp-only leaf uses
        the entry-relative rsp_rel; a block reached across a control-flow edge
        has no trustworthy rsp delta and is rejected rather than guessed. The
        instruction position is not a limit: optimized leaves often compute
        before touching their incoming stack slots.
        """
        if mem.base in ("RBP", "EBP"):
            if not self.uses_fp:
                return None
            return self.abi.stack_arg_start_rbp
        if mem.base in ("RSP", "ESP"):
            if not self._rsp_valid or self.rsp_rel is None:
                return None
            if self.uses_fp:
                return self.abi.stack_arg_start_rbp
            return self.abi.stack_arg_start_rsp
        return None

    def _mark_stack_param(self, var: Var, slot: int, width_bits: int,
                          fp_width: Optional[int] = None) -> None:
        """Name and register one incoming stack argument slot."""
        var.is_param = True
        var.name = f"a{slot + 1}"
        self.params_used.add(slot)
        if width_bits:
            self._stack_param_widths[slot] = width_bits
        if fp_width in (32, 64):
            self._stack_param_fp[slot] = fp_width
            var.width = fp_width

    def _sysv_incoming_stack_param(self, off: int, cat: str,
                                   width: int) -> Var:
        """Create or reuse a forwarded incoming SysV stack parameter."""
        key = f"stk:{off}"
        var = self.stackvars.get(key)
        if var is None:
            var = Var(key=key, name=f"v_{abs(off):x}", width=64)
            self.stackvars[key] = var
        self._stack_access[off] = True
        if cat == "L":
            self._stack_fp.pop(off, None)
            var.width = X87_WIDTH
            self._fp_slot_keys.add(key)
        elif cat == "F" and width in (32, 64):
            self._stack_fp[off] = width
            var.width = width
        else:
            self._stack_fp.pop(off, None)
            var.width = max(var.width or 64, 64)
        start = (self.abi.stack_arg_start_rbp
                 if getattr(self, "_frame_uses_fp", False)
                 else self.abi.stack_arg_start_rsp)
        slot = ((off - start) // self.abi.stack_slot_size
                if off >= start else 0)
        self._stack_arg_offsets.add(off)
        self._stack_arg_slots[off] = slot
        self._stack_arg_rel.setdefault(off, max(0, off - start))
        var.is_param = True
        return var

    @staticmethod
    def _rewrite_stmt_vars(stmt: Stmt, mapping: Dict[str, Expr]) -> Stmt:
        """Rewrite Var references inside one structured statement."""
        rv = Lifter._replace_vars
        if isinstance(stmt, Assign):
            out = Assign(dst=rv(stmt.dst, mapping), src=rv(stmt.src, mapping))
            w = getattr(stmt, "width", None)
            if w is not None:
                out.width = w
            return out
        if isinstance(stmt, CallStmt):
            return CallStmt(call=rv(stmt.call, mapping),
                            result=rv(stmt.result, mapping))
        if isinstance(stmt, Return):
            return Return(value=rv(stmt.value, mapping))
        if isinstance(stmt, If):
            return If(cond=rv(stmt.cond, mapping),
                      then_body=[Lifter._rewrite_stmt_vars(s, mapping)
                                 for s in stmt.then_body],
                      else_body=[Lifter._rewrite_stmt_vars(s, mapping)
                                 for s in stmt.else_body])
        if isinstance(stmt, While):
            return While(cond=rv(stmt.cond, mapping),
                         body=[Lifter._rewrite_stmt_vars(s, mapping)
                               for s in stmt.body],
                         do_while=stmt.do_while)
        if isinstance(stmt, For):
            return For(init=(Lifter._rewrite_stmt_vars(stmt.init, mapping)
                             if stmt.init is not None else None),
                       cond=rv(stmt.cond, mapping),
                       step=(Lifter._rewrite_stmt_vars(stmt.step, mapping)
                             if stmt.step is not None else None),
                       body=[Lifter._rewrite_stmt_vars(s, mapping)
                             for s in stmt.body])
        if isinstance(stmt, Switch):
            return Switch(value=rv(stmt.value, mapping),
                          cases=[(vals, [Lifter._rewrite_stmt_vars(s, mapping)
                                         for s in body])
                                 for vals, body in stmt.cases],
                          default=[Lifter._rewrite_stmt_vars(s, mapping)
                                   for s in stmt.default])
        return stmt

    def _shadow_stack_params_in_frame(self, lifted: Dict[int, LiftedBlock]) -> None:
        """Copy incoming stack words into the indexed frame and read them there.

        A frame-mode function accesses some locals through computed offsets.
        Incoming SysV stack arguments live in that same frame address range, so
        an indexed read (for example a float array inside a by-value struct on
        the stack) would otherwise hit zeroed frame storage while direct reads
        still used the formal parameter variable.  Keep the parameter in the
        signature, copy its raw stack word into the frame at entry, and point
        all body references at the frame slot so direct and indexed accesses
        share one storage location.
        """
        if not lifted or not getattr(self, "_frame_array_size", 0):
            return
        if not self._stack_arg_offsets:
            return
        mapping: Dict[str, Expr] = {}
        copy_inits: List[Stmt] = []
        for off in sorted(self._stack_arg_offsets):
            key = f"stk:{off}"
            var = self.stackvars.get(key)
            if var is None or not var.is_param:
                continue
            width = var.width or 64
            if width > 128:
                width = 128
            shadow = Var(key=key, name="", width=width, is_param=False,
                         struct_kind=var.struct_kind)
            pvar = Var(key=f"param:{off}", name=var.name, width=width,
                       is_param=True, struct_kind=var.struct_kind)
            mapping[var.key] = shadow
            if var.key != key:
                mapping[key] = shadow
            src = Load(addr=AddrOf(target=pvar), width=width, fp=False)
            st = Assign(dst=shadow, src=src)
            st.width = width
            copy_inits.append(st)
            self.stackvars[key] = shadow
            # Incoming stack arguments live above the local frame; shadowing
            # them into br_frame extends the array past fsize, so make sure
            # the emitted array really covers every copied slot.
            fidx = off - getattr(self, "_frame_array_origin", 0)
            need = fidx + max(1, (width + 7) // 8)
            if need > getattr(self, "_frame_array_size", 0):
                self._frame_array_size = (need + 7) & ~7
        if not mapping:
            return
        for lb in lifted.values():
            lb.stmts[:] = [self._rewrite_stmt_vars(s, mapping)
                           for s in lb.stmts]
        if self._stack_alias_inits:
            self._stack_alias_inits[:] = [
                self._rewrite_stmt_vars(s, mapping)
                for s in self._stack_alias_inits]
        self._stack_alias_inits[:0] = copy_inits

    def _finalize_stack_args(self) -> None:
        """Assign SysV stack slots after all register arguments are known.

        Win64 stack arguments start at the fifth slot regardless of how many
        registers the function actually reads, so they are numbered during the
        lift. SysV has no shadow space and its stack arguments continue after
        the registers actually used, which can only be counted at the end.
        """
        if self.abi.name != "sysv":
            return
        if not self._stack_arg_offsets and not self._stack_sub_offsets:
            return
        arg_start = (self.abi.stack_arg_start_rbp
                     if getattr(self, "_frame_uses_fp", False)
                     else self.abi.stack_arg_start_rsp)
        slot_size = self.abi.stack_slot_size or 8
        ld_starts: Set[int] = set()
        for off in self._stack_arg_offsets:
            var = self.stackvars.get(f"stk:{off}")
            if var is not None and var.width == X87_WIDTH:
                ld_starts.add(off)
        for off in self._ld_stack_starts:
            if off < arg_start or (off - arg_start) % slot_size:
                continue
            var = self.stackvars.get(f"stk:{off}")
            if var is None:
                var = Var(key=f"stk:{off}", name=f"v_{abs(off):x}",
                          width=X87_WIDTH)
                self.stackvars[var.key] = var
            if off not in self._stack_arg_offsets:
                self._stack_arg_offsets.add(off)
                self._stack_arg_slots[off] = (off - arg_start) // slot_size
                self._stack_arg_rel[off] = off - arg_start
            var.width = X87_WIDTH
            self._fp_slot_keys.add(var.key)
            ld_starts.add(off)

        def ensure_stack_slot_param(boff: int) -> Optional[Var]:
            """Promote an aligned incoming stack slot referenced by a subfield."""
            bvar = self.stackvars.get(f"stk:{boff}")
            if bvar is None:
                bvar = Var(key=f"stk:{boff}", name=f"v_{abs(boff):x}", width=64)
                self.stackvars[f"stk:{boff}"] = bvar
                self._stack_access[boff] = True
            elif boff not in self._stack_arg_offsets:
                if self._stack_access.get(boff) is False:
                    return None
                self._stack_access[boff] = True
            if boff not in self._stack_arg_offsets:
                self._stack_arg_offsets.add(boff)
                self._stack_arg_slots[boff] = (boff - arg_start) // slot_size
                self._stack_arg_rel[boff] = boff - arg_start
                bvar.is_param = True
            # A subfield may occupy bits above the naturally loaded scalar
            # (for example the high half of a float stack slot).  Expand the
            # base slot to the raw 64-bit stack word so alias extraction can
            # see every bit; keeping it typed float/uint32 loses the upper half.
            if self._stack_fp.pop(boff, None) is not None:
                bvar.width = 64
                self._fp_slot_keys.discard(bvar.key)
            elif bvar.width != X87_WIDTH and boff not in self._stack_fp:
                bvar.width = max(bvar.width or 64, 64)
            return bvar

        for off in sorted(self._stack_sub_offsets):
            subvar = self.stackvars.get(f"stk:{off}")
            if subvar is None or (subvar.width or 0) > 64:
                continue
            boff = arg_start + ((off - arg_start) // slot_size) * slot_size
            if ensure_stack_slot_param(boff) is None:
                continue
            delta_bits = (off - boff) * 8
            if delta_bits + (subvar.width or 64) > 64:
                ensure_stack_slot_param(boff + slot_size)

        covered: Set[int] = set()
        for start in sorted(ld_starts):
            if start in covered:
                continue
            start_var = self.stackvars.get(f"stk:{start}")
            if start_var is None:
                continue
            for off in sorted(self._stack_arg_offsets):
                if not (start < off < start + 16):
                    continue
                covered.add(off)
                var = self.stackvars.get(f"stk:{off}")
                if var is not None and var.is_param:
                    var.is_param = False
                    var.width = 64
                    var.name = f"v_{abs(off):x}"
                    self._stack_alias_inits.append(Assign(
                        dst=var,
                        src=Call(target="br_f80_hi", args=[start_var],
                                 width=64)))

        def slot_raw_bits(boff: int) -> Optional[Expr]:
            bvar = self.stackvars.get(f"stk:{boff}")
            if bvar is None:
                return None
            fpw = self._stack_fp.get(boff)
            if fpw == 32:
                bits = Call(target="br_f32_to_bits", args=[bvar], width=32)
                return Cast(arg=bits, width=64, signed=False)
            if fpw == 64:
                return Call(target="br_f64_to_bits", args=[bvar], width=64)
            if bvar.width == X87_WIDTH:
                return None
            if (bvar.width or 64) < 64:
                return Cast(arg=bvar, width=64, signed=False)
            return bvar

        for off in sorted(self._stack_sub_offsets):
            if off in covered:
                continue
            subvar = self.stackvars.get(f"stk:{off}")
            if subvar is None or (subvar.width or 0) > 64:
                continue
            boff = arg_start + ((off - arg_start) // slot_size) * slot_size
            base_bits = slot_raw_bits(boff)
            if base_bits is None:
                continue
            width = subvar.width or 64
            delta_bits = (off - boff) * 8
            raw: Expr
            if delta_bits + width <= 64:
                raw = base_bits
                if delta_bits:
                    raw = Binary(">>", raw, Const(delta_bits, 64), 64)
            else:
                next_bits = slot_raw_bits(boff + slot_size)
                if next_bits is None or delta_bits == 0:
                    continue
                lo = Binary(">>", base_bits, Const(delta_bits, 64), 64)
                hi = Binary("<<", next_bits, Const(64 - delta_bits, 64), 64)
                raw = Binary("|", lo, hi, 64)
            src: Expr = raw
            if width < 64:
                src = Cast(arg=raw, width=width, signed=False)
            self._stack_alias_inits.append(Assign(dst=subvar, src=src))
        effective = {off for off in self._stack_arg_offsets
                     if off not in covered}
        float_slots = {s for s in self.float_params if s >= 0}
        existing_max = max([-1] + list(self.params_used) + list(float_slots))
        int_count = sum(1 for s in range(existing_max + 1)
                        if s not in float_slots)
        float_count = sum(1 for s in range(existing_max + 1)
                          if s in float_slots)
        next_slot = existing_max + 1
        def is_long_double_stack(off: int) -> bool:
            var = self.stackvars.get(f"stk:{off}")
            return var is not None and var.width == X87_WIDTH
        ordered = sorted(effective,
                         key=lambda off: self._stack_arg_rel.get(off, off))
        has_int_stack = any(off not in self._stack_fp
                            and not is_long_double_stack(off)
                            for off in effective)
        has_fp_stack = any(off in self._stack_fp
                           for off in effective)
        # Gaps between referenced stack arguments still occupy argument space.
        # A gap before a long double is filled with 16-byte long double
        # placeholders (they always live on the stack and align the same way);
        # filling it with two uint64_t placeholders would let them consume
        # unused integer registers instead of stack space and shift every
        # following long double.  Integer placeholders need the integer
        # register file to be exhausted first.
        gap_cursor = 0
        need_int_gap = False
        for off in ordered:
            var = self.stackvars.get(f"stk:{off}")
            if var is None:
                continue
            width = var.width or 64
            rel = self._stack_arg_rel.get(off, off)
            if width > 64:
                while True:
                    start = ((gap_cursor + 15) // 16) * 16
                    if start + 16 > rel:
                        break
                    gap_cursor = start + 16
                gap_cursor = rel + 16
            else:
                if gap_cursor + 8 <= rel:
                    need_int_gap = True
                gap_cursor = rel + 8
        if need_int_gap:
            has_int_stack = True
        if has_int_stack:
            for _ in range(max(0, len(self.abi.int_args) - int_count)):
                self.params_used.add(next_slot)
                next_slot += 1
        if has_fp_stack:
            for _ in range(max(0, len(self.abi.float_args) - float_count)):
                self.params_used.add(next_slot)
                self.float_params[next_slot] = 64
                next_slot += 1
        base = next_slot
        cursor_off = 0
        slot = base
        for off in ordered:
            var = self.stackvars.get(f"stk:{off}")
            if var is None:
                continue
            rel = self._stack_arg_rel.get(off, off)
            width = var.width or 64
            if width > 64:
                while True:
                    start = ((cursor_off + 15) // 16) * 16
                    if start + 16 > rel:
                        break
                    self.params_used.add(slot)
                    self._stack_param_widths[slot] = X87_WIDTH
                    slot += 1
                    cursor_off = start + 16
            else:
                while cursor_off + 8 <= rel:
                    self.params_used.add(slot)
                    self._stack_param_widths.setdefault(slot, 64)
                    slot += 1
                    cursor_off += 8
            self._mark_stack_param(var, slot, width, self._stack_fp.get(off))
            slot += 1
            cursor_off = rel + (16 if width > 64 else 8)
        self._stack_note = ("note: stack argument numbering is heuristic; "
                            "missing register arguments are padded with zero")

    def _global(self, addr: int) -> Global:
        """Global expression for an address, created on first use."""
        alias = self.image.thunk_targets.get(addr)
        if alias is not None and alias != addr:
            return self._global(alias)
        g = self.globals.get(addr)
        if g is not None:
            return g
        imp = self.image.imports.get(addr)
        if imp is not None or addr in self.image.plt_imports:
            name = self._import_target_name(addr)
            if name is None:
                name = "x_imp_" + c_ident(imp.name, "", "g_") if imp else f"sub_{addr:x}"
            is_code = True
            is_string = False
        else:
            raw = self.image.name_at(addr) or ""
            if raw:
                name = c_ident(raw, "", "g_")
            elif self.image.is_executable(addr):
                name = f"sub_{addr:x}"
            else:
                name = f"g_{addr:x}"
            is_code = bool(self.image.is_executable(addr))
            is_string = self._looks_like_string(addr)
        g = Global(addr=addr, name=name, is_string=is_string, is_code=is_code)
        self.globals[addr] = g
        return g

    def _mem_absolute(self, mem: Optional[MemRef], insn: Insn) -> Optional[int]:
        """Absolute address of a memory operand, when it has one."""
        if mem is None:
            return None
        if mem.base == "RIP":
            return insn.end + mem.disp
        if not mem.base and not mem.index:
            return mem.disp
        return None

    def _looks_like_string(self, addr: int) -> bool:
        """Heuristic: do the bytes at this address read as ASCII text?"""
        raw = self.image.read(addr, 8)
        if not raw:
            return False
        return sum(1 for b in raw if 0x20 <= b < 0x7F) >= 6

    @staticmethod
    def _expr_is_fp(e: Optional[Expr]) -> bool:
        """True for a comparison/expression over floating-point values."""
        if e is None:
            return False
        if getattr(e, "fp", False):
            return True
        if isinstance(e, Load):
            return bool(e.fp)
        if isinstance(e, Call):
            return e.target in ("br_f32_bits", "br_f64_bits", "br_f80_bits",
                                "br_f80_set_lo_ptr", "br_f80_set_hi_ptr")
        if isinstance(e, Binary):
            return Lifter._expr_is_fp(e.left) or Lifter._expr_is_fp(e.right)
        if isinstance(e, Unary):
            return Lifter._expr_is_fp(e.arg)
        if isinstance(e, Cast):
            return bool(e.fp) or Lifter._expr_is_fp(e.arg)
        if isinstance(e, Select):
            return (getattr(e, "fp", False) or Lifter._expr_is_fp(e.a)
                    or Lifter._expr_is_fp(e.b))
        return False

    def _simplify(self, e: Optional[Expr]) -> Optional[Expr]:
        """Fold constants and drop identities such as x + 0."""
        if e is None:
            return None
        if isinstance(e, Binary):
            e.left = self._simplify(e.left)
            e.right = self._simplify(e.right)
            if isinstance(e.left, Const) and isinstance(e.right, Const):
                return self._fold(e)
            r = e.right
            if e.op in ("+", "-") and isinstance(r, Const) and r.value == 0:
                return e.left
            if e.op == "+" and isinstance(r, Const) and r.value < 0:
                e.op = "-"
                e.right = Const(-r.value, r.width)
            if e.op == "*" and isinstance(r, Const) and r.value == 1:
                return e.left
            if e.op in ("<<", ">>") and isinstance(r, Const) and r.value == 0:
                return e.left
            if e.op == "^" and e.left == e.right:
                return Const(0, e.width)
            if e.op == "&" and isinstance(r, Const) and r.value == 0:
                return Const(0, e.width)
            mask = (1 << min(e.width or 64, 128)) - 1
            if e.op == "|" and isinstance(r, Const) and (r.value & mask) == mask:
                return Const(mask, e.width)
            if e.op == "&" and isinstance(r, Const) and (r.value & mask) == mask:
                return e.left
            if e.op in ("&", "|") and e.left == e.right:
                return e.left
            if e.op == "-" and e.left == e.right:
                return Const(0, e.width)
            if e.op in ("==", "!=") and not e.fp:
                other = None
                if isinstance(e.right, Const) and e.right.value == 0:
                    other = e.left
                elif isinstance(e.left, Const) and e.left.value == 0:
                    other = e.right
                if isinstance(other, Binary) and other.op == "|" \
                        and not self._expr_is_fp(other):
                    w = min(other.width or 64, 64)
                    mask = (1 << w) - 1
                    if any(isinstance(side, Const)
                           and (side.value & mask) != 0
                           for side in (other.left, other.right)):
                        return Const(1 if e.op == "!=" else 0, e.width)
            if e.op in ("==", "!=", "<", ">", "<=", ">=") and e.left == e.right \
                    and not self._expr_is_fp(e):
                return Const(1 if e.op in ("==", "<=", ">=") else 0, e.width)
            if e.op in ("==", "!=") and isinstance(e.right, Const) and e.right.value == 0 \
                    and isinstance(e.left, Binary) and e.left.op in COMPARE_OPS \
                    and not self._expr_is_fp(e.left):
                inv = {">": "<=", ">=": "<", "<": ">=", "<=": ">",
                       "==": "!=", "!=": "=="}[e.left.op]
                if e.op == "==":
                    return Binary(inv, e.left.left, e.left.right, e.left.width)
                return e.left
        elif isinstance(e, Cast):
            e.arg = self._simplify(e.arg)
            if isinstance(e.arg, Const) and not e.fp:
                src_w = e.arg.width or e.width or 64
                v = e.arg.value & ((1 << max(src_w, 1)) - 1)
                if (e.signed and not e.fp and src_w < e.width
                        and (v & (1 << (src_w - 1)))):
                    v -= 1 << src_w
                return Const(v & ((1 << e.width) - 1), e.width)
        elif isinstance(e, Unary):
            e.arg = self._simplify(e.arg)
            if isinstance(e.arg, Const):
                if e.op == "-":
                    return Const(-e.arg.value, e.width)
                if e.op == "!":
                    return Const(0 if e.arg.value else 1, e.width)
                return Const(~e.arg.value, e.width)
        elif isinstance(e, Load):
            e.addr = self._simplify(e.addr)
        return e

    def _fold(self, e: Binary) -> Expr:
        """Evaluate a binary operation whose operands are both constants."""
        a, b = e.left.value, e.right.value
        try:
            if e.op in COMPARE_OPS and not e.fp:
                w = min(e.width or 64, 128)
                mask = (1 << w) - 1
                av, bv = a & mask, b & mask
                if av == bv:
                    truth = e.op in ("==", "<=", ">=")
                    return Const(1 if truth else 0, e.width)
                half = 1 << (w - 1)
                if av < half and bv < half:
                    truth = {
                        "==": av == bv, "!=": av != bv,
                        "<": av < bv, ">": av > bv,
                        "<=": av <= bv, ">=": av >= bv,
                    }[e.op]
                    return Const(1 if truth else 0, e.width)
            ops = {
                "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
                "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
                "<<": lambda: a << b, ">>": lambda: a >> b,
                "/": lambda: a // b if b else 0, "%": lambda: a % b if b else 0,
            }
            if e.op in ops:
                val = ops[e.op]()
                return Const(val & ((1 << min(e.width, 128)) - 1), e.width)
        except MemoryError:
            raise
        except Exception:
            pass
        return e

    def _trim_unused_trailing_params(
            self, lifted: Dict[int, LiftedBlock]) -> None:
        """Drop trailing register parameters no emitted statement reads.

        GCC can push a dead caller-saved register at -Os purely to align the
        stack before a call and pop it into a scratch register afterwards.
        Reading the pushed register used to seed a phantom trailing argument
        even though nothing in the lifted body ever referenced it.
        """
        if self._stack_arg_offsets:
            return
        referenced: Set[int] = set()

        def note(e: Optional[Expr]) -> None:
            for node in walk_expr(e):
                if not isinstance(node, Var) or not node.is_param:
                    continue
                for prefix in ("arg:", "argf:", "stk:"):
                    if node.key.startswith(prefix):
                        try:
                            referenced.add(int(node.key[len(prefix):]))
                        except ValueError:
                            pass
                        break

        def visit(stmts: List[Stmt]) -> None:
            for s in stmts:
                if isinstance(s, Assign):
                    note(s.dst)
                    note(s.src)
                elif isinstance(s, CallStmt):
                    note(s.call)
                    note(getattr(s, "result", None))
                elif isinstance(s, Return):
                    note(s.value)
                elif isinstance(s, If):
                    note(s.cond)
                    visit(s.then_body)
                    visit(s.else_body)
                elif isinstance(s, While):
                    note(s.cond)
                    visit(s.body)
                elif isinstance(s, For):
                    if s.init is not None:
                        visit([s.init])
                    note(s.cond)
                    if s.step is not None:
                        visit([s.step])
                    visit(s.body)
                elif isinstance(s, Switch):
                    note(s.value)
                    for _vals, body in s.cases or []:
                        visit(body)
                    visit(s.default)

        for lb in lifted.values():
            note(getattr(lb, "cond", None))
            visit(lb.stmts)
        keep = set(referenced) | set(self.float_params) \
            | set(self._stack_param_fp) | set(self._stack_param_widths)
        params = sorted(self.params_used)
        while params and params[-1] not in keep:
            params.pop()
        self.params_used = set(params)

    def _prune_dead_temps(self, lifted: Dict[int, LiftedBlock]) -> None:
        """Drop temporary assignments whose value no branch or return reads.

        Snapshotting pending flags and register aliases before a materialised
        store may pin a condition that the following branch never uses, for
        example the carry and overflow forms of a cmp consumed by jne.
        Unused temporaries both bloat the output and fail -Wunused-but-set-
        variable under the compile gate, so remove assignments to temps that no
        remaining expression reads. Expressions containing a call are kept
        because dropping them could drop the call.
        """
        changed = True
        while changed:
            changed = False
            used: Set[str] = set()

            def note(e: Optional[Expr]) -> None:
                for node in walk_expr(e):
                    if isinstance(node, Var):
                        used.add(node.key)

            for lb in lifted.values():
                note(lb.cond)
                for s in lb.stmts:
                    if isinstance(s, Assign):
                        if not isinstance(s.dst, Var):
                            note(s.dst)
                        note(s.src)
                    elif isinstance(s, Return):
                        note(s.value)
                    elif isinstance(s, CallStmt):
                        note(s.call)
                    elif isinstance(s, Switch):
                        note(s.value)
                        for _vals, body in s.cases or []:
                            for inner in body:
                                if isinstance(inner, Assign):
                                    note(inner.src)
                                elif isinstance(inner, CallStmt):
                                    note(inner.call)
            call_sites = {
                s.call.site
                for lb in lifted.values()
                for s in lb.stmts
                if isinstance(s, CallStmt) and s.call is not None
            }
            for lb in lifted.values():
                kept: List[Stmt] = []
                for s in lb.stmts:
                    if (isinstance(s, Assign) and isinstance(s.dst, Var)
                            and s.dst.key.startswith("t:")
                            and s.dst.key not in used):
                        calls = [n for n in walk_expr(s.src) if isinstance(n, Call)]
                        if not calls or all(c.site in call_sites for c in calls):
                            changed = True
                            continue
                    kept.append(s)
                lb.stmts = kept

    def _cleanup(self, stmts: List[Stmt]) -> List[Stmt]:
        """Drop self-assignments, repeated writes and unreachable second returns."""
        out: List[Stmt] = []
        for s in stmts:
            if isinstance(s, Return) and out and isinstance(out[-1], Return):
                continue
            if isinstance(s, Assign):
                if s.dst == s.src:
                    continue
                if out and isinstance(out[-1], Assign) and out[-1].dst == s.dst:
                    if (not self._reads(out[-1].src, s.dst)
                            and not self._reads(s.src, s.dst)
                            and not self._has_call(out[-1].src)
                            and not self._has_call(s.src)):
                        out[-1] = s
                        continue
            out.append(s)
        return out

    def _reads(self, e: Optional[Expr], target: Expr) -> bool:
        """True when the expression contains this exact sub-expression."""
        return any(node == target for node in walk_expr(e))

    @staticmethod
    def _has_call(e: Optional[Expr]) -> bool:
        """True when the expression contains a call with side effects."""
        return any(isinstance(node, Call) for node in walk_expr(e))

    MAX_EXPR_NODES = 96

    @staticmethod
    def _children(e: Expr) -> List[Optional[Expr]]:
        """Direct sub-expressions of a node."""
        if isinstance(e, (Unary, Cast)):
            return [e.arg]
        if isinstance(e, Binary):
            return [e.left, e.right]
        if isinstance(e, AddrOf):
            return [e.target]
        if isinstance(e, Load):
            return [e.addr]
        if isinstance(e, Select):
            return [e.cond, e.a, e.b]
        if isinstance(e, Call):
            return list(e.args)
        return []

    def _node_size(self, e: Optional[Expr], memo: Optional[Dict[int, int]] = None,
                   cap: int = 0) -> int:
        """
        Printed size of an expression: shared subterms count once per use, so
        x * k + (x >> 2) costs more than x even though both point at the same
        object. Iterative on purpose -- these trees get deep. With cap set the
        walk stops as soon as the value is already too big, which is the only
        thing the caller wants to know.
        """
        memo = {} if memo is None else memo
        limit = cap or 0
        stack: List[Tuple[Expr, bool]] = [(e, False)] if e is not None else []
        while stack:
            node, expanded = stack.pop()
            if node is None or id(node) in memo:
                continue
            if expanded:
                total = 1
                for c in self._children(node):
                    if c is not None:
                        total += memo.get(id(c), 1)
                memo[id(node)] = total
                if limit and total > limit:
                    return total
            else:
                stack.append((node, True))
                for c in self._children(node):
                    if c is not None and id(c) not in memo:
                        stack.append((c, False))
        return memo.get(id(e), 0) if e is not None else 0

    def _spill(self, value: Optional[Expr], out: List[Stmt], width: int) -> Optional[Expr]:
        """Park an oversized value in a temporary and hand back the temporary."""
        if value is None or isinstance(value, (Const, Var, Global)):
            return value
        if self._node_size(value, cap=self.MAX_EXPR_NODES) <= self.MAX_EXPR_NODES:
            return value
        self._tmp_seq += 1
        var = Var(key=f"t:{self._tmp_seq}", name=f"t{self._tmp_seq}", width=width or 64)
        out.append(Assign(dst=var, src=value))
        return var

    def _spill_registers(self, regs: List[str], out: List[Stmt]) -> List[Stmt]:
        """Same budget for the values that only live in the register model."""
        for reg in regs:
            val = self.regs.get(reg)
            if not isinstance(val, (Binary, Cast, Call, Select, Unary, Load)):
                continue
            if self._node_size(val, cap=self.MAX_EXPR_NODES) <= self.MAX_EXPR_NODES:
                continue
            self._tmp_seq += 1
            var = Var(key=f"t:{self._tmp_seq}", name=f"t{self._tmp_seq}",
                      width=(128 if reg.startswith("XMM") else (val.width or 64)))
            out.append(Assign(dst=var, src=val))
            self.regs[reg] = var
        return out




