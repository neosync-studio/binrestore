"""
binrestore.naming
=================
Naming and lightweight semantic guessing.

Three levels:
  1. always: turn raw stack offsets into readable v1/v2/v3 names
  2. heuristic: guess a role from usage (dereferenced -> ptr)
  3. optional: ask an LLM for semantic names and comments. This one uploads the
     recovered code to an external endpoint, so it is gated twice: an API key
     plus BINRESTORE_ALLOW_REMOTE=1
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Dict, List, Optional, Set

from .ir import (
    Assign, Binary, CallStmt, Expr, For, If, Load, Return, Stmt, Switch, Var,
    While, walk_expr,
)


def rename_locals(lf, body: List[Stmt]) -> None:
    """Number stack slots in order of first use and hint at their role."""
    order: List[Var] = []
    seen: Set[str] = set()

    def visit(e: Optional[Expr]):
        """Record the local variables this expression mentions, in first-use order."""
        for node in walk_expr(e):
            if isinstance(node, Var) and not node.is_param and node.key not in seen:
                seen.add(node.key)
                order.append(node)

    def scan(sts: List[Stmt]):
        """Walk statements and feed every expression to visit()."""
        for s in sts:
            if isinstance(s, Assign):
                visit(s.dst)
                visit(s.src)
            elif isinstance(s, CallStmt):
                visit(s.call)
            elif isinstance(s, Return):
                visit(s.value)
            elif isinstance(s, If):
                visit(s.cond)
                scan(s.then_body)
                scan(s.else_body)
            elif isinstance(s, While):
                visit(s.cond)
                scan(s.body)
            elif isinstance(s, For):
                if isinstance(s.init, Assign):
                    visit(s.init.dst)
                    visit(s.init.src)
                visit(s.cond)
                if isinstance(s.step, Assign):
                    visit(s.step.dst)
                    visit(s.step.src)
                scan(s.body)
            elif isinstance(s, Switch):
                visit(s.value)
                for _, case_body in s.cases:
                    scan(case_body)
                scan(s.default)

    scan(body)

    hints: Dict[str, str] = {}
    for s in _flatten(body):
        if isinstance(s, Assign) and isinstance(s.dst, Var):
            for node in walk_expr(s.src):
                if isinstance(node, Load) and isinstance(node.addr, Var) \
                        and node.addr.key == s.dst.key:
                    hints.setdefault(s.dst.key, "ptr")

    for idx, var in enumerate(order, 1):
        if not var.key.startswith("stk:"):
            continue
        var.name = f"ptr{idx}" if hints.get(var.key) == "ptr" else f"v{idx}"


def _flatten(sts: List[Stmt]):
    """Yield every statement of the tree, nested bodies included."""
    for s in sts:
        yield s
        if isinstance(s, If):
            yield from _flatten(s.then_body)
            yield from _flatten(s.else_body)
        elif isinstance(s, While):
            yield from _flatten(s.body)
        elif isinstance(s, For):
            yield from _flatten(s.body)
        elif isinstance(s, Switch):
            for _, case_body in s.cases:
                yield from _flatten(case_body)
            yield from _flatten(s.default)


C_KEYWORDS = frozenset("""
auto break case char const continue default do double else enum extern float
for goto if inline int long register restrict return short signed sizeof
static struct switch typedef union unsigned void volatile while
""".split())

GCC_BUILTIN_NAMES = frozenset("""
Exit abort abs acos acosf acosh
acoshf acoshl acosl aligned_alloc alloca asin
asinf asinh asinhf asinhl asinl atan
atan2 atan2f atan2l atanf atanh atanhf
atanhl atanl bcmp bcopy builtin_constant_p builtin_object_size
bzero cabs cabsf cabsl cacos cacosf
cacosh cacoshf cacoshl cacosl calloc carg
cargf cargl casin casinf casinh casinhf
casinhl casinl catan catanf catanh catanhf
catanhl catanl cbrt cbrtf cbrtl ccos
ccosf ccosh ccoshf ccoshl ccosl ceil
ceilf ceilf128 ceilf32 ceilf32x ceilf64 ceilf64x
ceill cexp cexpf cexpl cimag cimagf
cimagl clog clog10 clog10f clog10l clogf
clogl conj conjf conjl copysign copysignf
copysignf128 copysignf32 copysignf32x copysignf64 copysignf64x copysignl
cos cosf cosh coshf coshl cosl
cpow cpowf cpowl cproj cprojf cprojl
creal crealf creall csin csinf csinh
csinhf csinhl csinl csqrt csqrtf csqrtl
ctan ctanf ctanh ctanhf ctanhl ctanl
cyg_profile_func_enter cyg_profile_func_exit dcgettext dgettext drem dremf
dreml erf erfc erfcf erfcl erff
erfl execl execle execlp execv execve
execvp exit exp exp10 exp10f exp10l
exp2 exp2f exp2l expf expl expm1
expm1f expm1l fabs fabsf fabsf128 fabsf32
fabsf32x fabsf64 fabsf64x fabsl fdim fdimf
fdiml feclearexcept fegetenv fegetexceptflag fegetround feholdexcept
feraiseexcept fesetenv fesetexceptflag fesetround fetestexcept feupdateenv
ffs ffsl ffsll finite finitef finitel
floor floorf floorf128 floorf32 floorf32x floorf64
floorf64x floorl fma fmaf fmaf128 fmaf32
fmaf32x fmaf64 fmaf64x fmal fmax fmaxf
fmaxf128 fmaxf32 fmaxf32x fmaxf64 fmaxf64x fmaxl
fmin fminf fminf128 fminf32 fminf32x fminf64
fminf64x fminl fmod fmodf fmodl fork
fprintf fprintf_chk fputc fputc_unlocked fputs fputs_unlocked
free frexp frexpf frexpl fscanf fwrite
fwrite_unlocked gamma gammaf gammal gettext hypot
hypotf hypotl ilogb ilogbf ilogbl imaxabs
index isalnum isalpha isascii isblank iscntrl
isdigit isgraph isinf isinff isinfl islower
isnan isnanf isnanl isprint ispunct isspace
isupper iswalnum iswalpha iswblank iswcntrl iswdigit
iswgraph iswlower iswprint iswpunct iswspace iswupper
iswxdigit isxdigit j0 j0f j0l j1
j1f j1l jn jnf jnl labs
ldexp ldexpf ldexpl lgamma lgamma_r lgammaf
lgammaf_r lgammal lgammal_r llabs llrint llrintf
llrintl llround llroundf llroundl log log10
log10f log10l log1p log1pf log1pl log2
log2f log2l logb logbf logbl logf
logl lrint lrintf lrintl lround lroundf
lroundl malloc memchr memcmp memcpy memcpy_chk
memmove memmove_chk mempcpy mempcpy_chk memset memset_chk
modf modff modfl nan nanf nanf128
nanf32 nanf32x nanf64 nanf64x nanl nearbyint
nearbyintf nearbyintf128 nearbyintf32 nearbyintf32x nearbyintf64 nearbyintf64x
nearbyintl nextafter nextafterf nextafterl nexttoward nexttowardf
nexttowardl posix_memalign pow pow10 pow10f pow10l
powf powl printf printf_chk putc putc_unlocked
putchar putchar_unlocked puts realloc remainder remainderf
remainderl remquo remquof remquol rindex rint
rintf rintf128 rintf32 rintf32x rintf64 rintf64x
rintl round roundeven roundevenf roundevenf128 roundevenf32
roundevenf32x roundevenf64 roundevenf64x roundevenl roundf roundf128
roundf32 roundf32x roundf64 roundf64x roundl scalb
scalbf scalbl scalbln scalblnf scalblnl scalbn
scalbnf scalbnl scanf significand significandf significandl
sin sincos sincosf sincosl sinf sinh
sinhf sinhl sinl snprintf snprintf_chk sprintf
sprintf_chk sqrt sqrtf sqrtf128 sqrtf32 sqrtf32x
sqrtf64 sqrtf64x sqrtl sscanf stpcpy stpcpy_chk
stpncpy stpncpy_chk strcasecmp strcat strcat_chk strchr
strcmp strcpy strcpy_chk strcspn strdup strfmon
strftime strlen strncasecmp strncat strncat_chk strncmp
strncpy strncpy_chk strndup strnlen strpbrk strrchr
strspn strstr tan tanf tanh tanhf
tanhl tanl tgamma tgammaf tgammal toascii
tolower toupper towlower towupper trunc truncf
truncf128 truncf32 truncf32x truncf64 truncf64x truncl
vfprintf vfprintf_chk vfscanf vprintf vprintf_chk vscanf
vsnprintf vsnprintf_chk vsprintf vsprintf_chk vsscanf y0
y0f y0l y1 y1f y1l yn
ynf ynl
""".split())

RESERVED_NAMES = C_KEYWORDS | GCC_BUILTIN_NAMES | frozenset("""
main printf scanf sprintf fprintf exit abort malloc free calloc realloc
memcpy memset memmove memcmp strlen strcmp strcpy strncpy abs labs sqrt fabs
terminate throw new delete this class namespace template operator friend
public private virtual bool true false nullptr std
""".split())


def c_ident(name: str, fallback: str = "", reserved_prefix: str = "x_") -> str:
    """Turn a linker symbol into a legal C identifier.

    Two things otherwise stop a generated file from compiling at all: C++ mangled
    exports (??0exception@@QEAA@AEBV0@@Z is not an identifier) and exports
    whose name is already taken by the C library (free, terminate). Both are
    rewritten here, once, instead of at every emission site.

    Underscores are kept exactly as the linker spelled them. Collapsing runs of
    them turned __popcountdi2 into popcountdi2, which is legal C and names
    nothing: a call to a library symbol has to carry that symbol's name or the
    link fails on a function the reader never touched. __foo is a legal
    identifier, so only the characters a C compiler cannot accept are replaced.

    reserved_prefix keeps functions and data apart when both are called free:
    the function becomes x_free, the data g_free. The same applies to a
    reserved name with underscores in front of it: the compiler treats _exit
    as its own builtin, declares it void (int) and rejects our definition as an
    incompatible redeclaration, so the leading underscores do not make a name
    free -- they only stop it from being spelled like the builtin while still
    being one.
    """
    if not name:
        return fallback
    out = re.sub(r"[^0-9A-Za-z_]", "_", name)
    if not out.strip("_"):
        return fallback
    if out[0].isdigit():
        out = "_" + out
    probe = out.lstrip("_")
    if out in RESERVED_NAMES or (probe and probe in RESERVED_NAMES):
        out = reserved_prefix + out
    return out


def function_label(image, start: int, existing: str = "") -> str:
    """C identifier for a function: the real name, else sub_<address>."""
    if existing and not existing.startswith(("sub_", "FUN_")):
        return c_ident(existing, existing)
    return c_ident(image.name_at(start) or "", f"sub_{start:x}")


LLM_SYSTEM = (
    "You are an experienced reverse engineer. Below is pseudo C recovered "
    "from a binary. Do exactly three things: 1) give the function a meaningful "
    "name; 2) rename local variables meaningfully; 3) add a few inline comments. "
    "Do not change any control flow or arithmetic, and do not invent branches "
    "that are not present. Output only the rewritten code, no explanation."
)


def remote_allowed() -> bool:
    """True only when the user explicitly opted in to the network pass."""
    return os.environ.get("BINRESTORE_ALLOW_REMOTE") == "1"


def require_remote() -> None:
    """Refuse to upload anything unless BINRESTORE_ALLOW_REMOTE=1 is set."""
    if not remote_allowed():
        raise RuntimeError(
            "remote LLM naming is disabled: it uploads the recovered code to a "
            "third-party endpoint. Set BINRESTORE_ALLOW_REMOTE=1 to allow it."
        )


def llm_available() -> bool:
    """True when the network pass is enabled and a key is configured."""
    key = os.environ.get("BINRESTORE_API_KEY") or os.environ.get("OPENAI_API_KEY")
    return remote_allowed() and bool(key)


def llm_enhance(code: str, timeout: int = 60) -> str:
    """Call an OpenAI-compatible endpoint (DeepSeek / Qwen / OpenAI)."""
    require_remote()
    key = os.environ.get("BINRESTORE_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if not key:
        raise RuntimeError(
            "No API key configured. Set BINRESTORE_API_KEY and try again."
        )
    base = os.environ.get("BINRESTORE_API_BASE", "https://api.deepseek.com/v1")
    model = os.environ.get("BINRESTORE_MODEL", "deepseek-chat")

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": LLM_SYSTEM},
            {"role": "user", "content": code[:12000]},
        ],
        "temperature": 0.2,
        "stream": False,
    }
    req = urllib.request.Request(
        url=f"{base.rstrip('/')}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    except Exception:
        return code


def extract_code(text: str) -> str:
    """Strip a fenced C block from a model reply."""
    m = re.search(r"```(?:c|cpp|cs)?\s*\n(.*?)```", text, re.S)
    return m.group(1).strip() if m else text.strip()
