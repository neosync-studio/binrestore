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
    Assign, Binary, CallStmt, Expr, If, Load, Return, Stmt, Var, While, walk_expr,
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


C_KEYWORDS = frozenset("""
auto break case char const continue default do double else enum extern float
for goto if inline int long register restrict return short signed sizeof
static struct switch typedef union unsigned void volatile while
""".split())

RESERVED_NAMES = C_KEYWORDS | frozenset("""
main printf scanf sprintf fprintf exit abort malloc free calloc realloc
memcpy memset memmove memcmp strlen strcmp strcpy strncpy abs labs sqrt fabs
terminate throw new delete this class namespace template operator friend
public private virtual bool true false nullptr std
""".split())


def c_ident(name: str, fallback: str = "", reserved_prefix: str = "x_") -> str:
    """Turn a linker symbol into a legal C identifier.

    Two things otherwise stop a generated file from compiling at all: C++ mangled
    exports (`??0exception@@QEAA@AEBV0@@Z` is not an identifier) and exports
    whose name is already taken by the C library (`free`, `terminate`). Both are
    rewritten here, once, instead of at every emission site.

    `reserved_prefix` keeps functions and data apart when both are called `free`:
    the function becomes `x_free`, the data `g_free`.
    """
    if not name:
        return fallback
    out = re.sub(r"[^0-9A-Za-z_]", "_", name)
    out = re.sub(r"_{2,}", "_", out).strip("_")
    if not out:
        return fallback
    if out[0].isdigit():
        out = "_" + out
    if out in RESERVED_NAMES or out.startswith("__"):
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
