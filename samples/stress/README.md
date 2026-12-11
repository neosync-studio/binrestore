# switch stress cases

20 exported functions in one DLL, aimed at the strict single-block switch inliner.

- `scope_shadow_1..4`: the same local name declared in several case bodies.
- `fallthrough_chain_1..3`, `fallthrough_default_1`, `fallthrough_nested_1`: fall-through chains, including a `default` in the middle.
- `mixed_return_1..6`: returns mixed with breaks, shared joins, forward gotos, and a nested switch.
- `float_case_1..2`, `double_case_1`, `sse_case_1..2`: floating-point and SSE case bodies.

Build with sanitizers off so the decompiler sees the source operations rather than UBSan calls:

```powershell
python -m ziglang cc -shared -O0 -g0 -fno-sanitize=all -fno-stack-protector -mno-avx -mno-avx2 -msse2 switch_stress.c -o switch_stress.dll
```

The integer cases are intended for `binrestore differ`; the five floating/SSE cases need a ctypes harness because the differential screener rejects vector registers.
