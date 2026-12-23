# binrestore

> 状态：专业预览版 v0.5.3.5（Pro Preview）。这是研究代码，不是成品。

五条免责，按会坑到你的程度排序：

1. 只管 x86-64 的 C 代码。Rust、C++、Go 的运行时语义（Result 判别位、panic 路径、虚表、RTTI）在这个工具看到之前就已经丢了，别指望还原出能跑的程序。
2. 指令模型之外的东西——AVX、AVX-512、MMX、异常处理、TLS——会变成一条注释加一个未知值。输出照样能编译，也照样是错的。
3. 优化构建比调试构建还原得好。`-O0` 里那种跳到下一条指令的短路守卫目前会丢，反编译出来的条件可能看着干净，但算错。
4. ELF 的符号表、重定位、PLT 已经补上，但 SysV 浮点还原仍不完整：混合签名依赖首次读取顺序，结构体和向量参数还没有类型。
5. 可读性还没做完：goto 多、表达式重复、没有结构体、数组、指针类型。能保证的是位精确，不是好看。

不提供任何担保。要依赖某段输出，就把它编回去和原版做行为对比，`binrestore differ` 就是干这个的。

纯 Python 从零实现的二进制 → 伪 C 反编译工具。

把 PE / ELF / 裸二进制丢进去，得到能编译的 C 代码、函数边界、控制流图、交叉引用和字符串。
指令解码只用 [capstone](https://github.com/capstone-engine/capstone)，不依赖 IDA、Ghidra 或任何商业 SDK。

> 目标不是替代 IDA，而是整条流水线不到 8000 行，你可以完整读懂并随意改。

下面这个函数原本写的是 `int64_t d = a - b; return (uint64_t)(d < 0 ? -d : d);`，
编译器发的是两条减法，再用第一条减法的标志位二选一：

```
sub  rax, rdx        ; a - b，直译模型会丢掉这组标志位
sub  rdx, rcx        ; b - a
cmovge rax, rdx      ; a >= b ? b - a : a - b
```

```
$ binrestore dec diff_corpus.dll --func c_absdiff
uint64_t c_absdiff(uint64_t a1, uint64_t a2) {
    return (int64_t)a2 >= (int64_t)a1 ? a2 - a1 : a1 - a2;
}
```

把它读成「`a - b` 的结果为负」在减法溢出时就错；把第二条减法的标志位当成条件，分支直接
反过来。`binrestore differ` 就是把两个版本喂同样的输入，这两种错都跑得出来。

---

## 安装

需要 Python 3.10 以上。

```powershell
git clone https://github.com/Neosync-Studio/binrestore.git
cd binrestore
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

脚本会建 `.venv`、装 `capstone` / `pefile` / `networkx`、注册 `binrestore` 命令并跑自检。

Linux / macOS：

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
binrestore selftest
```

国内网络可先设镜像再装：

```powershell
$env:PIP_INDEX_URL = "https://mirrors.huaweicloud.com/repository/pypi/simple"
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

---

## 命令

| 命令 | 作用 |
|------|------|
| `info` | 节区、入口点、导入导出 |
| `funcs` | 列出识别到的函数（地址 / 大小 / 指令数） |
| `dis` | 反汇编指定范围 |
| `dec` | 还原伪 C，单函数或批量 |
| `strings` | 提取数据段里的可打印字符串 |
| `xref` | 谁引用了这个地址 |
| `graph` | 导出 CFG 为 Graphviz dot |
| `differ` | 把还原出来的函数和原二进制放在一起盲调，比对返回值 |
| `selftest` | 跑内置回归样本 |

模型表达不了的指令不会悄悄消失：它在输出里留一条注释，同时整次运行的统计打到 stderr：

```
$ binrestore dec avx.dll --func avx_add
void avx_add() {
    // [WARN] Unmodeled instruction: vmovups ymm0, ymmword ptr [rcx]
    // [WARN] Unmodeled instruction: vaddps ymm0, ymm0, ymmword ptr [rdx]
    // [WARN] Unmodeled instruction: vmovups ymmword ptr [r8], ymm0
    return;
}

[Warning] 3 unmodeled instructions found (e.g., at 0x180001004). Semantic accuracy may be degraded. Use --strict to abort on unknown instructions.
```

加 `--strict` 就在第一条未知指令上直接终止，适合放进流水线：

```
Error: Strict mode enabled. Unmodeled instruction 'vmovups' encountered at 0x180001004. Aborting.
```

`--interactive` 默认关闭，脚本里永远不会弹提示：只有显式加上这个参数、且单个函数的未知指令达到十条以上，才会在打印该函数前问一次 `[y/N]`。

参数寄存器按容器决定：PE 是 Win64（`rcx, rdx, r8, r9`），ELF 是 SysV（`rdi, rsi, rdx, rcx, r8, r9`）。裸二进制没有容器，就按函数里第一个“先读后写”的参数寄存器逐函数投票；不想让它猜，直接指定：

```bash
binrestore dec dump.bin --mode raw --abi sysv --func entry
binrestore dec dump.bin --mode raw --abi-debug --func entry
```

第二条命令会打印投票总分和栈证据，识别错了不用改代码就能看到原因。PE/ELF 不投票，约定直接来自容器。

文件头既不是 `MZ` 也不是 ELF 时，auto 模式直接拒绝：

```
Error: Unsupported file format. binrestore only supports PE, ELF, and Raw binaries.
```

裸二进制仍然能用，但必须自己说明：`--mode raw`。

### 坏镜像

头被改坏的镜像不会让整次运行失败。加载器按级降级，并把自己丢了什么报到 stderr，救回来的镜像不会假装干净：

```
[Warning] loader: .text: raw size 0x99999 clamped to 0x200
[Warning] loader: header fallback: pefile found no sections
```

`info` 会打印实际处理这个文件的加载器（`pefile`、`pe-manual`、`pe-flat`、`elf-shdr`、`elf-phdr`、`raw`）：

- `pe-manual` — 节表读不出来或为空，按 40 字节结构手写解析，缺失的文件内容按上限零填充。
- `pe-flat` — NT 头本身就不可用，整个文件按基址映射成一块可执行区段。
- `elf-phdr` — 节头被剥掉，改用 `PT_LOAD` 段建区段；此时符号表也一并丢失。

有一种降级工具不再硬扛：节区的文件数据超出文件尾时，这个镜像是被截断的，缺失的代码字节是 0，
反编译出来只会是“看起来很像真的”的假代码。所有子命令直接停下：

```
error: damaged.exe is truncated: section data runs past the end of the file
       re-copy the file, or pass --ignore-truncated to decompile the salvaged image anyway
```

确实知道自己给的是残文件、就要抢救输出时，加 `--ignore-truncated` 显式放行。反过来那种情况是 PE 自己的头不可用：默认整个文件按 `0x400000` 平铺成一块 blob 并给一条 `headers unusable (...), mapped as flat image` 警告，加 `--strict-pe` 就把这种抢救变成退出码 1 的拒载。

典型用法：

```bash
binrestore info notepad.exe
binrestore funcs notepad.exe -n 30 --min-size 32
binrestore dec notepad.exe --func sub_140001cb4 --asm
binrestore dec notepad.exe --all -n 20 --out out/notepad
binrestore dec notepad.exe --func sub_140001cb4 --lang rust
binrestore dec notepad.exe --func sub_140001cb4 --lang py
# 单函数输出末尾会列出直接引用的全局变量；只读字符串附带内容
binrestore dec notepad.exe --func sub_140001cb4
# 需要把字符串内容直接标在使用它的那一行时加 --string-comments（默认关闭）
binrestore dec notepad.exe --func sub_140001cb4 --string-comments
# 需要把单次赋值的局部变量和常量折叠进使用点时加 --opt-copy-prop（默认关闭）
binrestore dec notepad.exe --func sub_140001cb4 --opt-copy-prop
# 每个函数的反编译时间上限（秒，0 = 不限）；同一个预算也管住函数发现阶段
binrestore dec notepad.exe --all --timeout 2
# 文件被截断（节区数据超出文件尾）默认拒载，要抢救时加 --ignore-truncated
binrestore dec damaged.exe --ignore-truncated
# PE 头本身解析不了时默认平铺加载；加 --strict-pe 改成直接拒载
binrestore dec suspicious.dll --strict-pe
binrestore xref notepad.exe --addr 0x1400270f0
binrestore xref notepad.exe --addr 0x140027600
# 数据地址会自动扫描全局读写；代码地址要强制扫描时加 --data
binrestore graph notepad.exe --func sub_140001cb4
```

裸二进制（shellcode、固件片段、手写样本）需要指定加载基址：

```bash
binrestore dec samples/loop.bin --mode raw --base 0x1000 --bits 64
```

---

## 擅长什么

- 函数发现三重兜底：符号/导出表、递归下降跟 `call`、序言特征扫描。即使是 strip 过的 release 版本也能拿到大部分真实边界。`--timeout` 在扫描阶段也挂上了截止时间，巨大的 `.text` 不会在预算被查询一次之前先耗掉几分钟。
- 控制流还原：基本块、支配树、自然循环，重建 `if / if-else / while / do-while`。
- 表达式折叠：寄存器搬运消失，`a * 2 + b` 保留为表达式而不是五条 `mov`。
- 循环变量实体化：循环内既写又读的寄存器变成真变量，循环体不会是空的。
- 栈槽、参数、全局、导入名都能还原。
- 浮点参数与返回值：没写过就被读的 `xmm` 寄存器按 Windows 的位置规则记成参数
  （`xmmK` 是第 K+1 个参数），签名叫 `float a3`；调试构建里参数在序言被溢出到栈上
  也照样认得出来；最后一次标量写落在 `xmm0` 而不是 `rax` 的函数，返回类型是
  `float`/`double`，`return *(float*)&xmm0;`。
- 死赋值不再输出：结构树上的逆向活跃分析会删掉后面没有任何语句读取的赋值，`rcx = a1; rcx = 0;` 只留一行，写过一次却没人用的局部变量也进不了伪代码。
- 未定义循环边界会标注：`while`/`for` 的条件读了循环之前没有赋过值的变量时，循环上方会打印 `// [WARN] r_rdi ... never assigned before the loop`，让断掉的定义到达关系可见，而不是被零初始化悄悄掩盖；`do`/`while` 的条件在循环体之后才判断，循环体里的赋值算有效。
- 参数按 ABI 识别而不是靠猜：SysV 的 `rdi`/`rsi`、Win64 的 `rcx`/`rdx`/`r8`/`r9` 只要先读后写就变成 `a1..aN`；ELF 的浮点参数是有类型的形参（`double half(double a1)`）；裸二进制按加权证据逐函数判定（参数寄存器读取 + Win64 的 home space、shadow space、栈实参偏移），`--abi` 可以一锤定音。SysV 混合签名按被调函数首次读取参数寄存器的顺序决定 `xmm0` 是 `a1` 还是 `a2`，所以 `f(int, double)` 和 `f(double, int)` 都不会错位；`--abi-debug` 会打印裸函数的投票明细。
- 帧指针函数和无帧指针的叶子函数都会还原栈传参：Win64 从 `[rbp+0x30]` 起依次是 `a5`、`a6`…，SysV 从 `[rbp+0x10]` 起接在寄存器参数之后。`rsp` 叶子帧只在函数前 16 条指令、且入口/顺序执行链未被分支打断时参与判定；跨基本块读到的槽位宁可保留为局部变量，也不猜成参数。只有首次访问是读取的槽位才会升级为参数，局部变量不会被误判，类型按访问宽度给 `uint8_t`/`uint16_t`/`uint32_t`/`uint64_t`，标量浮点加载则给 `float`/`double`。SysV 会带一行启发式提示。
- 只接受 x86-64 容器：32 位 PE/ELF、ARM ELF 在加载阶段直接报 `only x86-64 binaries are supported`，不会拖到 x86-64 提升器里才出现无意义错误。
- 导入桩按导入名命名：函数体是 `jmp qword ptr [rip + iat]` 的桩（带不带 `endbr64` 都算）直接叫 `puts`，调用方打印 `imp_puts(...)` 而不是 `sub_1800289e0(...)`。
- 符号修饰只影响显示：`Image.symbols` 保留原始名字并继续作为内部键，新增的 `Image.display_symbols` 只为展示解码常见 Itanium、MSVC 和 Rust 前缀；解码失败原样返回，不会猜出一个不存在的符号。
- 输出永远合法 C：结构失败时退化成 `label` + `goto`，绝不凭空编造分支。
- 坏 PE 容错：`pefile` 放弃时按 40 字节结构手写解析节表，`SizeOfRawData` 超出文件就夹到文件尾，节表为空也能给出可用镜像，连头都解析不了就退化成整文件平铺映射而不是抛异常。每一次降级都会留下一条警告 —— 唯一例外是节区文件数据落在文件尾之外，这种截断镜像默认直接拒载，除非显式加 `--ignore-truncated`；连头都解析不了的 PE 在 `--strict-pe` 下同样直接拒载。
- ELF 符号链路：所有 `SHT_SYMTAB`/`SHT_DYNSYM` 都解析，函数拿到真实名字和大小；`SHT_RELA`/`SHT_REL` 里 6/7 类型把 GOT 槽映射成导入；`.plt` 桩按它跳的 GOT 槽命名。剥符号的 `.so` 也能输出 `imp_puts(...)` 而不是 `sub_1360`。
- 密集 `switch`：走跳转表的间接跳转会被跟到每个目标（clang 的表里是相对表基址的偏移，
  MSVC 的表里是相对模块基址的偏移，表另有位移），还原成以 case 下标为值的 `switch`，
  case 的函数体会被找回来而不是丢掉。
- 指令覆盖：`lock` 前缀系列（`xadd`/`cmpxchg`/`and`/`dec`）、`sbb`/`adc` 的借位、
  SSE 搬运与运算（`movsd`/`xorps`/`addsd`…）、单操作数 `mul`、`cpuid`/`rdtsc`/`xgetbv`、
  `int 0x29`→`__fastfail`、`bnd` 前缀分支、`bt`/`bts`/`btr`、溢出位分支（`jo`/`cmovo`）
  都能还原成表达式或语句。
- 方向标志：`rep movs`/`stos` 会跟随 `std`/`cld`，反向拷贝渲染成调整过起始指针的调用，
  不会静默变成正向 `memcpy`。
- 跨块条件：编译器常把 `cmp` 放前一块、`jcc` 放后一块，还会用一个 `cmp` 喂两条分支
  （`cmp; ja L1; je L2`）；合并点现在也会在所有前驱标志一致时继承 `(cmp, carry, overflow)`。
- 虚调用保留槽位：`call qword ptr [rcx+0x10]` 还原成 `(*(a1 + 0x10))(a1)`，并附
  `// indirect call through a1 + 0x10`，调用图里能看到用了哪个槽，而不是裸 `(*fn_ptr)`。
- 比较按操作数宽度、分有符号/无符号：`cmp ecx, edx; jl` 输出 `(int32_t)a1 < (int32_t)a2`，
  `ja` 输出 `(uint32_t)a1 > (uint32_t)a2`。把 64 位参数拿来按 64 位比，是这类工具最隐蔽的谎。
- 除法两半都建了模：`div ecx` 同时写商和余数，后面的 `mov eax, edx` 输出 `a1 % 3`（原来直接丢失）；
  `movsxd rax, ecx` 从 32 位符号扩展成 `(int64_t)(int32_t)a1`（原来错成 `(int64_t)a1`）。
- 标量浮点：`cvtsi2sd` / `addsd` / `mulsd` / `sqrtsd` / `cvttsd2si` 走 XMM 寄存器的类型化视图，
  输出 `*(double*)(&xmm0) = sqrt((double)(int32_t)a1);`；`ucomisd` 按 double 比，
  `jp`/`jnp` 变成 `__builtin_parity((uint8_t)(a - b))`，`bswap`、`movd`/`movq` 的 GPR↔XMM 通道搬运也建了模。
- 打包 SSE 按指令名建助手：每条通道指令输出成一条同名调用 —— `cvtdq2pd` 变
  `xmm0 = __v_cvtdq2pd(xmm1)`，`psrlq` 变 `xmm0 = __v_psrlq(xmm0, 8)`，`paddd` 变 `__v_paddd(xmm0, xmm1)`。
  助手保留指令本身的操作数顺序和通道语义，所以数据流还在，也不会再把浮点打包加当成整数加。
  `pextrb`/`pextrw`/`pextrd`/`pextrq` 这类“从向量里抽一个通道到通用寄存器”的指令也算通道指令，
  输出 `__v_pextrw(xmm3, 2)`，抽取结果零扩展，不再退化成未知值。
  XMM 寄存器整体是一个 `unsigned __int128`，`*(double*)(&xmm0)` 就是它的低通道标量视图。
- `mul`/`imul` 两个半区都写：`mul ecx` 同时给出 `rax = eax * ecx` 和
  `rdx = __mulhi_u32(eax, ecx)`，后面的 `mov eax, edx` 才不会读到过期的 rdx。
- 移位的进位变成掩码：`shr eax, 5; sbb eax, eax` 是编译器造 `-(bit)` 的固定套路，
  现在把 CF 建模成“移出去的那一位”，整对输出成 `-(a1 >> 4 & 1)`。
- 控制字不再丢：`stmxcsr`/`ldmxcsr`、`fnstcw`/`fldcw` 落到 `mxcsr` / `fpucw` 伪寄存器，
  存取成对的保存/恢复能看见了。
- 初始赋值不再被吃掉：只有后一次写不读前一次的结果时才折叠，`x = a; x = x + 5` 两行都保留。
- 内联预算：值是按替换方式内联的，所以 `x = (x * 0x820) + (x >> 2)` 这类链每跑一遍长度翻倍。
  超过 96 个节点就落进 `t1`、`t2`… 临时变量。没有这条，`shell32.dll` 里一个 477 条指令的
  散列循环会长到 2^36 个节点，直接跑不完。
- 不会被“过期值”骗：实在无法还原的指令仍然输出注释，同时把它的目标标成未知（`unk_4011a3`），
  后面再读到它不会悄悄拿到上一次的旧值。
- 生成的 C 真的能编译：`dec --all --out DIR` 会顺带写出 `binrestore_prelude.h`（通道助手）
  和 `binrestore_globals.c`（全局存储）。`binrestore_globals.c` 为每个被引用的数据全局生成
  独立的对齐字节数组（函数文件里声明为 `extern unsigned char name[];`），并从镜像填充内容：
  字符串按解码出的精确字节加结束符生成；其余全局从所在节复制到该节下一个符号（最多 4096 字节；
  节内最后一个符号最多 256 字节），BSS 尾部补零。全局地址按 `&name` 输出，读写走对应宽度的
  指针视图，所以字符串、常量数组、可写标量和浮点全局都能往返，而不是原来的 `uint64_t` 零占位。
  导入槽和未映射地址仍保留 8 字节零占位。数据里保存的重定位指针不会重定位，每个全局也是各自
  独立的一份拷贝而不是共享的整节镜像，切片还有上限；这些情况仍需自行补齐字节或指针表。
  不跨越重定位的 `.rdata` / `.rodata` 8/16/32/64 位标量、32/64 位浮点常量（经
  `br_f32_bits` / `br_f64_bits`）、80 位 x87 常量（经 `br_f80_bits`）以及 128 位位掩码
  仍会直接折叠进表达式。从函数体看重建结果是代码等价的，但仍不是完整的数据重建。
  单函数输出仍然能看到只读字符串的文本，在 `referenced globals`
  页脚里，或者用 `--string-comments` 标在使用点。
  编译门把「反编译出来的每个 .c 都过一遍编译器」当成
  硬指标：`-Wall -Wextra -Werror`，告警即失败。四个 Windows 模块加两个 ELF 共享对象，4141 个文件、0 失败：

  | 目标 | 函数数 | 文件数 | 失败 | 耗时 |
  |------|--------|--------|------|------|
  | `msvcrt.dll` | 1520 | 1521 | 0 | 367 s |
  | `ucrtbase.dll` | 1200 | 1201 | 0 | 290 s |
  | `kernel32.dll` | 800 | 801 | 0 | 198 s |
  | `advapi32.dll` | 600 | 601 | 0 | 149 s |
  | ELF64 `.so`（zig + musl） | 6 | 7 | 0 | 2 s |
  | ELF32 `.so`（zig + musl） | 9 | 10 | 0 | 3 s |

  两个 glibc 二进制也按同一把尺子手工过了一遍：`dec /bin/ls --all` 写出 177 个文件、
  `dec /bin/cat --all` 写出 60 个，全部能过 `-Wall -Wextra -Werror`。补保留名之前，
  前者 5 个、后者 2 个过不去。

- `--lang rust` 或 `--lang py` 时，`--out` 改写 `.rs`/`.py`。这些是结构化伪代码：
  指针运算和强制转换保留 C 表达式，也不生成 prelude/globals 文件。x87 只对 C 后端建模：
  这两种语言都没有 80 位浮点，所以它们继续输出 `// [WARN] Unmodeled instruction:` 注释，
  而不是给一个能编译、但把精度截断的结果。

  两个 ELF 是用跑门的同一个编译器现编的，PE 和 ELF 两条链路都有真实端到端验证：

  ```
  zig cc -target x86_64-linux-musl -O1 -shared -fPIC t.c -o t64.so
  zig cc -target x86-linux-musl   -O1 -shared -fPIC t.c -o t32.so
  python scripts/compile_gate.py t64.so t32.so -n 500
  ```

  为走到 0 共修掉十五类真问题，归成六组：

  - 与 C 库重名的符号：定义或导入叫 `sqrt`、`strspn`、`isalnum` 会和编译器内建冲突，
    `strspn(a, b, c)` 这种多传一个寄存器参数的调用直接编译失败；统一改名为 `imp_*`，真名留在
    文件头注释里。ELF 里真的定义了 `vsprintf` 也是同一堵墙，所以冲突表补齐了
    `<stdio.h>` / `<wchar.h>` 的 varargs 家族。那张短名单还是漏的：`mempcpy`、`stpcpy`、
    `stpncpy` 同样是内建名，glibc 里定义了它们的二进制直接报
    `-Wbuiltin-declaration-mismatch`。现在不再靠手写猜——把 glibc 的 `libc`/`libm`/`pthread`
    全部符号逐个声明成 `unsigned long long NAME()`，gcc 判成内建的那些留下来（归一化后 512
    个）；同一轮还让调用 `setjmp` 的函数把局部变量声明成 `volatile`，这正是 `-Wclobbered`
    要的存储类。两件事由 `scripts/verify_compile_names.py` 盯着。
  - 局部变量零初始化：原来存在未初始化读取的 UB。调用 `setjmp` 的函数还差另一半：
    在调用之后写、在 `longjmp` 跳回来之后读的局部变量正是 `-Wclobbered` 报的那种，
    `volatile` 才是让「重新从内存读」成真的存储类。`/bin/ls` 里只有 `sub_de60` 一个文件
    挂在这上面。
  - 悬空标志与布局：`sub rcx, rdx; jle L; add eax, 10; jmp M; L: jns M` 是两路比较的
    正常输出。`jns` 读的是 `sub` 设的符号位，而 `L` 上面那一支以 `jmp` 结尾，`L` 根本不是
    它的 fallthrough——以前只按地址相邻就当作 fallthrough，于是不还原比较状态，`jns` 变成
    被丢掉的分支。`a == b` 时反编译结果返回 101，而二进制返回 1。现在 fallthrough 看终结
    指令，带过来的比较也保留自己的宽度，不再沿用它前一个块留下的宽度。这是
    `msvcrt.dll --all` 里最后三条未建模指令。
  - 一个槽位一个宽度：分析按指令宽度读寄存器，同一槽位会以 `uint32_t` 和 `uint64_t` 同时
    出现。现在局部变量按最宽的那次使用声明，而不是第一次：64 位比较撞上 32 位声明会变成
    「恒假」，`uint32_t v; v << 32` 在 C 里是 UB 也不是机器算出的值（操作数加宽）。
  - 字面量：`0x8000000000000000` 没有带符号 64 位类型（补 `ull`）、超过 2^64 拆成两段拼、
    低于 `INT64_MIN` 的负数手常量（极常见的 `0x7fffffffffffffff` 掩码被符号扩展就是这种）
    改印成补码十六进制，而不是编译器读成无符号的十进制。
  - 调用与括号：`pshufd`/`pshuflw`/`pshufhw` 的立即数是指令的一部分而不是第三个实参；
    自调用必须和本文件定义的函数原型对齐（少的补 0、多的截掉）；跳回自己入口的桩会变成
    无限递归，prelude 里按需静音；槽位解析失败时原来印出未声明的 `fn_ptr`；`a == b | c`
    合法但所有编译器都会告警，比较嵌在位运算下面统一加括号，混合符号比较补的 cast 也要
    括起来（cast 只作用于第一个操作数）。
  - `palignr` 立即数 ≥16 原来错返 0，而不是移出来的目标字节。

`scripts/prelude_check.c` 是编译门的另一半：把真正的 prelude 和 `<immintrin.h>` 放在一起编译，
逐个助手与它代表的指令做逐位比对（打包整数运算、通道移位、shuffle、`palignr`、六种转换、
各宽度的乘法高位，64 轮随机 + 越界/NaN 用例），输出 `3013 checks, 0 mismatch(es)`。

prelude 里还按需关掉了几条机械告警（未使用的标签/参数/只写变量、clang 的 `()` 弃用提示、
跳回自身的桩造成的无限递归、二进制自己就往空指针写的 store）。它们是寄存器模型的副产品
而不是缺陷；凡是会指向「算错值」的告警一条都没关。

实测（三个 Windows 二进制、全部函数）。下表计数含 thunk 和小于 16 字节的函数，
所以比 `dec --all` 默认写出的多（这三份分别是 289 / 233 / 1520 个）：

| 指标 | notepad.exe (298) | winmm.dll (380) | msvcrt.dll (1652) |
|------|-------------------|-----------------|-------------------|
| 有语句输出 | 100% | 100% | 100% |
| 无残留块（`if`/`while` 结构完整） | 82.2% | 83.2% | 74.9% |
| 仅注释兜底的指令 | 0 行 | 0 行 | 3 行 |
| `goto` 行数 | 686 | 1724 | 11830 |
| C 行数 | 15553 | 19519 | 138633 |
| 耗时 | 1.2s | 1.6s | 12.6s |

msvcrt 这一列最能说明问题：1652 个函数、138633 行输出，只剩 3 条注释，
而且全是标志位在别的块里设的条件跳转（`jns`、`jle`）和一条借位未知的 `sbb`。
上一轮同一次跑是 280 条，几乎全是 SSE。`kernel32.dll` 前 600 个函数现在只剩 1 条，
`shell32.dll` 前 1200 个函数 5 条 —— 后者是在修掉内联爆炸之后才跑得出来的。

这张表整体只覆盖 PE。同一条命令打在 glibc 的 ELF 上不按同一把尺子量，而且「仅注释兜底」
这一列根本看不到它：lifter 没有模型的指令输出成 `// [WARN] Unmodeled instruction:`，
数字打到 stderr。`binrestore dec /bin/ls --all` 与 `/bin/cat --all` 目前在 176 个和 59 个
函数里都报零条未建模指令——这是这两个二进制的结果，不是覆盖率声明。
那个 0 该读作「测过的这几个二进制里整数、SSE 与 x87 子集的表现」。

`goto` 这一列是上一条的代价：结构器证明不了形状的边，一律写成显式跳转，
因为悄悄丢边能换来更短更漂亮但算错的代码。能控制的是跳转周围的噪音：
紧跟在 `L:` 前一行、什么也不做的 `goto L` 已经折掉，连续跳到同一标签的条件
合成一条 `||`，函数体末尾那个 `return;` 不再和收尾的 `return;` 重复。

同一个输入，输出逐字节相同。这条不是白来的：寄存器集合、合并点、声明列表天然无序，
直接遍历它们会让同一个二进制的函数序言赋值每次都换个顺序。现在这类遍历都按一个
全序键排序（参数序号、栈偏移、名字），notepad.exe 的 298 个函数在四个不同的
`PYTHONHASHSEED` 下哈希一致。

## 差分执行

编得过只能证明类型对得上，证明不了算得对 —— 有很长一段时间，一个错的 `jl`
或一个建模错的 `sub` 编译起来完美无缺。`binrestore differ` 补的就是这一环：
把反编译出来的函数体和原二进制放在同一组输入下盲调，比对返回值。

它要求机器上有 C 编译器：`gcc`、`clang`、`cc`、MSVC 任意一个都行；一个都没有的话
`pip install ziglang` 就够了（这个轮子约 100 MB）——工具会顺着自己所在的解释器去找，不需要配 PATH。
`scripts/compile_gate.py` 同理。

```bash
zig cc -target x86_64-windows-gnu -O1 -shared -o out/diff_corpus.dll scripts/diff_corpus.c
binrestore differ out/diff_corpus.dll -n 0 --rounds 64
```

第一行需要任意一个 x86_64 C 编译器；`scripts/build_corpus.py` 会自动找一个并做同样的事。

```
screen  : 11 eligible, 669 skipped
          memory 224, vector 188, call 126, string op 75, not exported 24, indirect call 23, global 8, global write 1
run     : 11 functions x 64 rounds, 6.4s
          exact 64-bit agree : 11
          disagree           : 0
          skipped            : 0
OK: 11 function(s), 11 exact, 0 mismatch(es), 0 skipped
```

两边都超预算不算不一致。一个随机 64 位参数把循环推进没人能跑完的范围时，原函数和
还原出来的代码一样慢，所以单独拿同一组输入再跑一遍原函数，才能判定属于哪种情况。
只有单边慢才算到 lift 头上：

```
[SKIP] function d_rec timeout on both sides (0x13a0)
[SKIP] function d_tail timeout on both sides (0x13d0)

OK: 7 function(s), 5 exact, 0 mismatch(es), 2 skipped
```

加 `--explain` 会把被筛掉的函数逐条列出来，带上它命中的全部原因。一眼就能分清
语料太小是因为测试面不够，还是这些函数本来就不能盲调：

```
screen  : 1 eligible, 617 skipped
          memory 251, call 189, vector 90, global 69, indirect call 12, not exported 6
skipped :
          0x180001000 scope_shadow_1             692 bytes  call, global
          0x1800012c0 scope_shadow_2             987 bytes  call, global
```

未优化代码经常撞在这道筛上：栈保护的 guard 读取和 out-of-line 的 probe 调用分别
算 `global` 和 `call`，两者都是合法 C，但 harness 没法建模。想要覆盖率而不是精确度时，
用 `-O2`、不要开 sanitizer 去编语料。

只测能盲调的函数。参数是不是指针、要不要建内存模型，决定了一个函数能不能测。
筛在指令层做，而不是在 lift 之后的 IR 上：内联会把内存访问吃干净 ——
`__AdjustPointer` 读 `[rdx]` 的那条指令并进一条普通赋值后，body 里已经看不见访存，
只看 IR 会把它当成纯函数，传个假指针进去直接把进程打崩。被拒绝的：`call` /
间接 call / 尾调用、字符串指令、非栈基址的访存操作数、索引式 RIP 表、
`xmm`/`ymm`/`mm`/`k` 寄存器。栈槽放行，`lea` 不算解引用。第二层过一遍 IR：
全局必须是只读（ROM 或文件里为 0 的 `.bss`）且不被写；有除法时让输入避开 0。

为什么按四个宽度比。原型是猜的：`uint64_t f(uint64_t, ...)`。返回 `int` 的函数
`rax` 高半是未定义的，按 64 位比就会因为垃圾高位判错。所以每个函数在 64/32/16/8
四个宽度上分别比，只有四个宽度、所有轮次全一致才算 exact。

隔离。每个函数一个子进程（`python -m binrestore.diffexec --worker job.json`），
原型猜错导致段错误只损失一个函数，不会带走整轮。超时由第二个子进程单独跑原函数来裁定：
原函数也在同一个预算里超时，这个函数记 `skipped`，不算进 mismatch。worker 在轮次之间还会
检查 `time.monotonic()` 截止时间，父进程看门狗在超时后强杀整棵进程树（Windows 用
`taskkill /PID <pid> /T /F`），返回结构化的超时状态而不是挂死。

跳过会带原因：`original_unprobeable` 表示原侧在探测参数上崩了（例如 `atol` 这类收指针的
函数），没有可比较的结果；`known_unmodeled` 表示函数读了反编译器只保留占位值的
SSE/x87 状态字（`stmxcsr`、`fnstcw`）；`undefined_return` 表示没有任何指令写 `rax`，
裸 `ret` 交回的是调用方的旧寄存器。

符号撞名。导出名会和 harness 链接的 C 运行时撞车 —— `fpreset` 撞 mingw 的
`CRT_fp10.obj`。撞了的符号在生成的定义里整体改名为 `br_g_<addr>`，harness 保留自己的。

对齐填充。`nop` 和它的多字节形式是编译器塞的对齐填充，不是访存。指令筛选会跳过它，
带对齐填充的循环才留得在可测名单里。

语料是 `scripts/diff_corpus.c`：18 个手写的整数函数，覆盖 `switch`、嵌套 `if`、
`do/while`、旋转、混合宽度、`div`/`mul` 两半、符号扩展。它挣到了自己的位置 ——
下面每一条都是它（而不是编译门）抓出来的：

| 差分抓到的缺陷 | 位置 |
|---|---|
| 64 位 `jl`/`jge` 按无符号还原 | `lift._as_width` |
| `sub` 后的关系比较按结果建模，而不是按两侧操作数 | `lift._track_carry` |
| 合并点丢值，`abs`/`divmod`/`gcd` 直接返回 0 | `lift._merge_regs` |
| `div`/`mul` 的隐式写，寄存器实体化之后丢失 | `lift._store_reg_value` |
| 商和余数互相覆盖对方的输入 | `lift` 的 div 操作数固定 |
| `mov r8, rdx` 之后 `xor edx, edx`，把除数清零 | `lift._snapshot_dependents` |
| `rol`/`ror` 当成普通移位还原 | `lift` 的旋转处理 |
| 8/16 位写不截断寄存器其余部分 | `lift._store_partial` |
| 变量移位计数没有按宽度掩码 | `lift` 的移位掩码 |

诚实的边界：碰到内存的函数没法这样测，而真实模块里绝大多数都碰内存。
`msvcrt.dll` 里有 11 个函数合格，`ucrtbase.dll` 11 个，`kernel32.dll` 3 个。
合格的那几个是真的被验证过的 —— 这比编译门能说的话多得多。

## 长时间运行

`scripts/watchdog.py` 用来包住耗时的验证或编译命令。每隔 `--interval` 秒（默认 600 秒）检查
子进程是否还在、stdout/stderr 自上次检查以来有没有增长。有输出就打印
`[WATCHDOG] still running ...` 并弹出英文提示 `Still running, please do not close.`；整整一个
间隔没有输出就按卡住处理：杀掉整棵进程树（Windows 用 `taskkill /PID <pid> /T /F`，其他平台
向进程组发 `SIGKILL`），打印超时行，并以状态码 124 退出。

```
python scripts/watchdog.py --interval 600 -- python scripts/compile_gate.py libc.so.6 -n 3000
python scripts/watchdog.py --no-popup --report out/watch.json -- python -m binrestore dec module.dll --all
```

`--no-popup` 关闭桌面弹窗，供 CI 和测试使用；`--report PATH` 把
`{status, returncode|reason, interval, elapsed, pid}` 写成 JSON。Windows 弹窗是消息框，
Linux 有 `notify-send` 或 `zenity` 时用它们。`scripts/verify_watchdog.py` 覆盖持续有输出、
完全静默、先输出后静默和提前退出四类子进程。

`--stall-timeout 秒数` 增加独立于心跳间隔的立即静默停机：每秒轮询几十次，只要子进程
连续这么久没有任何输出，就立刻打印 `[WATCHDOG] stalled: ... stopping immediately`，
杀掉整棵进程树，在报告里写入
`{"status": "timeout", "reason": "stalled_no_output", "stopped": true}`，并以 124 退出。
它不会等到下一个 `--interval` 心跳点才检查。

`dec` 自身还有进程内进度看门狗：`--stall-timeout 秒数`（默认 120，`0` 关闭）由函数发现、
提升、结构化、命名和输出各阶段持续喂心跳；整段时间没有任何进展时，后台监控线程立即打印
`[STALL] no progress for ... during <phase>; stopping immediately`，可用
`--stall-report PATH` 写出诊断 JSON，并以 124 退出。即使程序卡死在没有任何 stdout 的阶段，
也能立即停止并说明卡在哪里。`scripts/verify_progress_watchdog.py` 同时验证直接 API 和
真实 CLI 卡死。

## 退出码

`binrestore` 成功返回 `0`；运行失败返回 `1`（截断镜像未加 `--ignore-truncated`、
`--strict-pe` 拒载、找不到函数、函数发现超时、`MemoryError`、`selftest` 失败、
`differ` 不一致）；用法、路径或格式错误返回 `2`（参数错误、不支持的格式、文件不存在、
`--llm` 未授权或缺 key）；镜像头损坏或 `--llm` 增强失败返回 `3`；`--strict` 遇到
未建模指令返回 `4`；`--strict-code-map` 有发现返回 `6`；Ctrl-C 返回 `130`。
`dec --stall-timeout` 检测到没有进展时返回 `124`；`differ` 在表格和 JSON 里给每个函数标
`ok` / `skip` / `timeout` / `error` / `crash`。
`scripts/watchdog.py` 正常时透传子进程退出码，整整一个间隔没有输出返回 `124`。

完整表格（含 `differ` 状态和验证脚本约定）见
[`docs/exit-codes.zh-CN.md`](docs/exit-codes.zh-CN.md) 与
[`docs/exit-codes.md`](docs/exit-codes.md)。

## 做不到什么

- 还原原始标识符名字、注释、宏 —— 编译期就没了。
- 精确撤销优化（内联、循环展开、指令调度）。
- 标志位在某个块里设置、却在有多个前驱的块里被测试的情况：汇合点能继承“大家都同意”的标志，
  但从远处块来的 `jcc` 仍然只能输出注释。
- `scas`/`cmps` 字符串比较：结果标志直接喂给后面的 `jcc`，目前保留成注释而不猜。
- 类型恢复（参数仍是 `uint64_t`）。
- 跳转表 `switch` 里表基址无法证明的情况、SEH / C++ 异常表、TLS 回调。
- 节头被剥掉的 ELF 没有符号名：`PT_LOAD` 兜底保得住地址，保不住名字。
- 把真实的 glibc ELF 反得像 PE 那样干净。上面那个 0 条注释是 Windows 的结果。
  x87 已经建模：`/bin/ls --all` 与 `/bin/cat --all` 在 176 个和 59 个函数里都不再留
  未建模指令，`scripts/verify_x87.py` 用 348 组参数把反编译结果和原版逐值对拍。
  状态字比较（`fcom` / `fcomp` + `fnstsw` + `sahf`）和 `fcmov*` 已建模；仍属刻意假设的
  是 `fistp` 按「向零取整」实现，这是编译器在 C 强制转换前设的控制字，不是程序自己选
  别的舍入模式时的行为。`--strict` 会把剩下的任何一条变成拒载，所以它不是默认。
- 加壳、OLLVM 混淆、VMProtect 虚拟化 —— 得先脱壳。
- ARM64 语义（目前只有基础反汇编）。
- MSVC 编不了生成的 C：寄存器桶用的是 `unsigned __int128`，MSVC 没有这个类型；请用
  GCC / Clang，且按 C11/C17 编译（C23 把 `()` 声明当 `(void)`，会拒绝那些参数个数未知的调用）。
- 差分执行只覆盖纯整数函数：凡是要解引用指针的，harness 里没有内存模型可依，
  真实模块里绝大多数函数在比对之前就被筛掉了。

一个二进制对应无穷多个源码，任何工具（包括 IDA）都只能给出一种合理的等价形式。

---

## 流水线

```
文件 -> loader -> funcs -> cfg -> lift -> structurize -> naming -> render -> C / Rust / Python
```

1. loader — PE 用 `pefile`，失败时两级手写兜底（手解析节表、整文件平铺）；ELF 手写解析（零依赖），
   含符号表、重定位、PLT 桩；统一按虚拟地址寻址，每次降级都记一条警告。
2. funcs — 函数发现，证据强的先用。
3. cfg — 切块、连边、算支配集、找回边。
4. lift — 寄存器近似 SSA；只有写内存才产生语句；`cmp`/`test` 变成待定条件，由后面的 `jcc` 消费；参数寄存器由容器的 ABI 决定（`.abi`），裸二进制则按函数里第一个先读后写的参数寄存器投票。
5. structurize — 重建 `if` / `else` / `while`；两臂的汇合点取「双方都能到的第一个块」，
   最多试几个候选，证明不了就写成显式跳转 —— 宁可难看，不可猜错。
6. opt — 结构树上的死赋值活跃分析 + 同宽强转折叠；取过地址的、喂给调用的值一律保留。
7. naming + render — 编栈槽号、命名函数，再交给 `lang.BaseEmitter`。
   `CEmitter` 保持冻结的 C 输出；`RustEmitter` 和 `PythonEmitter` 只改类型名、
   关键字和函数声明。`--lang` 只选择渲染器，IR 和所有分析阶段不变。

`binrestore differ` 复用同一条流水线跑导出表，然后把结果和原二进制放进子进程逐个比对。

详细原理（为什么“完美还原”不可能、折叠与实体化的具体规则、每个启发式的失效点）见
[`docs/architecture.md`](docs/architecture.md)（英文）或 [`docs/architecture.zh-CN.md`](docs/architecture.zh-CN.md)（中文）。

---

## 可选 LLM 增强

提升后你拿到的是 `v1 / v2 / r_rax`。想要语义化命名和注释：

```bash
export BINRESTORE_ALLOW_REMOTE=1
export BINRESTORE_API_KEY="sk-..."
export BINRESTORE_API_BASE="https://api.deepseek.com/v1"   # 可选
export BINRESTORE_MODEL="deepseek-chat"                     # 可选

binrestore dec target.exe --func sub_140001cb4 --llm
```

模型只被允许改名和写注释，控制流和算术不许动 —— 结果仍需人工核对。

这个通道是双重开关：只配 key 不会生效。没设 `BINRESTORE_ALLOW_REMOTE=1` 时，`--llm` 直接报错退出，而不是把你的二进制还原结果悄悄传到别人的接口上。

---

## 目录

```
binrestore/
├── install.ps1            Windows 一键安装
├── test_run.py            跑单个文件并打印完整记录
├── src/binrestore/
│   ├── loader.py          PE / ELF / raw 加载
│   ├── disasm.py          capstone 封装、寄存器归一化
│   ├── funcs.py           函数发现
│   ├── cfg.py             基本块、支配树、循环
│   ├── ir.py              表达式 / 语句 IR
│   ├── storage.py         数据范围、实体化字节与全局别名
│   ├── lift.py            指令 → IR（核心）
│   ├── structurize.py     控制流结构化
│   ├── diffexec.py        和原二进制做差分执行
│   ├── naming.py          命名 + 可选 LLM
│   ├── abi.py             Win64 / SysV 参数寄存器表
│   ├── opt.py             死赋值清理与强转折叠
│   ├── demangle.py        仅显示用的 Itanium / MSVC / Rust 名字解码
│   ├── emit.py            冻结的 IR → C 打印器
│   ├── lang.py            BaseEmitter + C / Rust / Python 适配器
│   ├── pipeline.py        串联
│   ├── progress.py        协作式进度看门狗与 [STALL] 停机报告
│   ├── cli.py             命令行
│   └── selftest.py        内置回归样本
├── docs/                  原理、退出码与参考文档（中英双语）
├── examples/              参考输出，每次发版前重新生成并对比
├── samples/               手写汇编测试样本
├── samples/verify/        对比验证用的 C 源码
├── scripts/audit.py       整个二进制的质量指标
├── scripts/audit_calls.py 找出输出里丢了调用的函数
├── scripts/build_corpus.py 编译 scripts/diff_corpus.c 供 differ 用
├── scripts/compile_gate.py 全量反编译 + 编译，统计失败
├── scripts/watchdog.py    每隔一段时间检查长命令；静默即视为卡住
├── scripts/verify_watchdog.py 测试心跳、立即静默停机、强杀与报告输出
├── scripts/verify_progress_watchdog.py 测试 dec --stall-timeout 与 [STALL] 报告
├── scripts/verify_recovery.py 编译 samples/verify，反编译并比对两侧
├── scripts/verify_abi.py 同一份探针编成 ELF 和 PE，核对两侧签名
├── scripts/verify_stack.py 核对 Win64/SysV 在 -O0/-O2 下的栈槽、宽度、
│                            局部变量、叶子分支和浮点槽位
├── scripts/verify_global_pointers.py 全局指针实体化、内部指针与别名渲染（PE）
├── scripts/verify_elf_global_pointers.py ELF 上同一组指针路径
├── scripts/verify_merge_mem.py 汇合块基址寄存器上的内存读取
├── scripts/verify_div_neg.py O0/O1 有符号/无符号除法与负数常量除数
├── scripts/diff_corpus.c  差分执行用的 18 个整数函数
├── scripts/regen_examples.py 用系统二进制重写 examples/*.c
├── scripts/smoke.py       把每个子命令跑一遍
└── out/                   还原产物（gitignore）
```

## 想扩展？

| 目标 | 改哪里 |
|------|--------|
| 支持更多 x86 指令 | `lift.py` → `_handle_compute` |
| 改进 `switch` 还原 | `structurize.py` → 加 cmp/je 链识别 |
| ARM64 语义 | `lift.py` → 加架构专用 handler |
| 换输出语言 | `lang.py`；新增 `BaseEmitter` 子类，`emit.py` 保持冻结 |

`ir.py` 是稳定接缝：只要 `Insn`、`Expr`、`Stmt` 形状不变，各阶段可独立替换。

## 代码风格

`src/` 和 `scripts/` 里每个文件都守同三条规矩，读者随便打开一个文件都知道去哪儿看：

1. 每个模块开头有 banner。文件第一段字符串是标题、`====` 下划线，再接一段说明这个
   模块负责什么、以及它故意不做什么：

   ```python
   """
   Control flow structuring
   ========================
   Turns the flattened CFG produced by `lift` back into nested if/while/switch.
   ...
   """
   ```

2. 每个函数都有 docstring。多数只有一行；凡是“代码看着像随便写的”地方，docstring
   讲的是为什么这样决定，而不是复述代码——为什么预算不退还、为什么 join 候选要试两次、
   为什么宽度要抬到 64 位。

3. 行内注释极少，说明文字全用英文。 模块顶部有 banner，每个函数有 docstring，代码本身
   保持连续，diff 不会为了注释措辞吵架。src/ 和 scripts/ 里没有任何中日韩文字（No CJK characters），
   保证全球开发者看到的 diff 完全一致。

输出逐字节可复现——同一个二进制、同样的参数，换 `PYTHONHASHSEED` 也得到同一个文件，
所以 `examples/` 里的对比才有意义。

---

## 合规

只对你拥有或获授权分析的二进制使用：自己编译的程序、开源软件、CTF 题目、
在实验环境下持有的恶意样本。

逆向商业软件、绕过授权校验、破坏技术保护措施在多数司法辖区违法，本项目不支持这些用途。

## 许可证

MIT，见 [LICENSE](LICENSE)。
