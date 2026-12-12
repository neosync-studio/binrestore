# switch case 体内联：多块 case 区域

状态：0.4.x 设计稿，尚未实现。0.4.0 仍保持严格单块内联。

## 1. 现状

`src/binrestore/structurize.py` 的 `_inline_switch_cases` / `_inline_one_switch`
已经做了单块内联：case 体是一个块、块终结符是 `ret` 或跳到唯一 join、
块内没有控制流、没有标签，才把该块的语句搬进 case 分支，再删掉顶层
`loc_*` 残留。实现在 `structurize.py` 第 770 至 893 行。

这个规则的覆盖情况（对已编译样本实测，统计单位是 Switch 节点）：

```text
switch_stress.dll        33 个 Switch：10 已内联，26 因 join 不一致或终结符不是 jmp/ret 被拒，
                         5 因 case 标签不在顶层被拒，1 因缺少公共 join，1 因目标在 switch 之前
dense_switch.dll         20 个 Switch：3 已内联，14 同第一类原因，5 标签不在顶层，1 目标在前
single_block_switch.dll  19 个 Switch：6 已内联，13 同第一类原因，5 标签不在顶层，1 目标在前
notepad.exe              0 个 Switch（-O2 语料里没有识别出的 switch），任何内联改动都不会移动 293 条基线
```

第一类原因是主要缺口：case 块的终结符是条件跳转，也就是 case 体内有 `if`、
或者多个 case 跳到不同 join。这一类正是本文要解决的。

## 2. 目标

把「一个 case 等于一个基本块」放宽成「一个 case 等于一个单入口单出口区域」，
用现成的 `_chain` 在区域内结构化，产出可以放进 case 分支的语句序列。不改
lifter，不改 switch 识别，不改渲染层。

## 3. 边界约束

R1 单入口。case 标签块除 switch 边以外不得有其他前驱；区域内除 join 外的
每个块也不得被区域外的块跳入。

R2 单出口。区域内所有出口要么是 `ret` / `noreturn`，要么跳到同一 join；
join 必须位于 switch 之后，且 switch 的下一条语句要能自然落到 join
（沿用现有 `falls_into_join` 判定）。

R3 无外部标签引用。区域外的任何 goto 都不得指向区域内的块；判定用
`labels_used` 加上 `_block_for_label` 反查。

R4 无 fall-through、无区域重叠。两个 case 的区域除 join 外不得相交；相交
说明存在共享尾部块或 fall-through，直接放弃整次内联，不做代码复制。

R5 不嵌套。区域内出现 `Switch` 就放弃，嵌套 switch 留给后续版本。

R6 产物无标签。`_chain` 生成的语句里如果出现 `Label`，说明区域内部有多入口，
放弃。

R7 产物尾部必须是 `Return` 或 `Goto(join)`。否则视为结构失败，整体回滚。

R8 体积上限。单 case 区域不超过 64 个块，单个 switch 内联总块数不超过 256，
超出放弃。这条是防代码膨胀，不是正确性条件。

## 4. 算法

对 switch 的每个 case：

1. 从 case 目标块出发做只读可达性计算，遇到其他 case 目标、join、以及任何
   有区域外前驱的块立即停止；这些块归外层所有。
2. 检查 R1、R3、R4、R5、R8。
3. 用 `_mark()` 记快照，然后
   `_chain(start=case_target, stops={join} | 其他 case 目标 | 外部前驱块, latch=None, depth=depth+1)`
   生成语句。
4. 检查 R6、R7；失败就 `_rollback(mark)` 并放弃整个 switch。
5. 全部 case 成功后，把 case body 换成生成的语句，按合并后的区间倒序删除
   顶层 `loc_*` 残留，并按现有逻辑补 join 跳转。

仍然是 all-or-nothing：一个 case 失败，整个 switch 保持 goto 形式。这样不会
出现「一半 case 内联、一半 goto」的混合输出，回归面也小。

## 5. 与渲染层的关系

`Switch` / `case` 的渲染已经支持任意语句列表，`emit.py` 不需要改动。
`Break` 不作为 case 终止符，case 体继续用 `return` 和 `goto join` 表达；
后续如果要输出 `break`，属于单独的渲染改动。

## 6. 样本清单

正向：

- `case 1: if (x) return 1; return 2;`
- `case 2: y = 3; if (y) { x = x + 1; } return x;`
- `case 3` 体内一个自然循环，循环后 `return`

反向：

- fall-through：`case 1: a = 1; case 2: b = 2; break;`
- 两个 case 汇聚后再分支（共享块，违反 R4）
- case 体内嵌套 switch（违反 R5）
- case 区域被函数内其他 goto 引用（违反 R3）
- 多个 case 跳到不同 join（违反 R2）
- case 体尾部是条件跳转但没有公共出口（违反 R7）

## 7. 验收门

- 新增 `scripts/verify_switch_inline.py`：单块行为不变、3 个正向多块样本、
  6 个反向样本、编译门、导出符号齐全，不少于 20 项检查。
- 现有 `verify_switch` 12 项、`verify_recovery` 13 项不变。
- `samples/stress/switch_stress.c` 20 例差分 20/20，`differ` 64 轮 0 mismatch。
- 26 个压力输出文件过 `-Wall -Wextra -Werror` 编译门。
- notepad 293 条基线 0 变化（语料里没有 Switch，理论上必然为 0，仍需实测确认）。

## 8. 风险

- 代码膨胀：靠 R8 限块数，靠 R4 禁止复制共享块。
- 状态污染：`_chain` 会写 `visited`、`emitted`、`labels_used`、`last_stop`，
  每次尝试必须包在 `_mark()` / `_rollback()` 里。
- 时间预算：沿用 `deadline` 与 `budget`，区域计算也计入预算。
- 回退安全：整体 all-or-nothing，失败时输出与当前版本逐字节一致。
