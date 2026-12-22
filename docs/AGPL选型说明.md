<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
-->

# 为什么是 AGPL：许可证选型说明

> **文档性质**：设计决策记录（ADR 风格）。对应需求分析 FR-29 ~ FR-34，
> 以及 README「许可证与 AGPL 合规」一节的展开。

---

## 1. 核心理由：让你能从代码层面知道它在做什么

选 AGPL-3.0-or-later 的初衷非常朴素——**加密工具的安全资格，来自它
可以被读懂**。

柯克霍夫原则说系统的安全性不应依赖算法保密；但工程现实里，真正
杀死加密系统的从来不是算法，而是实现与承诺的落差：虚报的熵源、
藏起的后门、"内部版本不一样"的发行物。用户无法验证承诺，承诺就
只是营销。AGPL 把"可以验证"钉成法律义务：

1. **源码随二进制**：任何人拿到 `otp-demo.exe`，有权同时拿到与之
   对应的完整源码（AGPL §6），本项目还额外用 CI 在 Release 正文中
   显式声明对应源码的下载地址。
2. **改进版也必须开源**： forks 与二次分发不得闭源（§5、§13），
   杜绝"基于本项目但没人读得懂它改了什么"的伪审计安全产品。
3. **网络服务堵口**：若有人把它包成在线加密站而不发布"二进制"，
   AGPL §13 仍要求向该服务的用户开放源码。GPL 会漏掉这种形态，
   MIT/Apache 则连"改进回馈"都不要求——对一个**安全演示**来说，
   这两种漏口都会让"你能读懂它"变成"你可能读到的是别人的魔改版"。

本项目自身也在配合这个初衷：仅依赖 C 标准库与平台 CSPRNG、千行
级代码量、失败即拒绝的策略、每个源文件带 SPDX 标识——**读得懂**
不是许可证的赠品，是代码自己挣来的。

## 2. 为什么不是 MIT / Apache-2.0

宽松许可让这段代码可以漂进任何闭源固件。对演示项目而言这不算恶意，
但它切断了第 1 节的因果链：一旦市面上出现"OTP 硬件加密盒，固件
据称源自 otp-demo"，公众将无从比对源码与行为。Copyleft 在这里不是
意识形态，是**可审计性的保鲜膜**。

## 3. 为什么不是 GPL-3.0

GPL 与 AGPL 的差异只在线上服务豁免。加密类小工具天然容易被包装成
"SaaS 加密站"销售，届时 GPL 允许闭源服务端魔改。AGPL 补上这块——
也为本项目"若未来增加网络交互"划出明确合规线（FR-33）。当前形态
是纯本地 CLI，**不触发** §13；这条线是为未来的自己立的。

## 4. 边界与义务速查

| 你想做的事 | AGPL 下的义务 |
| --- | --- |
| 本地自用、学习、改着玩 | 无任何义务 |
| 公司内部署（不分发、不对外服务） | 无源码开放义务 |
| 分发二进制（含预装设备） | 随附对应源码或书面报价（§6）；若装进“用户产品”（封闭设备），还须提供**安装信息**，让用户能把修改版重新装载并运行（§6 反 Tivo 条款） |
| 修改后分发 | 修改版整体继续 AGPL，标注变更（§5） |
| 魔改版对外提供网络加密服务 | 向该服务的用户提供源码（§13） |
| 在论文/视频里引用、截图、讲解 | 正常使用，不受影响 |

FAQ 式说明：AGPL **不**要求你把"用本工具加密的文件"开源；它管的是
程序本身。密钥与明文永远属于你。

## 5. 仓库内的许可证分区（混合许可）

本仓库是**单一仓库、两种许可**，分区如下，避免混淆：

| 路径 | 许可证 | 说明 |
| --- | --- | --- |
| `src/`、`tests/`、`CMakeLists.txt`、CI 工作流、本文档、需求分析 | AGPL-3.0-or-later | 代码与技术文档 |
| `docs/cases/` | **CC0-1.0**（公有领域让渡） | 虚构案例集是叙事作品，不是代码的衍生作品；以 CC0 发布，任何人可转用、改编、商用且无需署名——以 CC0-1.0 文本为限（专利与商标不在让渡之列，CC0 §4(a)；让渡无效的法域适用其免版税后备许可，§3）。全文见 `docs/cases/LICENSE-CC0.txt` |
| `LICENSE` | AGPL-3.0 全文（唯一有约束力的授权文本） | `COPYING.txt` 为本程序的许可声明，含 “or (at your option) any later version” 授予与分区说明；两处不一致时以 `LICENSE` 为准 |
| README 双语文档 | 文字部分 AGPL；其中链接指向按各自许可 | — |

分区原则：技术产物留在 copyleft 圈内保证可审计；叙事产物彻底放开，
因为故事的价值在于流传，而不在于传染性。**不得**把 `docs/cases/`
的内容当作代码引用进 `src/`——那是两个许可宇宙，跨界需双标 SPDX。

## 6. 一句话版本

> AGPL 保证"读得懂"这件事不会随分发而蒸发；CC0 保证"讲得开"这件事
> 不受任何条款牵制——各取所需，边界写清。

---

## English Summary

*AGPL-3.0-or-later was chosen for one plain reason: a crypto tool
deserves trust only to the extent its users can read it. Kerckhoffs
made secrecy of the algorithm unnecessary; reality made secrecy of
the implementation lethal. AGPL turns "you can verify" into a legal
invariant — binaries must ship with corresponding source, forks stay
open, and the §13 clause closes the SaaS loophole that GPL would
leave open for exactly this kind of tool (a local CLI today: §13 is
deliberately not triggered, and the boundary is documented for
future networked variants, FR-33). MIT/Apache would let this code
launder into closed firmware nobody can diff against. The repo mixes
two licenses with a bright line: all code and technical docs are
AGPL; the fictional case studies under `docs/cases/` are CC0
public-domain dedications — stories should travel without strings
(no attribution; subject only to CC0's own limits, sections 3 and
4(a)), while software must remain auditable.*
