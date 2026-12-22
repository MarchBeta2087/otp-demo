<!--
SPDX-License-Identifier: CC0-1.0
SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>

To the extent possible under law, the creators of the fictional case
studies in this directory have dedicated all copyright and related and
neighboring rights to these narratives to the public domain worldwide
under the CC0 Public Domain Dedication (https://creativecommons.org/publicdomain/zero/1.0/).
These documents are FICTION: companies, institutions, devices, people
and events described are invented; any resemblance to real entities is
coincidental. Note the deliberate license split: code in this
repository is AGPL-3.0-or-later; the stories here are CC0 — reuse,
translate, adapt, commercialize freely, no attribution required. The
waiver and its fallback license are exactly CC0-1.0: patent and trademark
rights are not waived (CC0 section 4(a)); full text: LICENSE-CC0.txt.
-->

# 虚构案例集（CC0）

用五个虚构故事，检验一次性密码本的五个侧面。

这些案例是为 [OTP 未来展望](../OTP未来展望.md) 配的思想实验：展望文档
讲理论边界，这里讲"理论落到人和设备上会长出什么疤"。**全部情节均为
虚构**，公司与人物名字纯属想象，不构成任何产品承诺或历史陈述。

按时间线阅读：

| 案例 | 年代 | 检验的 OTP 侧面 |
| --- | --- | --- |
| [2033-无回信.md](2033-无回信.md) | 2033 | 密钥分发的物流学；垫对齐；偏移量同步失败＝密钥复用 |
| [2041-午夜诊所.md](2041-午夜诊所.md) | 2041 | 无条件门限托管（Shamir）；"现在收割、以后解密"的时代背景 |
| [2045-红白黑.md](2045-红白黑.md) | 2045 | 消费级 OTP 设备的接口设计；明文销毁的原子性（起源案例，设定忠实保留） |
| [2058-信风号.md](2058-信风号.md) | 2058 | 算力稀缺处的 OTP；密钥预算；完整性与完美保密的张力 |
| [2112-百年柜.md](2112-百年柜.md) | 2112 | 密钥长寿问题；计算安全会过期，物理托管不会因数学进展而失效——但载体自己会老 |

每个案例由两部分组成：**叙事**（发生了什么）与**设计点评**（它验证或
暴露了 OTP 的什么性质）。点评面向工程读者，与叙事中的虚构技术细节
不必一一对应。

再次声明许可边界：本目录内容 CC0-1.0；仓库其余部分
（代码与 `src/`、`tests/`、CI、其他 `docs/` 文档）AGPL-3.0-or-later。
