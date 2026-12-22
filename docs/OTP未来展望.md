<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
-->

# OTP 的未来：当所有赌局都输掉之后

> **文档性质**：思辨展望（speculative essay），不是路线图承诺。事实性论断
> 标注了出处或推导；情节推演均为虚构。技术边界与 [需求分析](需求分析.md)
> §5 的安全声明保持一致。
>
> **一句话立场**：现代密码学是一场关于计算复杂度的下注，而一次性密码本
> （OTP）是唯一不下注的那个。当我们设想 P=NP、量子计算或强人工智能攻破
> 现有防线时，OTP 的价值不会上升——它一直在那里；**上升的是"被迫诚实"
> 的人数**。

---

## 0. 楔子：两种安全，一种赌局

1949 年，香农证明了那个后来以他名字命名的定理：若密钥 (1) 均匀随机、
(2) 不短于明文、(3) 永不复用、(4) 不为敌所知，则密文关于明文的
条件熵等于明文自身的熵——`H(M|C) = H(M)`。敌手哪怕拥有无限的计算时间，
从密文猜出明文的概率与不看密文瞎猜完全相同。

注意这个证明里**没有任何**"分解大整数很难"、"求离散对数很难"、
"区分这个输出与真随机很难"之类的复杂度假设。RSA、椭圆曲线、AES、
格密码、哈希承诺……全部建立在"某类问题难以求解"的**赌局**上；
而 OTP 的安全性是概率论本身的推论。赌局会因庄家（数学或物理）翻牌
而输掉，推论不会。

后文按三种"翻牌"情形推演：P=NP 被构造性证明、量子防线失守、AI 攻破
数学假设。每种情形末尾附**工程注解**框，区分"数学上确实成立"与
"工程上会怎样"。

---

## 1. 若人类构造性证明了 P=NP：复杂度赌局清盘

**叙事推演。** 假设某天，一篇论文（很可能是人机合著）不仅证明了 P=NP，
还给出了显式算法：一个在 `n^3 log n` 步内判定任意 3-SAT 实例的机器。
形式化核对（比如用 Lean）在两周内完成。消息传开的那天，没有断电，没有
爆炸——但密码学界内部的人都知道，从这一刻起，**一切**基于单向函数的
协议已经死了，只是世界还要花十年才承认。

这个"已经死了"是严格的，不是修辞：

> **📐 工程注解（数学事实）**
> - 单向函数（OWF）存在 ⇒ P ≠ NP。逆否命题即：
>   **P = NP ⇒ 任何 OWF 都不存在。**
> - 单向函数是公钥加密、数字签名、哈希函数的密码学承诺、混淆、密钥
>   交换……的共同地基。OWF 不存在意味着这些原语**在标准模型下不可能
>   安全**——不是"还没找到攻击"，而是"安全性的定义本身无法满足"。
> - 连对称原语也未能幸免：把 AES 视为一个具体函数族，它的单向性只是
>   经验假设；OWF 不存在意味着**没有理由**相信任何高效可计算函数能
>   抵抗所有高效攻击者。攻击算法或许存在，只是暂未写出。

> **📐 工程注解（现实不会一夜崩塌）**
> - P=NP 是**渐近**陈述。`n^3 log n` 的 SAT 求解器对 2048 位 RSA 的
>   素因子分解未必实际可行（常数、内存、并行性）；若算法是 `n^400`，
>   世界可以在"理论上已输"的状态里再舒服地活几十年。
>   **但"构造性证明"这个前提把安慰剂拿走了**：显式算法的存在会让
>   工程化优化变成一场 races——AI 代理最擅长的恰是这种机械压榨。
> - 真正的死因往往不是定理，而是**信任坍塌**：一旦"数学上已无赌注可
>   下"成为公知，任何长期保密承诺（外交密档、病历、线人保护）都无法
>   再以计算假设担保；"现在收割、以后解密"的存量攻击变成确定性收益。

而 OTP 呢？**毫发无伤。**香农定理不引用 P、NP 或任何复杂度类。
敌手算力从多项式涨到可计算函数全集，`H(M|C) = H(M)` 依然成立。
世界上剩下的诚实加密只有两种：依赖**信息论**的（OTP 及其亲戚），
和依赖**物理定律**的（量子密钥分发等）。前者只需要熵，后者需要
光子和实验室。

---

## 2. 量子宫破：庄家换了物理引擎

**叙事推演。** 2029—2039 年（虚构时间线），逻辑量子比特纠错走向成熟。
第一台能跑百万门 Shor 电路的机器没有攻击银行——它做了一件更安静的事：
把 2016 年某个政府截获并归档的 TLS 握手还原成了一份 2014 年的内部
邮件。媒体把它称为"时光机攻击"。实际上没有时光机，只有"先存后解"
（harvest now, decrypt later）终于兑现。

> **📐 工程注解（量子对各类原语的真实影响）**
> - **Shor（1994）**：多项式时间分解与离散对数 ⇒ RSA / DH / ECC 全灭，
>   没有参数可救（密钥翻倍没用，因为攻击是多项式的）。
> - **Grover（1996）**：对对称密码与哈希只有**平方级**加速。AES-128
>   降级为约 64 位安全强度（不可接受），**AES-256 仍是 128 位**
>   （可接受）；SHA-384/512 同理。这不是猜测，是算法层面的定理。
> - 后量子密码（NIST ML-KEM / ML-DSA / SLH-DSA，2024 定稿 FIPS
>   203/204/205）恢复了防线——但注意：**它把赌局从"数论难"换成了
>   "格难"，仍然是计算假设**。历史上已有前科：McEliece 屹立 40 年，
>   而 HFE、NTRU 签名变体、SIKE（2022，经典计算即破）相继阵亡。
>   "后量子"三字不等于"无条件"。
> - OTP 与量子无关，正如与超算无关：它的证明不经过"某些函数难反
>   演"，只经过概率的加法律。

量子给 OTP 世界带来的其实更多是**礼物**而非威胁：BB84 一类的 QKD
让两个实验室之间可以持续、可检验地共享新鲜随机比特——第一次让
"密钥分发"这个 OTP 的阿喀琉斯之踵有了一条不依赖计算假设的补给线
（认证要用的那点初始密钥仍得由信使先送到——见下框）。

> **📐 工程注解（但 QKD 不是免费午餐）**
> QKD 需要**认证的经典信道**才能防中间人（对光子做
> Man-in-the-Middle）；认证本身要么消耗预先共享的秘密（一个小小的
> OTP 垫——循环依赖又回来了），要么依赖计算签名（赌局又回来了）。
> 此外 QKD 有距离、密钥率、设备侧信道（盲点探测器攻击已有实战
> 论文）三重工程天花板。信息论安全的地盘上，连"建立信息论安全"
> 都要从信息论安全支付启动资金。

---

## 3. 当 AI 攻破防线：对手不再睡觉

**叙事推演。** 没有人"宣布攻破密码学"。变化是渗透式的：2030 年代初，
自动化的格归约代理把 ML-KEM 的推荐参数在真实部署网格上压到
112 位以下；同年，一个从公开语料里学出来的模型给 AES 的某个
两轮降级变体找到新差分路径；再往后，审计代理在 TLS 实现的 C 代码
里以人类十分之一的成本量产内存破坏漏洞。防线没有被"证明死亡"，
而是被发现**到处都是破口**——就像过去二十年所有真实灾难一样，
破口不在数学里，在数学的**实现**和数学的**用户**中间。

> **📐 工程注解（AI 改变的是攻击经济学，不只是攻击技术）**
> - **实现层**：AI 审计/模糊测试/符号执行的边际成本趋近于零，
>   意味着"未被发现的后门与内存错误"不再是可依赖的运气。
>   代码越复杂、依赖越多，破面越大——这正是本项目坚持
>   *纯标准库 + 平台 CSPRNG、千行级 C* 的原因。
> - **数学层**：AI 代理擅长在巨大构造空间里搜索（自动微分/线性
>   密码分析、归约链拼装、Lean 辅助验证）。任何**尚未被机器搜过**
>   的假设，安全寿命都只是"还没轮到"。
> - **人层**：深度伪造让社会工程可并行、可个性化。一切"人类记住
>   的口令/助记词"都是高危资产。
> - **对 OTP 的镜像影响**：OTP 的数学面是零，AI 无从下手；但 OTP
>   把攻击者**挤**向了物理面——偷卡、劫车、胁迫、收买、供应链
>   植入、熵源后门。OTP 的每一次真实失败，都是管理失败。

> **📐 工程注解（熵，是 AI 时代最贵的原材料）**
> OTP 与"伪随机生成的一次性垫"之间隔着一道鸿沟：安全性证明要求密钥
> **均匀随机**。历史上熵源翻车连连（Debian OpenSSL 2008 把密钥空间
> 缩到 2^15；某 HSM 厂商的 RNG 状态可预测；Dual_EC_DRBG 的常数
> 疑云）。当 AI 可以批量挖掘实现缺陷时，"我们的随机数发生器看起来
> 没问题"不再构成信心。本项目把随机源钉死为操作系统内核 CSPRNG
> 并**拒绝降级**（FR-14~FR-18），就是在给这条鸿沟立护栏——它不是
> 全部答案，但它是可审计的答案。

---

## 4. 三轮清盘之后还站着的东西

把三种情形并排放：

| 原语 | 依赖 | P=NP | 量子 | AI 攻实现 | AI 攻数学 |
| --- | --- | --- | --- | --- | --- |
| RSA/ECC | 数论难题 | ✗ | ✗ | 视实现 | 可加速 |
| AES-256/SHA-384 | 结构假设 | ✗ | △(√) | 视实现 | 可加速 |
| 后量子格密码 | 格难题 | ✗ | ✗(未知难度) | 视实现 | 可加速 |
| QKD | 物理定律 + 预认证 | ✓ | ✓ | 视设备 | 无关数学 |
| **OTP** | **概率论** | **✓** | **✓** | **✓** | **✓** |

✓ 表示该威胁**不削弱其安全定理**（实现与物流另算——上表右侧两列
的"视实现"对 OTP 同样成立：密钥卡会丢，人会变节）。

OTP 是唯一对**算法性敌人**全绿的选项，代价写在需求分析里：1:1 的
密钥物流、严格的一次性、零认证、无密钥管理。这不是"更好的算法"，
而是一种**世界观**：把机密性的担保从"数学难题不会被解出"换成
"熵是真的、纸没被偷走"。前者的失效你无法察觉，后者的失效你至少
可以复盘。

---

## 5. 未来的真短板：OTP 是后勤学，不是数学

设想一个 OTP 复兴的世界，工程师要解决的清单（每条都真实存在对应
研究或事故）：

1. **密钥物流**：预共享垫的生成、押运、清点、核销。密钥消耗必须以
   "字节"计价并审计——一个偏移量对不齐，轻则解出一串噪声，重则让两段密文吃到同一段密钥流——那才是密钥复用事故（详见
   [虚构案例](cases/README.md)里的"无回信"）。
2. **认证**：香农定理只管保密。密文可被无感篡改（需求分析 §5.1）。
   信息论解法是 Wegman–Carter 消息鉴别码：同样无条件安全，
   **但要多消耗一小段新鲜密钥**——认证不是免费的，它只是便宜。
3. **门限托管**：纯 XOR 天然给出 (n,n) 分割——把密钥切成 n 张卡，
   齐了才拼得回；要 (k,n) 门限，Shamir 1979 的方案在有限域上也是
   **信息论**安全的，P=NP 世界照常工作。
4. **寿命与销毁**：密钥应比明文多活一次、少活永远。安全擦除在
   闪存与快照时代近乎形而上学——诚实的说法是需求分析 §5.5：
   Demo 的清零不是物理抹除。
5. **胁迫面**：OTP 把"攻破数学"替换成"攻破人"，但前者可以审计，
   后者只能设防（多人分持、死手开关、可否认销毁……都是军事故事
   了，此地不展开）。

**结论倒也不悲壮。** 更可能的未来是混合体：日常用后量子算法（计算
假设 + 快速轮换），高价值长期档案用 OTP（熵 + 后勤），QKD 在其间
做垫子补给。OTP 从"不切实际的完美"降格为"贵但诚实的最后一层"——
这恰好也是本项目作为 Demo 的定位：**让尽可能多的人亲手摸一遍这
层底牌，知道完美 secrecy 摸起来是什么手感，以及它在哪儿硌手。**

---

## 6. 延伸阅读（真实文献，非虚构）

- C. E. Shannon, *Communication Theory of Secrecy Systems*, 1949.
- P. W. Shor, *Algorithms for quantum computation*, 1994.
- L. K. Grover, *A fast quantum mechanical algorithm for database
  search*, 1996.
- J. L. Carter & M. N. Wegman, *New classes and applications of
  hash functions*（消息鉴别码）, 1979/1981.
- A. Shamir, *How to Share a Secret*, 1979.（信息论门限）
- NIST FIPS 203/204/205 (ML-KEM/ML-DSA/SLH-DSA), 2024.
- 本项目 [需求分析](需求分析.md) §5（安全声明与限制）、
  [虚构案例](cases/README.md)。

---

## English Summary

*Modern cryptography is a series of bets on computational hardness;
the one-time pad is the only construction that never sits at the
table. Shannon's 1949 theorem bounds an adversary with infinite
compute by probability itself. A constructive proof of P=NP would
refute the existence of one-way functions outright — collapsing every
primitive built on average-case hardness (key exchange, signatures,
and even our trust in block ciphers), while leaving the OTP
untouched. Fault-tolerant quantum computers kill RSA/ECC via Shor,
square-root-symmetrics via Grover, and merely *re-price* post-quantum
lattice schemes back into the realm of computational assumptions —
OTP cares about none of these. AI changes the economics of breaking
implementations and searching mathematical structure; OTP has zero
mathematical surface, so AI simply squeezes attackers onto its
physical plane: key logistics, entropy provenance, coercion,
destruction. The pad's real cost profile is logistic, not
mathematical: 1:1 key material, strict single-use, no integrity
(authenticity needs Wegman–Carter MACs — still information-theoretic,
but they eat a little more key), and unconditional threshold sharing
(XOR (n,n) or Shamir's field-based (k,n)). A plausible future is
hygienic: fast-rotating post-quantum schemes for the ordinary day,
OTP as the expensive, honest last layer for anything that must stay
secret for decades. That is exactly why this repository exists as a
demo: so that many hands know, first-hand, what perfect secrecy
feels like — and where it cuts.*
