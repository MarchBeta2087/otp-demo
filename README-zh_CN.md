<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
-->

# OTP Demo（一次性密码本文件加解密演示）

[English README](README.md)

一个小型**命令行演示工具**（纯本地 CLI，C99），用一次性密码本
（One-Time Pad，OTP）原理对文件做加密与解密：

- 加密：从密码学安全随机源生成与明文**等长**的全新密钥文件，与明文按字节
  异或得到密文；
- 解密：密文与同一密钥文件按字节异或，恢复明文。

> ## ⚠️ 本项目定位是 Demo，不适合用于生产（production）用途。
>
> 1. **密钥文件即明文等价物**：拿到密钥文件就等于拿到明文，保密级别必须与
>    明文完全一致。
> 2. **每个密钥只能使用一次**：密钥复用会直接破坏 OTP 的安全前提。因此
>    `encrypt` 每次都强制生成新密钥，工具刻意**不提供**“用已有密钥加密”的
>    模式。
> 3. **无完整性认证**：密文被篡改会静默地反映为明文对应位翻转，工具不检测
>    篡改；它不是 AEAD，不防伪造、重放与替换。
> 4. **不提供密钥管理**：密钥的保存、备份、轮换、销毁、分发均由用户自行负
>    责。
> 5. **不承诺安全擦除**：C 语言层面的缓冲区清零与删除文件只是“尽力而为”，
>    不等于物理介质擦除，也挡不住交换分区、日志、快照与备份。
> 6. **不防侧信道**：时序、缓存、功耗等侧信道攻击不在本 Demo 范围内。
> 7. **密钥只来自操作系统 CSPRNG**（Linux/类 Unix 的 `/dev/urandom`、
>    Windows 的 `BCryptGenRandom`）。平台没有安全随机源时，加密**失败退出**
>    （退出码 4），绝不退化为 `rand()` 或时间种子。

需要真实的文件加密能力时，请使用经过审计、持续维护的工具，如
[age](https://github.com/FiloSottile/age)、
[sops](https://github.com/getsops/sops)，或成熟库提供的
XChaCha20-Poly1305 / AES-GCM。

## 构建

需要 CMake ≥ 3.16 与 C99 编译器（GCC/Clang/MSVC，MinGW-w64 已实测）：

```sh
cmake -S . -B build
cmake --build build
```

产物为 `build/otp-demo`（Windows 上是 `build/otp-demo.exe`）。运行时无第三方
依赖：仅使用 C 标准库与平台安全随机 API（Windows 链接 `bcrypt`，
Linux/macOS/BSD 使用 `/dev/urandom`）。

## 使用

```text
otp-demo encrypt <明文文件> <密钥文件> <密文文件> [选项]
otp-demo decrypt <密文文件> <密钥文件> <明文输出> [选项]
otp-demo help
otp-demo version
```

选项：

| 选项 | 说明 |
| --- | --- |
| `--force` | 允许替换已存在的密钥/密文/输出文件。加密仍然总是生成**全新**密钥。 |
| `--block-size N` | 流式分块大小，1..16777216 字节（默认 65536）。内存占用恒为 `2·N` 量级，与文件大小无关。 |
| `-h`、`--help` / `-V`、`--version` | 帮助 / 版本（等价于 `help` / `version` 子命令）。 |
| `--` | 选项结束符：其后的参数一律按文件路径处理，即使以 `-` 开头。 |

示例：

```sh
$ ./build/otp-demo encrypt report.pdf report.key report.bin
otp-demo: encrypted 244912 bytes
otp-demo:   cipher : report.bin
otp-demo:   key    : report.key
otp-demo: WARNING: the key file is plaintext-equivalent; use it once, then destroy it.

$ ./build/otp-demo decrypt report.bin report.key report-copy.pdf
otp-demo: decrypted 244912 bytes
otp-demo:   plaintext : report-copy.pdf
otp-demo: NOTE: the key file was used once; destroy it now.
```

代码强制保证的行为：

- **等长约束**：`密文长度 == 密钥长度 == 明文字节长度`，密钥逐块取自 CSPRNG；
- **解密前长度校验**：密文与密钥长度不一致直接拒绝（退出码 5）；
- **防误覆盖**：目标已存在且未加 `--force` 时拒绝（退出码 3）；输入与输出
  指向同一文件时**始终**拒绝，即使加了 `--force`；
- **临时文件 + 成功后原子发布**：输出先写同目录 `<目标>.<pid>.<序号>.otp-tmp`，
  全部成功后才发布到位（POSIX 用 `rename()`/`link()`，Windows 用
  `MoveFileEx`），目标文件在新内容就绪前绝不被删除；未加 `--force` 时即便
  有并发抢注也会拒绝（退出码 3）；任何失败都清理暂存文件与半成品密钥，并
  返回非零退出码；
- **保密卫生**：所有报错只提路径，绝不输出密钥或明文内容；POSIX 下密钥文
  件以 `0600`（仅所有者可读写）创建。Windows 上工具会**尽力**为密钥文件加
  上仅所有者可访问的受保护 DACL（`D:P(A;;GA;;;OW)`），无 ACL 的文件系统
  （FAT/exFAT）只能告警并退回继承目录 ACL：**仍请把密钥文件放在仅授权给
  自己的目录**（右键 → 属性 → 安全，或 `icacls`）；
- **空文件**支持往返（空密钥、空密文）。
- **路径限制**：发布的 Windows 可执行文件内嵌 UTF-8 `activeCodePage` manifest，
  因此在 Windows 10 1903+ 上 UTF-8 文件名可端到端使用（更早系统仍按当前 ANSI
  代码页）。暂存后缀须容纳在平台上限内（未启用长路径时全路径 ≤260 字符；
  POSIX 单段文件名 ≤255 字节）；超限或不支持的名字会**安全失败**（非零退出码，
  不留半成品）。

### 退出码

| 码 | 含义 |
| --- | --- |
| 0 | 成功 |
| 1 | 命令行用法错误 |
| 2 | 输入问题（文件不存在/不可读） |
| 3 | 输出问题（已存在且未 `--force`、与输入同路径、不可写） |
| 4 | 无密码学安全随机源 |
| 5 | 密文与密钥长度不一致 |
| 6 | I/O 失败（磁盘、内存、重命名） |

## 测试

```sh
ctest --test-dir build --output-on-failure
```

- `unit`——零依赖 C 单元/集成测试
  （[tests/unit/test_unit.c](tests/unit/test_unit.c)）：异或逻辑、块大小解析、
  CSPRNG 健全性、路径同一性、加解密往返（空文件/跨块/1 MiB）、长度不一致拒
  绝、覆盖拒绝、**注入失败随机源并验证清理**（AC-05）、同路径拒绝；
- `e2e`——黑盒 Python 套件
  （[tests/e2e/run_e2e.py](tests/e2e/run_e2e.py)）：驱动真实二进制，按
  [docs/需求分析.md](docs/需求分析.md) 的验收标准 AC-01…AC-13 建立覆盖映射，
  含 100 MiB 大文件往返 + 运行时 RSS 采样（验证有界内存，NFR-03），以及
  “任何输出不得包含明文/密钥字节”检查。无法从外部诱发的 AC-05/AC-11
  失败关闭路径由 C 套件覆盖——发行二进制刻意不内置任何测试钩子。

## 延伸阅读（docs/）

- [docs/OTP未来展望.md](docs/OTP未来展望.md)——*如果 P=NP 被构造性
  证明、量子计算成熟、或 AI 攻破现有假设，OTP 为什么反而重要*：
  思辨叙事 + 严谨工程注解（香农、Shor/Grover、单向函数⇒P≠NP、
  QKD 的认证bootstrap、Wegman–Carter、Shamir 门限）；
- [docs/AGPL选型说明.md](docs/AGPL选型说明.md)——为什么选 AGPL：
  让用户能够从代码层面了解程序究竟如何运行；附义务速查表；
- [docs/cases/](docs/cases/README.md)——五个跨 2033–2112 年的虚构
  案例，把 OTP 放到实地场景里加压测试，含消费级加密装置"红白黑"
  （红卡明文、白卡密钥、黑卡密文）。**案例集以 CC0-1.0 让渡至公有
  领域**，可无条款自由转用、改编、商用。

## 目录结构

```text
src/        C99 源码：otp.h、main.c、otp.c、rng.c、pathio.c
tests/      unit/（C）、e2e/（Python）
docs/       需求分析.md ——需求与验收标准
            OTP未来展望.md ——思辨展望（中文，带英文摘要）
            AGPL选型说明.md ——许可证选型记录
            review/ ——2026-12 全仓审查报告
            cases/ ——虚构案例集（CC0-1.0）
.github/    CI 工作流（矩阵构建测试，tag 触发 Release）
win32/      应用 manifest（UTF-8 代码页）与资源脚本
CMakeLists.txt
CHANGELOG.md ——双语版本发布记录
REUSE.toml / AUTHORS.md ——机器可读许可分区、作者与贡献授权
```

## 许可证与 AGPL 合规

Copyright (C) 2026 MarchBeta2087。
本程序是自由软件，可在自由软件基金会发布的 GNU **AGPL-3.0-or-later**
条款下再分发和/或修改——唯一有约束力的授权文本是 [LICENSE](LICENSE)
（AGPL-3.0 全文）；[COPYING.txt](COPYING.txt) 是本程序的许可声明，载明
“或（由您选择）任何后续版本”的授予与仓库许可分区，两处不一致时以
LICENSE 为准。每个源文件均带有 SPDX 标识 `AGPL-3.0-or-later`。

- 分发本项目二进制（含修改版）必须按 AGPL §3–§5 提供对应源码；
- 本工具是**纯本地 CLI**，不作为网络服务运行，当前形态不触发 AGPL §13
  （“远程网络交互界面”条款）；**若你将其修改为具备网络交互**，必须向这些远
  端用户提供对应源码；
- 未引入任何与 AGPL-3.0-or-later 不兼容的第三方许可组件：仅依赖 C 标准库与
  操作系统提供的 CSPRNG API。
- **许可分区（有意为之）**：上述全部代码与技术文档为 AGPL-3.0-or-later；
  `docs/cases/` 的虚构案例集以 **CC0-1.0** 在法律允许的最大范围内让渡
  公有领域（无需署名；专利与商标不在让渡之列，CC0 §4(a)；让渡无效的法域
  适用免版税后备许可，§3；全文见 `docs/cases/LICENSE-CC0.txt`）——
  故事应当无拘束地流传，软件必须保持可审计。边界详见
  [docs/AGPL选型说明.md](docs/AGPL选型说明.md) §5。
