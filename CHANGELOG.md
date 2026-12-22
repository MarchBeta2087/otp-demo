<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
-->

# Changelog / 更新日志

本文件遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)
与 [Semantic Versioning](https://semver.org/lang/zh-CN/)。
This project adheres to Keep a Changelog and Semantic Versioning.

## [1.0.0] — 2026-12-22

首个正式版本：全仓库审查（C99 代码、测试与 CI、AGPL 合规、文档）完成并
修复全部发现问题。完整审查记录见 `docs/review/2026-12-全仓审查.md`。

### Added（新增）

- **原子发布**：输出暂存改为“只发布不破坏”——POSIX `rename()`/`link()`
  （无覆盖竞态）、Windows `MoveFileEx`；失败绝不删除既有目标。
  Atomic publish of staged outputs; the check-then-remove-then-rename
  window is gone.
- **Windows 密钥文件专属 DACL**：尽力写入仅所有者可访问的受保护
  DACL（`D:P(A;;GA;;;OW)`，链接 `advapi32`）；无 ACL 文件系统告警降级。
- **`--` 选项终止符**：以 `-` 开头的文件名可显式表达；
  `--block-size` 缺值不再静默失败。
- **常规文件校验**：明文/密文/密钥必须是常规文件（目录、FIFO、设备
  一律拒绝，退出码 2）。
- **解密完整性校验**：读取过程中密文/密钥被截断或增长时失败关闭
  （退出码 5/6），绝不产出悄悄变短的输出。
- 单测新增：严格十进制解析、RNG 4 KiB 分片边界、`otp_normalize`
  直接断言（`..` 逃逸、`MAX_PARTS` 溢出、精确缓冲区边界）、符号链接与
  悬空链接同路径判定、`otp_commit_tmp` 三种拒绝语义、超长路径、
  `--force` 目录目标不损毁旧数据等 60+ 断言。
- e2e 新增：逐用例隔离与超时、暂存残留扫描（FR-23）、并发 encrypt
  竞态、解密中途截断、只读目录、非 ASCII 文件名、MAX_PATH/NAME_MAX
  预算、Windows DACL 实际解析、`COPYING.txt`/CC0 许可证防回归断言。
- **CI 矩阵扩展**：新增 MinGW-w64 交叉编译腿（兑现 README
  的 “tested” 声明）、ASan+UBSan 腿；`setup-python` 固定 3.12；
  `ctest -N` 断言 unit 与 e2e 均已注册；非 MSVC 腿警告即错误；
  全局 `timeout-minutes` 与 `concurrency`；`dev` 分支纳入 push 触发。
- Release 加固：tag 必须等于 CMake `project VERSION`；产物名可寻；
  校验列表含 `COPYING.txt` 且要求每腿产物齐全；发布动作固定到提交
  SHA；Windows 二进制改静态 MSVC 运行库（免装 VC++ 运行库）。
- `docs/cases/LICENSE-CC0.txt`：CC0-1.0 官方全文随案例集分发。
- **Windows UTF-8 应用 manifest**：可执行文件内嵌 `activeCodePage=UTF-8`
  （Windows 10 1903+ 起窄字符 CRT 全链路 UTF-8，非 ASCII 文件名不再依赖系统
  ANSI 代码页）；MSVC 走 `/MANIFESTINPUT`，MinGW 走 windres + `-B` 遮蔽
  默认 manifest 注入，e2e 有字节级门禁断言。
- `REUSE.toml`：机器可读的 AGPL/CC0 分区；`AUTHORS.md`：作者与
  “入站=出站”贡献授权声明。
- CI 全矩阵（含 MSVC 腿）warnings-as-errors；截断竞态用例加固为
  16 MiB / 2 KiB 分块，时间敏感断言全部改为不变式。
- 本 `CHANGELOG.md`。

### Changed（变更）

- **许可证文书**：`COPYING.txt` 重写——此前为外来模板，含
  “developed as a library”“both licenses”、GPLv2/LGPLv2.1
  “aggregate” 行号引用等与本仓库（纯本地 CLI、单一 AGPL 授权）矛盾的
  残留；现为 AGPL-3.0-**or-later** 程序级声明，并明确 LICENSE 为唯一
  有约束力文本、`docs/cases/` 的 CC0 分区及 §4(a)/§3 固有限制。
- 全仓库 SPDX 统一：版权行改为 `2026 MarchBeta2087 <url>`（原
  2026-2027 无对应作品）；src/tests/CMake/CI 注入标准 AGPL 短声明；
  README×2 与 docs×3 补齐 AGPL SPDX 头；`需求分析.md` FR-29/FR-30/
  AC-09 措辞与实现对齐（SPDX 由 Should 升为 Must）。
- 暂存文件名含进程内序号：`<target>.<pid>.<seq>.otp-tmp`（README 与
  实现同步）。
- `otp_parse_size` 只接受严格十进制（拒绝前导空格、`+`、`0x`、指数）。
- `realpath()` 结果先入内部 PATH_MAX 缓冲再按调用方 `outsz` 拷贝，
  杜绝越界写；`otp_normalize` 组件数与输出长度均失败关闭，绝不截断。
- 文档修正（技术硬伤 13 处 + 叙事瑕疵 11 处，摘要）：统一“大假设坍塌”
  时间线（2045 篇）；双书破译改为“先异或得 P⊕P 再 crib-dragging”
  （2033 篇）；“红白黑”主机数据面只见红槽（2045 篇）；闪存失效机理
  （掉电截断/比特腐烂，而非坏块重映射位移）；信风号能耗量化改为
  每字节数百纳焦、密钥垫 4 TB→4 GB（19 小时光速延迟等正确数字保留）；
  “最远的耳朵”限定为“还在回话的”；百年柜载体统一为无供电玻璃刻片；
  香农定理引用、表格“列→行”、`§6 安装信息（反 Tivo）`补入 AGPL 速查表。

### Fixed（修复）

- `otp_fdopen` 失败泄漏描述符；`otp_unlink` 前 errno 被 fprintf 破坏。
- 2045 篇点评与叙事自相矛盾处（“什么都没丢”）、2112 篇“四十一倍密钥”
  改为“四十一份等长密钥垫”、展望“下表→上表”与“不依赖信使”限定。
- e2e RSS 采样假通过：采样线程失败不再记 PASS，改用内核记录的
  `VmHWM`/`PeakWorkingSetSize`，修复 ctypes 64 位句柄截断，无 /proc
  平台不再 1 ms 轮询 `ps`。

## [0.1.0] — 2026-12

- 初始交付：流式 OTP 加/解密 CLI（C99，零第三方依赖）；POSIX
  `/dev/urandom` 与 Windows `BCryptGenRandom` 双后端，未知平台失败关闭；
  等长校验、覆盖保护、同路径拒绝、失败清理；英文/中文 README；
  需求分析、AGPL 选型说明、OTP 未来展望、五篇虚构案例（CC0-1.0）；
  C 单测 + Python e2e；GitHub Actions 矩阵与 tag 触发 Release。

[1.0.0]: https://github.com/MarchBeta2087/otp-demo/releases/tag/v1.0.0
[0.1.0]: https://github.com/MarchBeta2087/otp-demo/releases/tag/v0.1.0
