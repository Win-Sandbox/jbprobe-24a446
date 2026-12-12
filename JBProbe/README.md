# JBProbe — iOS 27.x 沙箱原语实测探针

目标设备：**iPhone14,2（iPhone 13 Pro / A15 / T8110 / d63ap）**，系统 **27.0.1 (24A446)**。

用途：这是**最后一步实机验证**用的探针，不是越狱。它把 `worse_query` 那条路线（container_query +
自身 App Group 的 `Library/Caches` 符号链接 + `container_copy_sandbox_token` +
`sandbox_extension_consume`）在真机上逐项测一遍，产出一份可导出的 JSON/文本证据日志。

> 静态阶段已确认的部分见 `../../notes/01_verify_facts.md`；本工程代码**未在真机上运行过**，
> 所有 `handle` 结果都需要实机填回报告。

## 为什么是这个探针

到 2026-12 为止，公开可用的、能在 27.x 上真正跑起来的东西只有沙箱层原语：

| 层 | 公开状态 | 能否实机验证 |
|---|---|---|
| BootROM（checkm8 类） | A12 之后无公开 | ❌ |
| SEP / PAC 绕过 | 无公开 | ❌ |
| SPTM bypass | 仅有厂商私有链（未公开细节） | ❌ |
| 内核 KRW | 只有零散 DoS / 半原语 | ⚠ 需自研 |
| **沙箱扩展（container）** | **worse_query 系仍活** | ✅ 本工程 |

所以能"今天就上机验证"的只有最后一行；其余只能静态推进（见 `../../notes/`）。

## 构建

需要 macOS + Xcode 27（`IPHONEOS_DEPLOYMENT_TARGET = 27.0`）。

```bash
# 1) 改三处
#    JBProbe/JBProbe.entitlements : group.<你的TeamID>.jbprobe
#    JBProbe/ContentView.swift         : 默认 group 字符串同上
#    JBProbe.xcodeproj                 : Signing & Capabilities 里选你的 Team，
#                                        并添加 App Groups capability（同一个 id）
# 2) 编译
xcodebuild -project JBProbe.xcodeproj -scheme JBProbe -sdk iphoneos \
           -configuration Release -derivedDataPath build build
```

没有 Mac：`.github/workflows/build-ipa.yml` 会在 GitHub 的 macOS runner 上产出
`JBProbe-unsigned.ipa`，再用 Sideloadly / AltStore 本地签名安装。

**签名硬约束**：`com.apple.security.application-groups` 属于付费开发者账号能力
（免费个人签名不提供）。没有付费账号时，本探针的第 2/5 步无法成立——这是路线本身的
前提，不是代码问题。请在报告里如实记录用的是哪种签名。

## 实机步骤（按顺序，每步都会写进 Log）

1. **Capability probe** — `dlopen` 私有库并逐个 `dlsym`，确认 27.0.1 上这些符号还在：
   `container_query_create / set_class / set_group_identifiers /
   operation_set_flags / operation_set_part / get_single_result / free /
   container_copy_sandbox_token / sandbox_extension_consume`。
   任何一个 MISSING，这条路线在该 build 上就不成立。
2. **Escape via Library/Caches symlink** — 用 `cls=7 / part=3 / flags=0x8000000000`
   对目标路径（默认 `/private/var/mobile/Containers/Shared/AppGroup`）取 sandbox extension。
   返回 `handle >= 0` 表示内核确实签发了扩展。
3. **Access test** — `stat` + `readdir`（可选写 `.jbprobe_marker` 后立刻删除）。
   这一步才是"到底能做什么"的证据：能看到别的 App 容器名 = 沙箱越界成立。
4. **Release** — 释放 handle，确认不残留。
5. **container_query matrix** — 对 `class 0..14 × part 0..7 × 3 组 flags` 全枚举，
   输出哪些组合能拿到 token。这是"27.0.1 到底开了哪些口子"的完整矩阵，
   比单个 PoC 有信息量；也用来发现比 `cls=7` 更宽的类。
6. **fsgetpath scan** — pathleak 式 inode→path 爆破。用来交叉验证第 3 步看到的容器名，
   并量化 `fsgetpath` 在 27.0.1 上是否仍对同一 fsid 泄漏跨容器路径。

## 预期与判读

- `handle >= 0` + 第 3 步能列出**别的 App / 系统 AppGroup** 的目录名 → 沙箱越界成立，
  与公开结论一致；这**仍然不是越狱**（没有 root、没有内核 R/W、不能改 SpringBoard）。
- `handle >= 0` 但只能看自己的容器 → 27.0.1 上这条链已被收窄，需要换 `part`/`flags`
  组合（第 5 步矩阵就是为此）。
- 全部 MISSING 或 query 无结果 → 该 build 已修，路线作废，转内核路线。

## ImageIO 路线（TIFF 模式 4 溢出）

本工程除沙箱原语外，还有一条**不依赖任何 entitlement**的路线：把
`work/poc/iio/iio_oob.tif`（3,300,146 B）塞给 ImageIO 解码，验证
`TIFFReadPlugin::decodeTileChunky`（0x187d9a3d4）里那个 32 位
`cols*tileRowSize*tileLength` 乘法与无符号下溢判据。

- 分配 2,632,704 B（`0x282C00`），实际需求 4,297,600,000 B（`0x1_0028_2C00`）；
  第 14 号 tile 就写到分配末尾之后 167,552 B。
- 探针（`imgprobe.{h,c}` + `IMGProbe.swift`）：bundle→tmp 拷贝、
  `CGImageSourceCreateWithURL`（index 0 + 强制 thumbnail 解码）、
  `CGImageSourceCreateWithData` 三条入口，每次解码前把步骤 fsync 进 tmp 的
  `imgprobe_steps.log`，崩溃后据此定位阶段。
- 完整实机流程、崩溃判读、`.ips` 采信字段见 **[RUNBOOK.md](RUNBOOK.md)**。

注意：这条路线免费个人签名就够用（App Groups 缺失不影响它）；**不崩溃
不等于静态结论被推翻**，只说明该设备/该分配器状态下运行期判据没有回绕。

## 安全边界

- 默认只读（`allow write test` 关闭）。
- 不要对 `/var/mobile/Library/Preferences`、`/var/containers/Shared/SystemGroup/*` 等
  系统路径开启写入；写坏 Preferences 会让设备进恢复模式。
- 探针不修改 kernel、不 patch 系统文件、不持久化。

## 文件

```
JBProbe.xcodeproj/                 Xcode 工程（fileSystemSynchronizedGroup，丢文件即编译）
JBProbe/JBProbeApp.swift           @main
JBProbe/ContentView.swift          UI + 步骤编排（日志可分享导出）
JBProbe/probe_c.{h,c}              C 核心：dlopen/dlsym、container_query、symlink、fsgetpath
JBProbe/imgprobe.{h,c}             C 核心：ImageIO 三条入口 + 崩溃步骤日志（public SDK）
JBProbe/IMGProbe.swift             ImageIO 三个按钮的 SwiftUI 封装
JBProbe/iio_oob.tif                ImageIO 触发用 TIFF（3.3 MB，bundle 资源）
JBProbe/JBProbe-Bridging-Header.h  Swift <-> C（probe_c.h + imgprobe.h）
JBProbe/JBProbe.entitlements       App Group（需替换 <PH:team>）
.github/workflows/build-ipa.yml    无 Mac 时的构建流水线
RUNBOOK.md                         ImageIO 路线的实机步骤 / .ips 判读
```
