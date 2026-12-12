# DSHZ — Deepseek Strata Hang Zip

一种新的压缩包格式与工具：跨平台（Android / Windows / Linux）、压缩快、压缩率高、
支持分卷、加密、恢复记录与恢复卷，并特别为「抗损坏」设计。

> 名字由来：`strata` 是作者的一个项目名，`hang` 是作者名字中的一个字；
> 另一个寓意：**DSH 开发的归档**（Deepseek Strata Hang Zip → dsh 开发的归档）。

---

## 特性（对照原始需求）

| # | 需求 | 实现 |
|---|------|------|
| 1 | Android 与 Windows 双端 | Rust 单代码库；发布 `aarch64`（Android，静态 musl）与 `x86_64`（Windows）二进制 |
| 2 | 压缩/解压速度快 | zstd 编码；解压速度比 LZMA/7z 快一个数量级 |
| 3 | 压缩率较高 | zstd 1–22 级可调，高级别压缩率接近 LZMA |
| 4 | 目录不作压缩对象 | 目录只出现在中央目录索引里，不生成任何数据帧（见 §格式） |
| 5 | 分卷 | 字节流切片分卷，每卷带自校验头，`name.dshz.001 …` |
| 6 | 加密 | Argon2id 派生密钥 + XChaCha20-Poly1305 逐帧认证加密；默认连文件名一起加密 |
| 7 | 恢复（RAR 式） | 恢复记录（Reed–Solomon 奇偶，`--rr`）+ 恢复卷（跨卷奇偶可整卷重建，`--rv`） |
| 8 | 不易损坏 | 每帧 xxh3 校验、中央目录校验、卷自校验、流头自校验、footer 双份 + 尾部定位标记 |
| 9 | 用途广泛 | 通用归档 + tar.dshz 流式管道（`--stream`），库与 CLI 双形态 |
| 10 | 参考其他格式源码 | 只**链接**宽松许可的现成库（zstd/xxHash/RustCrypto/RS），容器格式为本项目原创；详见 §合规 |
| 11 | 开源 + README 含提示词全文 | MIT 开源，提示词全文见文末 |
| 12 | 合法合规 | 见 §合规与参考说明 |

## 设计取舍说明（判断依据）

按「整体收益最大化」原则做的关键取舍：

1. **实现语言选 Rust**：一份代码同时覆盖 Android / Windows / Linux，无 GC 暂停、
   内存安全（显著降低「坏档」风险），交叉编译成熟。
2. **压缩算法选 zstd（BSD 许可）而非 LZMA**：解压速度比 LZMA 快约一个数量级，
   高级别压缩率只低几个百分点；对「压缩与解压都较快 + 压缩率较高」的整体收益最优。
   默认**逐文件独立压缩**（非 solid）：保住随机访问与恢复粒度，代价是许多小文件
   场景压缩率略低于 solid 模式——solid 模式列为 v2 计划。
3. **目录只进索引**：目录记录零数据帧，空目录/深层目录几乎零开销，直接满足需求 4。
4. **加密方案**：Argon2id（抗 GPU 暴力破解）+ XChaCha20-Poly1305 AEAD（逐帧认证，
   任意篡改都会被检测为损坏，进而可由恢复机制修复）。默认**连文件名加密**，
   比 RAR 默认（文件名可见）更强。
5. **恢复粒度**：恢复记录采用 512 KiB 符号、默认 4% 冗余，配合默认 4 MiB 压缩块，
   保证「任意单个块损坏必可修复」；冗余率可调（1–100%）。
6. **tar.dshz 判断：值得做**。本格式本来就是「数据在前、索引在尾」的布局，加一个
   流模式（禁止 seek）即可覆盖 `tar … | dshz create --stream -` 的管道场景，
   成本极低、收益明确，v1 就带上。
7. **恢复卷（.rev）**：按 RAR 的公开概念独立设计——按卷切片做跨卷 RS 奇偶，
   缺哪卷重建哪卷（连同卷头一起）。RAR 为专有软件，**未使用任何 RAR 代码**。

## 快速开始

### 构建

```bash
cargo build --release          # 本机
# 交叉编译：
rustup target add x86_64-pc-windows-gnu aarch64-unknown-linux-musl
cargo build --release --target x86_64-pc-windows-gnu     # Windows exe
cargo build --release --target aarch64-unknown-linux-musl # Android 静态二进制
```

### 常用命令

```bash
# 创建（默认 zstd-12）
dshz create backup.dshz ./my-files

# 更高压缩率
dshz create -l 19 backup.dshz ./my-files

# 加密（默认连文件名一起加密）
dshz create -p backup.dshz ./my-files

# 分卷（每个 100M）+ 2 个恢复卷
dshz create -v 100M --rv 2 backup.dshz ./big-dir

# 附 5% 恢复记录
dshz create --rr 5 backup.dshz ./my-files

# 查看 / 校验 / 解压
dshz list backup.dshz
dshz test backup.dshz
dshz extract backup.dshz ./out

# 修复损坏（自动使用恢复记录 / 恢复卷）
dshz repair backup.dshz

# tar.dshz 流式管道
tar -c ./my-files | dshz create --stream - > bundle.tar.dshz
dshz extract --stdout bundle.tar.dshz | tar -x
```

### 体积速览（默认参数）

- 压缩块 4 MiB，zstd 12 级（可用 1–22；**19 级及以上自动启用长距离匹配 +
  128 MB 窗口**，与 zstd CLI 高等级行为一致，配合 `--block 64M` 可接近
  tar.zst -19 的压缩率）
- 恢复记录：RS(255,k) over GF(2¹⁶)，512 KiB 符号，默认 4% 冗余
- 加密：Argon2id（64 MiB / 3 轮 / 1 并行）+ XChaCha20-Poly1305
- 校验：xxh3-64（帧 / 中央目录 / 卷 / 流头 / footer）

## 格式规范

完整二进制格式见 [docs/FORMAT.md](docs/FORMAT.md)（英文）。

## 纯 Java 库（无原生代码、无 .so、无外部二进制）

仓库内含 `java/` 模块：DSHZ 的**纯 JVM 实现**（open / list / extract / test /
create，支持分卷与加密），无 NDK、无 `.so`、无外部可执行文件——专门为在
Android / 桌面 App 中以 **git 子模块**方式源码集成而做：

- zstd：aircompressor（纯 Java）
- Argon2id：Bouncy Castle（纯 Java）
- XChaCha20-Poly1305 与 xxh3-64：按 RFC 8439 / draft-irtf-cfrg-xchacha /
  xxHash 公开规范自研实现，与 Rust 实现**逐字节互操作**
  （`tools/test-interop-java.sh` 双向验证：Rust 写 Java 读、Java 写 Rust 读，
  含加密与分卷）
- Java 11 字节码，依赖均为纯 Java，Android 可直接使用

### 作为 git 子模块集成（Android 应用示例）

```bash
git submodule add https://github.com/disbishxb/dshz-archive dshz
```

```groovy
// settings.gradle(.kts)
include(":dshz-java")
project(":dshz-java").projectDir = file("dshz/java")

// app/build.gradle
implementation(project(":dshz-java"))
```

```java
// 浏览 / 解压一个 dshz 归档
try (Archive a = Dshz.open(new File("/sdcard/x.dshz"), null)) {
    for (Entry e : a.entries()) {
        System.out.println(e.path + " " + e.rawSize);
    }
    a.extractAll(new File("/sdcard/out"), ProgressListener.NONE);
}
```

### 单独构建与测试

```bash
cd java && gradle build     # 13 个单元测试（含 RFC/官方向量与 Rust 对拍向量）
```

> 限制：Java 库暂不实现 repair（恢复记录/恢复卷的修复），损坏归档请调用
> dshz CLI 或 Rust 库完成修复；Java 端 list/extract/test 会完整校验所有
> 校验和并拒绝损坏数据。

## C FFI（.so / .dll / .a）

`cargo build --release` 同时产出 `libdshz.so` / `libdshz.a`（Windows 交叉编译
得 `dshz.dll`），头文件 [include/dshz.h](include/dshz.h)，导出
`dshz_create` / `dshz_extract` / `dshz_list` / `dshz_test` / `dshz_repair` /
`dshz_version` / `dshz_last_error`，供 C / C++ / C# 等语言原生嵌入，错误经
`dshz_last_error` 读取、panic 不跨 FFI 边界。

## 平台与二进制

| 平台 | 目标 | 产物 |
|------|------|------|
| Android | `aarch64-unknown-linux-musl` | 单文件静态二进制（Termux / adb shell 可用） |
| Windows | `x86_64-pc-windows-gnu` | 免安装单 exe（无 DLL 依赖） |
| Linux/本机 | 原生 | `cargo build --release` |

## 性能基准

在 8 核 aarch64 手机（Ubuntu proot 环境）上，38 MiB 语料（24 MiB 文本 + 代码 +
10 MiB 不可压缩数据），与 zip / 7z / tar.zst 对比：

| 工具 | 参数 | 归档大小 | 压缩 MiB/s | 解压 MiB/s |
|------|------|---------:|-----------:|-----------:|
| **dshz** | 默认（zstd-12） | 19.97 MB | **47.4** | **637** |
| **dshz** | `--level 19` | 19.77 MB | 4.0 | 598 |
| **dshz** | `--level 19 --block 64M` | **12.24 MB** | 7.5 | **610** |
| tar.zst | `-12` | 19.16 MB | 41.8 | 406 |
| tar.zst | `-19` | 12.24 MB | 5.4 | 365 |
| 7z | `-mx=9` | 12.24 MB | 6.8 | 290 |
| zip | `-9` | 24.58 MB | 26.4 | 138 |

结论：默认档以最高吞吐换接近 solid 的压缩率；`--level 19 --block 64M` 达到
LZMA 级压缩率（与 7z -mx9 持平），解压比 7z 快约 2 倍。
完整脚本见 [tools/bench.sh](tools/bench.sh)。

> 说明：默认逐文件压缩（非 solid）在大批量小文件场景下压缩率略低于 solid
> 打包，这是为随机访问与恢复粒度做的取舍；solid 模式已列入 v2。

## 开源与合规

- 本项目代码：**MIT** 许可（见 [LICENSE](LICENSE)）。
- 依赖库许可（全部为宽松许可）：
  - zstd（BSD-3-Clause）、xxHash（BSD-2-Clause）、
    RustCrypto chacha20poly1305 / argon2 / rand（MIT / Apache-2.0）、
    reed-solomon-erasure（MIT）、clap（MIT/Apache-2.0）等。
- 「恢复记录 / 恢复卷」借鉴 RAR 的**公开产品概念**，奇偶布局为独立设计；
  未复制任何专有代码，不构成侵权。

---

## 本提示词全文（原始需求）

> 请帮我开发一种新的压缩包格式 DSHZ（Deepseek Strata Hang Zip，strata 是我的一个项目名称，hang 是我名字里其中一个字；而且还有另一个寓意：dsh 开发的归档）。希望该格式满足以下要求：
>
> 1. 在 Android 与 Windows 双端均可使用；
> 2. 压缩与解压速度较快；
> 3. 压缩率较高；
> 4. 不将目录作为压缩对象，目录仅作为结构/索引信息记录，而不是被当作压缩单元处理；
> 5. 支持分卷；
> 6. 支持加密；
> 7. 支持恢复功能，指 RAR 压缩软件界面中那种恢复记录/恢复卷的能力；
> 8. 不易损坏；
> 9. 用途广泛；
> 10. 有需要的话可以参考其他压缩格式的源码，但是否参考、参考哪些、参考到什么程度，请按最终收益来判断；
> 11. 做完后开源到 GitHub，并在 README.md 中包含本提示词全文（包括本条要求及下述法律合规要求）；
> 12. 不得违反法律法规，例如不得侵权。
>
> 另外，是否需要针对 tar.dshz 这类包形式做适配，请根据最终收益来判断，不必预设为必须支持或必须不支持。
>
> 以上各项要求都希望得到满足；请按最终收益来确定权重，力求整体效果最大化。在方案设计时，如遇到取舍，请说明判断依据。

---

[![](https://img.shields.io/badge/powered_by-dsh-4D6BFE?style=flat-square&logo=deepseek&logoColor=white)](https://github.com/deepseek-ai/deepseek-harness)
