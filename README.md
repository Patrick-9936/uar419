# CVE-2026-143204-kernel4.19

[![Build](https://github.com/muling0721/CVE-2026-143204-kernel4.19/actions/workflows/build.yml/badge.svg)](https://github.com/muling0721/CVE-2026-143204-kernel4.19/actions/workflows/build.yml)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

CVE-2026-143204（TCP request-child / out-of-order queue UAF）在 **Linux 4.19 arm64** 上的移植与利用实现。

## 目标设备

- OnePlus 9R LE2100（Android 15 / API 35）
- 内核：`4.19.325-perf+` / arm64
- 触发方式：通过 Shizuku 以 shell（uid 2000）运行 `com.muling.uar419`
- 目标：严格 SELinux（enforcing）下获得 uid=0 shell，失败可退出、可重试，退出/进 shell 不异常重启

## 利用链概述

1. 经典 BPF `nlattr` filter + 4.19 TCP OOO/profile 竞争触发 `request_child`/OOO stale skb UAF。
2. `pipe_buffer` ring spray 获得 KASLR 泄漏，验证 `anon_pipe_buf_ops` 后计算 slide。
3. `kmalloc-512` 中的 fake `ipv6_txoptions`（`IPV6_2292PKTOPTIONS`，504 字节）承载 fake `sk_buff`：
   - SELinux 阶段：fake `skb.destructor = __sock_wfree`，`skb->sk = selinux_state - 0x17c`，`truesize = 0x100`，把 `selinux_state` 首 32 位 `0x01000100` 减为 `0x01000000`，清 enforcing 字节。
   - Root 阶段：fake `skb.destructor = install_exec_creds`，fake `bprm->cred = init_cred`，获得 uid=0 与 full caps。
4. **24576 次 fake option spray**（`FULL_QUEUE_COUNT = 24576`，4 CPU × 6144）提高目标页回收概率。
5. **FD keeper**：fork `setsid` 子进程长期持有危险 socket fd；父进程退出/execve 时不会触发损坏 socket 的 teardown，避免异常重启。
6. SELinux 阶段成功后把其全部 fd 交给 keeper 持有，父进程释放 fd 号，使 root 阶段仍能建满 24576 个 queue；root 成功后同样由 keeper 保 fd 并 exec `/system/bin/sh`。
7. **v4.14 优化**：`full_release_target_fclone_slab()` 将 post guards 从 `31→0` 逆序 drain，使目标 fclone slab 在最后一次 `recv()` 后才归还 buddy，紧接着进入 fake option spray，缩短后台 order-2 分配抢页窗口。

## 真机验证状态

| 版本 | 状态 | 说明 |
| --- | --- | --- |
| v4.13 (`versionCode 36`) | 已在严格 enforcing 下验证成功 | `SELINUX permissive=1 after stage 0` → root `stale purge done uid=0` → `RESULT root` → `id` 返回 `uid=0(root) context=u:r:kernel:s0`，无重启 |
| v4.14 (`versionCode 37`) | 已构建，待更多真机统计 | 仅把目标 slab 释放顺序改为逆序 drain，其余同 v4.13；APK 见 Releases |

已知约束：

- 符号地址、`DISTINCT_KASLR_MAX`、`selinux_state` 等常量针对本机 `kernel.bin`（4.19.325-perf+），其他内核需重新解析。
- `UID miss` / `SELINUX patch miss` 后失败 keeper 会继续持有大量 socket 与 kmalloc-512 对象，下一轮测试前应重启清掉。
- 严格模式下 selinux 阶段 UAF 命中仍受 slab 回收时序影响；v4.14 针对该窗口做了优化，但尚未有完整成功率统计。

## 文件

- `src/uar419.c`：v4.14 完整 native 源码（含打包/TLV 逻辑与利用主流程）

## 下载

APK 见 GitHub Releases。

## 构建

NDK 25.2：

```bash
TC=/path/to/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin
$TC/aarch64-linux-android26-clang -O2 -pie -pthread -Wall -Wextra -o uar419 uar419.c
$TC/llvm-strip --strip-all -o libuar419.so uar419
```

APK 仅作为 Shizuku shell 的 native 载体，将 `libuar419.so` 放入 `lib/arm64-v8a/`，`classes.dex` 负责通过 Shizuku 以 uid 2000 启动该二进制并回收日志。

## 使用与日志判断

安装 APK → 授权 Shizuku → 点击执行。每次失败后建议重启再试。

关键日志：

- 成功：`LEAK OK` → `SELINUX permissive=1 after stage 0` → `RESULT root uid=0 euid=0` → `id` 输出 `uid=0(root)`
- 普通失败（未重启）：出现 `FAIL reason=...` 或 `[!] 执行失败`，进程 rc=1 / 其他退出码
- 异常重启：日志突然截断，之后出现 `[Shizuku] binder 已连接`，本轮日志被保存为“上次运行日志（重启/崩溃前保存）”

## 许可证

MIT License，详见 [LICENSE](LICENSE)。

## 声明

本项目仅用于自有设备的授权安全研究、漏洞复现与内核调试，请勿用于未授权系统。