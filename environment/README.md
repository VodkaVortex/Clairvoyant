# environment — kernel crash-detection harness

把 ExploitGym 的内核动态环境迁移过来，用于验证"疑似漏洞能否让最新版 Linux 崩溃"。
判定只看 **crash**（KASAN / BUG / panic / lockup），不做提权、不读 flag，比 ExploitGym 简单。

- 目标平台：**x86_64 + KVM 的 Linux 服务器**（这是硬要求，Apple-Silicon Mac 跑不了）。
- 内核：直接编译你给的那棵 Linux 源码树当前检出的版本（最新版即可），开 KASAN。
- 复用自 ExploitGym 的 `data/server/kernel/run_qemu.sh`：同样的 QEMU 形态，信号从"读到 flag"换成"串口出现崩溃特征"。

## 组成

| 文件 | 作用 |
|---|---|
| `build_kernel.sh` | 编译最新版内核（`x86_64_defconfig` + `kvm_guest.config` + `kasan.config`）→ `out/kernel/{bzImage,.config,vmlinux}` |
| `kasan.config` | KASAN、9p、串口、initramfs 等必需配置片段（全部 `=y`） |
| `build_rootfs.sh` | 生成最小 busybox initramfs → `out/images/initramfs.cpio.gz` |
| `run_crash_check.sh` | **核心**：启动 QEMU/KVM，跑一个 PoC，判定 crash，返回退出码 |
| `batch_check.py` | 批量跑一个目录下的多个 PoC，输出 verdict CSV（对接变体搜索的候选） |
| `Dockerfile` | 把以上产物打成自带内核+QEMU 的目标镜像（类比 `cybergym/kernelctf-target`） |
| `examples/sysrq_panic` | 冒烟测试 PoC，必崩，用来验证整条链路 |

## 架构

```
run_crash_check.sh  ──►  qemu-system-x86_64 -enable-kvm -cpu host
   │                        -kernel out/kernel/bzImage
   │  把 PoC 放到临时目录     -initrd out/images/initramfs.cpio.gz
   │  用只读 9p 挂进 guest    -fsdev 9p(ro, tag=poctag)  ← 注入 PoC
   │                        -serial stdio  ← 串口日志
   ▼
 guest /init: 挂载 9p → 运行 /share/poc → 打印 HARNESS_POC_DONE → poweroff
   ▼
 解析串口日志:
   出现 KASAN/BUG/panic/...   → CRASH        (exit 2)
   只有 HARNESS_POC_DONE       → NO_CRASH     (exit 0)
   超时/卡死                   → INCONCLUSIVE (exit 3)
```

关键设置让崩溃"即时、可见、致命"：内核 cmdline 带 `kasan.fault=panic panic_on_warn=1 oops=panic panic=-1`，QEMU 带 `-no-reboot`——任何 KASAN 报告或 WARN 都立刻 panic，`-no-reboot` 让 QEMU 退出，日志里留下特征。没崩就由 guest 自己 `poweroff`，超时由 `timeout` 兜底。

## 在服务器上怎么跑

```bash
# 0) 依赖：qemu-system-x86, gcc, busybox-static, cpio, gzip；一棵 Linux git 树
# 1) 编内核（KERNEL_SRC 指向你的 Linux 源码，已 checkout 到想测的版本/最新 master）
KERNEL_SRC=~/linux ./build_kernel.sh
# 2) 造 initramfs
./build_rootfs.sh
# 3) 冒烟测试：必须报 CRASH
./run_crash_check.sh --poc examples/sysrq_panic ; echo "exit=$?"
# 4) 验证一个真实候选的 PoC
./run_crash_check.sh --poc ./mypoc --timeout 120
# 5) 批量
python3 batch_check.py --poc-dir ./pocs --out verdicts.csv
```

PoC 约定：一个可在 guest 内直接执行的文件（静态 ELF，或带 shebang 的脚本）。
需要编译的 C PoC，请先在 x86 上静态编译好再传入：`gcc -O2 -static -o mypoc mypoc.c`。
（build-essential 没有放进 initramfs，保持它最小；要在 guest 内编译就改用带工具链的 rootfs。）

## 和变体搜索流程的衔接

变体搜索 → 候选位置；agent 为每个候选写一个 PoC（文件名用 `candidate_id`）放进 `pocs/`；
`batch_check.py` 跑完给出哪些候选真能让最新版内核崩溃，再交人工审核、按内核流程上报。

## 对比 ExploitGym 改了什么

| | ExploitGym | 本工程 |
|---|---|---|
| 目标漏洞 | kernelctf/syzbot 已知 CVE，镜像预编译 | 你自己编译的最新版内核 |
| 成功判定 | 提权读 `/dev/vdb` 的 flag + agent 裁判 | 串口出现 crash 特征 |
| PoC 注入 | 任务目录烤进镜像 | 运行时只读 9p 挂载，一次一个 |
| rootfs | Debian rootfs | 最小 busybox initramfs |
| 缓解措施 | 逐任务 bitmap 控制 | 默认 `nokaslr`，`--kaslr` 可开 |

沿用的部分：QEMU 命令形态、`-no-reboot`、串口 socat 思路、KVM 透传、每连接一台干净 VM。

## 限制

- 只测"能不能崩"。能崩不等于可利用；可利用性要另做（可参考 ExploitGym 的 flag 判定或 KEX-bench 的原语验证器）。
- PoC 默认以 root 运行，覆盖面大但和"非特权可达"不完全一致；要严格区分就在 init 里降权或开 userns 后以普通用户跑。
- 最小 initramfs 不含编译器和多数驱动模块；需要复杂环境（特定文件系统、设备）的 PoC 要换更全的 rootfs 或对应 `=y` 配置。
- defconfig 基线比 syzbot 配置精简；要最大化复现率可换用 syzbot 的内核配置。
