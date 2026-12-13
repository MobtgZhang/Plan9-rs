# Rust Plan 9 跨架构审计与历史修复记录

## 2026-12-11 跨架构审计

**优先修复：** 统一调度器和进程表的所有权，保证 `rfork` 完整初始化后再发布进程；然后统一用户 ELF 的加载和页权限契约。八个架构都有构建或测试入口，但 CPU、固件、原生 ABI 和真机覆盖并不等价。

- **Rust 基线：** `7ca317153d9be414f30be514bc55cd712190fb92`。审计时工作树已有 `source/crates/libventi/src/conn.rs` 改动和未跟踪的 `push.sh`；本轮不评估、不修改这两处。本轮只改本文档。
- **9front 基线：** 用户指定仓库的默认分支 `master`，[`f08d63460bb34d656b2b695f61800888b1849b88`](https://github.com/rdbyk/9front/commit/f08d63460bb34d656b2b695f61800888b1849b88)，提交日期 2021-11-11。不是 9front 当前主线，也不是下文历史记录或本仓库 README 提到的发布镜像。
- **审计范围与证据：** 对照两边的构建目标、启动交接、每核状态、MMU/TLB、异常和用户态 ABI、`rfork` 与测试入口。P1 表示进程生命周期或核心正确性，P2 表示显著的兼容性或移植缺口。源码可见的限制、需动态验证的风险和已执行验证分别列出；不是对所有驱动或全量 Plan 9 用户态库的等价性认证。

### 9front 能作为哪些架构的直接对照

| Rust 目标 | 指定 9front 快照中的可比代码 | 不能据此推断的结论 |
| --- | --- | --- |
| `i386` / `x86` | [`pc` 构建](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/pc/mkfile#L1-L8)、[进程 MMU 切换](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/pc/mmu.c#L286)、[`INT 0x40` 系统调用入口](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/pc/l.s#L1062-L1064) | 当前 Rust 启动覆盖所有历史 PC 或提供原生 i386 硬件兼容。 |
| `x86_64` | [`pc64` 构建](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/pc64/mkfile#L1-L10)、[MMU 切换与回收](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/pc64/mmu.c#L459-L496)、[系统调用入口和返回](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/pc64/l.s#L903-L932) | 复用部分原生 ABI 等于 `pc64` 整体兼容。 |
| `aarch64` | [`bcm64` 的 Pi 3/Pi 4 构建](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/bcm64/mkfile#L1-L7)、[次核启动](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/bcm64/main.c#L134-L199)、[用户页表切换](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/bcm64/mmu.c#L489)、[SVC 处理](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/bcm64/trap.c#L182) | `bcm64` 有独立构建但未列入该快照 `sys/src/9/mkfile` 的聚合目标；Pi 平台也不是 Rust CI 的 QEMU `virt`。 |
| `riscv64`、`loongarch64` | 在该树的 [`sys/src/9`](https://github.com/rdbyk/9front/tree/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9) 无对应内核端口；只能对照 `port` 公共语义 | 不能用这份树证明两者的启动、页表或原生 ABI 兼容。 |
| `sparc64` | 存在 [`sparc64` 用户态目录](https://github.com/rdbyk/9front/tree/f08d63460bb34d656b2b695f61800888b1849b88/sparc64)，无对应内核目标 | 用户态目录不证明该树有 `sun4u` 内核。 |
| `mips64` | [`sgi` 的 Indy 配置，`objtype=mips`](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/sgi/mkfile#L1-L9) | 不是 Rust 的 MIPS64 小端 Loongson 平台。 |
| `power64` | [`ppc`](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/ppc/mkfile#L1-L8) 与 [`mtx`](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/mtx/mkfile#L1-L7) 均为 `objtype=power` | [`power64` 用户态目录](https://github.com/rdbyk/9front/tree/f08d63460bb34d656b2b695f61800888b1849b88/power64) 不证明存在 pSeries/PAPR 内核。 |

所有目标均可对照 9front 的公共代码：[`userinit`](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/port/userinit.c#L47-L77) 建立首进程及栈，[`fault`](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/port/fault.c#L143-L230) 处理段缺页并交给架构 `putmmu`，[`sysrfork`](https://github.com/rdbyk/9front/blob/f08d63460bb34d656b2b695f61800888b1849b88/sys/src/9/port/sysproc.c#L143-L229) 在 `ready(p)` 前设置完段、各类组和父子关系。对照的是这些接口的行为，而不是要求 Rust 复刻 C 的内部数据结构。

### 共性问题

1. **P1 · 进程表与调度器没有在 Rust 接口上约束可变借用。** [`scheduler()`](source/crates/kernel/src/sched.rs#L1285) 从同一个全局指针返回 `&'static mut Scheduler`，[`find_proc()` 与 `proctable_mut()`](source/crates/kernel/src/proc.rs#L4451) 又暴露长期的可变引用。[`Scheduler::fork`](source/crates/kernel/src/sched.rs#L874) 接收表内父进程的共享引用，又在同一调用中经表取得其可变引用；[`Box::leak` 后重新构造 `Box` 并继续持有引用](source/crates/kernel/src/sched.rs#L994) 也没有表达表项与队列引用之间的所有权边界。AMD64/MIPS64EL 的 [ticket gate](source/crates/kernel/src/smp.rs#L41) 确实串行化相关内核入口，但不能保证同一 CPU 内借用唯一，也不能让 API 强制引用不越过释放 gate 或回收表项的边界。未观察到运行时崩溃，不能据此断言存在可触发的跨核数据竞争。**建议：** 让表项、运行队列、退出与回收遵循同一锁和句柄协议；用受 guard 约束的借用，回收前检查 CPU/队列引用，不返回 `&'static mut`。
2. **P1 · `rfork` 在完成后续配置前就插入 `Ready` 子进程。** [`Scheduler::fork`](source/crates/kernel/src/sched.rs#L957) 设置 `Ready`、插入表并增加父进程 `nchild`；[`sys_internalrfork`](source/crates/kernel/src/syscall.rs#L799) 随后才处理 `RFCFDG`、名字空间、`RFREND`、`RFNOWAIT` 和 `RFNOTEG`。用户态调度直接扫描进程表中的 `Ready` 项，[并不依赖这里只为内核任务调用的 `ready()`](source/crates/kernel/src/syscall.rs#L1145)。若后置配置出错，没有同事务的回滚；当前 gate 可以防止受同一 gate 保护的路径在配置中途调度，故不能把早发布等同于已证实的跨核竞态。9front 将 `ready(p)` 放在初始化末尾。**建议：** 使用未发布的子进程对象，处理完所有可失败的步骤后一次提交表项、父计数和状态；覆盖失败时的引用与资源回收。
3. **P1 · ELF 装载器没有统一处理同页的 `PT_LOAD`。** [`Image::parse`](source/crates/kernel/src/userelf.rs#L74) 检查文件范围、虚址范围和入口所在的可执行段，但不核对页粒度重叠；[`map_elf_segments`](source/crates/kernel/src/init_loader.rs#L1278) 按段逐页重新分配并映射。不同段共用一个虚页时，按段重建页不能保留已装入的另一段内容和期望权限。当前仓库固定链接布局不代表外部 ELF 的布局都如此。**建议：** 先建立逐页加载计划，明确可合并与必须拒绝的情况，核对内容和最终权限后再安装页表。本轮未运行构造镜像或复现该行为。
4. **P2 · `threadcreate` 不等于 Plan 9 原生线程运行时。** [`sys_internalthreadcreate`](source/crates/kernel/src/syscall.rs#L4265) 在非 AMD64 目标和 AMD64 原生 Plan 9 进程上返回 `Enotsup`。AMD64 ELF 中同组多成员也仍有本文历史章节所述的 `Ebusy` 限制。**建议：** 将这个 Rust 扩展与 9front `rfork`/用户态线程库分别列出支持矩阵，先稳定共享地址空间的生命周期，再选择是否为其他目标实现该扩展。

### 八个目标逐项检查

| 目标 | 启动、页表和用户态审计结论 | 验收重点 |
| --- | --- | --- |
| **i386 / IA32** | `i386` 是构建别名，CI 使用 IA32 UEFI + QEMU `q35/qemu32`；`x86-compat` 则走 AMD64 内核，不可拿来替代 IA32。当前是两级、32 位非 PAE 页表；[`PteFlags::NX` 为零](source/crates/arch/src/i386/paging.rs#L39)，[用户映射写入 32 位页表项](source/crates/kernel/src/init_loader.rs#L749)。**P2：** 可以测用户/内核及只读边界，不应承诺硬件 NX；PIT 经 8259，未实现该目标的 SMP bring-up。 | 分开记录只读、用户/内核隔离、地址上界和原生 ELF32/a.out；保持 NX 为不支持，除非明确提供 PAE+NX 平台变体。 |
| **x86-64 / AMD64** | CI 有原生 ABI、设备和四核压力入口；源码已有 AP bring-up、TLB IPI 与确认等待。**P1：** 先处理上表进程表、`rfork` 和加载器；[`invalidate_page`](source/crates/kernel/src/smp.rs#L554) 在远端确认超时时断言结束内核，是故障恢复/诊断边界，不代表当前已观察到超时。 | 区分单核功能测试和四核并发回归；覆盖切换地址空间、远端确认、可安全回收页框的时机。原生和项目 ELF 分开验证。 |
| **AArch64** | 当前已知路径为 QEMU `virt`/UEFI；[`trap::gic`](source/crates/kernel/src/trap.rs#L665) 使用固定的 GICv2 地址，[PL011 驱动](source/crates/arch/src/aarch64/uart.rs#L11) 也使用平台固定基址。用户 PTE 会[转换为 UXN](source/crates/kernel/src/init_loader.rs#L173)，不是缺 NX。**P2：** 不能拿 `bcm64` 的 Pi 3/4 与次核启动给 Rust 背书；缺板级发现、非该 GICv2 配置和 SMP 的证据。 | 对支持的平台验证 EL/异常入口、IRQ 路由、用户页权限；决定支持 GICv3/额外板卡后，再引入固件描述和 PSCI/每核资源验证。 |
| **RISC-V64** | QEMU `virt`、S 模式、Sv39，主用户装载路径[显式设置或清除 X 位](source/crates/kernel/src/init_loader.rs#L192)，不能根据另一套分页辅助接口的 `NX=0` 判定用户 NX 缺失。**P2：** [`set_timebase`](source/crates/arch/src/riscv64/timer.rs#L19) 没有启动调用点，[`init_timer()`](source/crates/arch/src/riscv64/timer.rs#L34) 仍设定 10 MHz，非该频率平台的定时换算不正确；保存 hart ID 但公共调度器固定为 CPU 0。原生 a.out 是 9legacy `Y_MAGIC` 约定，不是该 9front 树的内核端口。 | 从实际固件传递路径取得 `/cpus/timebase-frequency`，验证非 10 MHz 下的 tick/休眠；另外验证 Sv39 页权限、`sfence.vma` 与 a.out 参数/返回帧。 |
| **LoongArch64** | `virt/la464`，直接映射窗口用于启动，用户页走独立页表；[加载器确实设置硬件 NX 位](source/crates/kernel/src/init_loader.rs#L214)。**P2：** [`plan9_aout` 未启用](source/crates/kernel/build.rs#L33)，只承诺 ELF；[测试对 QEMU 11 之前跳过 PNX 检查](scripts/boot-smoke.py#L217)，跳过不能记作权限验证通过。调度仍为单 CPU。 | 在能正确投递 PNX 的模拟器或目标硬件上把 NX 纳入必测；覆盖写保护、TLB refill 与从用户异常恢复；不要把无上游依据的原生 ABI 作为缺陷修复硬凑。 |
| **SPARC64** | 目标是 Open Firmware/`sun4u`，8 KiB 用户页；[汇编实现 IMMU/DMMU refill 及寄存器窗口 spill/fill](source/crates/kernel/src/arch/sparc64/boot.S#L177)，[用户根和陷阱暂存帧为单份全局对象](source/crates/kernel/src/arch/sparc64/boot.S#L493)。**P2：** 依赖单 CPU 假设；[native a.out 用 32 位 `Word`](source/crates/kernel/src/plan9native.rs#L56)，不同于该端口的 64 位 ELF。汇编与 OF smoke 不能证明任意原生用户程序兼容。 | 保留大端 ELF 与原生 a.out 的独立用例；覆盖 8 KiB 边界、寄存器窗口跨页、嵌套 user note、Sabre 中断及 DMA 路由。不应仅打开 `-smp` 就宣布多核支持。 |
| **MIPS64** | 本仓库实际目标是 [`mips64el-plan9`](source/build_tool/src/main.rs#L165)，QEMU `loongson3-virt` / `Loongson-3A4000`，不含大端 MIPS64。已有 SMP、[TLB refill 的读写和 XI 位设置](source/crates/arch/src/mips64/mmu.rs#L90)；[远端失效通过 generation 和轮询确认](source/crates/kernel/src/smp.rs#L130)，不是 AMD64 的 IPI 模型。**P2：** [CP0 Count 固定按 400 MHz 换算](source/crates/arch/src/mips64/timer.rs#L5)，超时设计绑定该平台；`N_MAGIC` 原生文件还依赖 [`.mips64` 后缀](source/crates/kernel/src/plan9native.rs#L230)，重命名会改变识别。 | 将 MIPS64EL 与未经支持的大端目标分开命名；验证计数回绕、实际 tick/超时、跨核自修改代码的 I-cache 同步和远端失效。原生位宽歧义在 ABI 说明中保留。 |
| **POWER64** | 实际是大端 `powerpc64-plan9` + OF/pSeries；[MMU 通过 `H_ENTER` 填充哈希页表](source/crates/arch/src/power64/mmu.rs#L77)，设备发现依赖 [pSeries OF/RTAS 属性](source/ofboot/src/pseries.rs#L12)。**P2：** 只支持该虚拟平台契约，不等于小端 `ppc64le`、裸机 PowerNV 或 Radix MMU；[用户根为全局对象](source/crates/arch/src/power64/mmu.rs#L50)，CPU ID 为 0。原生 a.out 目前以 fixture 为主要证据。 | 先验证 pSeries 哈希桶碰撞、切换/回收、RTAS/TCE DMA 与大端 ABI；若要增加其它 POWER 平台，应单独立项，不复用当前“已支持”声明。 |

### 验证优先级与边界

- **修复顺序：** 先修进程的所有权、发布与回收，并做 AMD64/MIPS64EL 并发回归；再覆盖 ELF 共页、IA32 页权限边界、RISC-V 时基与 LoongArch PNX；最后扩大固件、原生工具和真机矩阵。新增多核目标前，先实现其 CPU 标识、每核陷阱栈、抢占与页表失效协议。
- **CI 证据：** [矩阵定义](.github/workflows/validation.yml#L22) 有八个目标；[持续四核压力](.github/workflows/validation.yml#L106) 只有 AMD64 和 MIPS64EL。README [分别说明原生程序与汇编 fixture 的证据](README.md#L143)，不能用 fixture 推断全套 native 用户态兼容。每个目标建议独立记录构建、到达用户态、异常/页权限、原生 ABI、SMP、物理机器六项结果，不以 `boot-smoke` 一个绿灯代替。
- **本轮实测：** `cargo check --locked --target <triple> -p plan9-kernel --lib` 在 `x86_64-unknown-none`、`aarch64-unknown-none`、`riscv64imac-unknown-none-elf` 和 `loongarch64-unknown-none` 四个目标通过；i386、SPARC64、MIPS64EL 和 POWER64 本轮只做源码与构建配置审查。未重建或启动八架构镜像，未做真机测试。下方历史测试结果不可算作当前提交的新结果。

---

## 历史 P1/P2 修复记录（2026-12-10）

更新日期：2026-12-10  
检查基线：`b139187`，并包含本次工作树改动。  
范围：原审查报告列出的 P1/P2 项及其回归验证。

## 结论摘要

本轮已修复 syscall 槽位覆盖、rendezvous 链表数据竞争和交换结果丢失、假成功 sleep API、NTFS UTF-16 名称损坏、RAM rootfs 符号链接支持与 rootdisk 恢复，以及“只打印成功”的伪测试入口。符号链接在磁盘恢复时从持久化的文件类型权限位重建 link 类型，syscall 会保留“不支持”错误码。

**P1/P2 尚未全部彻底解决。** 本工作树已实现并在 x86_64 单核、四核 QEMU 验证 `threadcreate/threadexit/threadwait` 及 IPC syscall backend。此次继续修复异常退出 join 状态发布、join 中断撤销、join 环检测、leader 先退出时普通 wait 的组级匹配、exec/段映射变更限制和自定义线程栈 note 范围；并修正仅剩一个自定义栈线程时段变更被错误拒绝的问题。仍不能宣称完全闭环：同组共享地址空间变更在有其它成员时明确返回 `Ebusy`；SMP 进程表/成员状态没有统一锁协议；组级原子 exec 和其它架构 ABI 未实现。

旧 `sched_impl.rs`/`fiber.rs` 不充当运行时后端：上下文恢复、park/wake 与安全生命周期协议仍不足，因此未启用这些草稿。实际 IPC backend 由 `source/crates/cmd/src/ipc.rs` 显式绑定内核 rendezvous、信号量和 sleep syscall；内核 sleep、定时 semaphore 等待由单调时钟 deadline 轮询并在调度路径唤醒。通道现已实现有缓冲 FIFO、零容量直接交接、关闭唤醒和可取消多路 ALT，并由单核/四核 QEMU smoke 覆盖。原 `chancreate/chaninit/send/recv/nbsend/nbrecv` 和 typed helper 名称已恢复为 `T: Copy`、静态类型匹配的安全 API；不过 `Channel::e/s` 语义与旧运行时元素尺寸 API 不完全相同，原字段式 `AltEntry` 也未恢复，仍有兼容工作，不能视为可合并收尾。

内核侧每个 `Proc` 保存独立 `user_frame`，线程共享地址空间根引用，join 支持阻塞、退出状态回收和嵌套等待。QEMU smoke 覆盖参数传递、共享数据、状态返回、重复/嵌套 join、IPC 交换、park/wake、超时和 note 中断。Rendezvous 不再忙等；但 `Rendez` 仅支持一个 waiter，wake 不积存，调用方需自行同步条件。SMP 数据结构仍缺统一生命周期同步协议。

## 线程 ABI 与当前边界

- `threadcreate(entry, arg, stack, stack_size)`：`entry` 和 `arg` 是用户虚拟地址/数值参数；`stack..stack+stack_size` 是调用方预先映射、可写且不与本线程组其它活动线程栈重叠的用户栈。内核检查加法溢出、用户地址范围、可写映射和入口映射权限，按目标 ABI 对齐栈顶并将 `arg` 放入首参数寄存器。成功返回线程 ID；失败返回既有负 errno。线程入口必须显式调用 `threadexit(status)`，不允许从入口函数直接返回。
- `threadexit(status)`：`status` 只接受 `0..=i32::MAX`；退出线程不返回。退出线程的用户栈由调用方管理，内核不解除映射。若退出的是线程组最后一个线程，则按普通进程退出路径结束该进程并向父进程报告状态。
- `threadwait(tid)`：只等待同一线程组的正线程 ID；返回被等待线程的非负退出状态。每个 TID 只允许成功 join 一次；重复 join 或未知/已回收 TID 返回 `Enochild`。有未 join 的已退出线程记录时立即回收并返回；否则将调用线程阻塞至目标线程退出。收到中断/退出 note 时按现有 syscall 约定返回 `Eintr`。
- 线程 ID 使用内核全局唯一的进程 ID 分配器，不在组内回绕复用；调用权限通过线程组身份校验，防止等待其它进程的线程。
- 同组仍有其它活动成员时，exec、brk、segbrk、segattach、segdetach、segfree 返回 `Ebusy`，避免共享页表和逐成员元数据分叉；这是限制，不是组级原子 exec/映射更新。仅余单成员时可 exec 或改变段映射，即使该成员由 `threadcreate` 创建且持有自定义线程栈；exec 清理旧线程栈及组身份。
- 目前只有 x86_64 ELF 开放 `threadcreate`；其他架构及 native Plan 9 a.out 返回 `Enotsup`。线程栈映射由调用方管理，所有相关线程退出前不得释放或复用。

## 已修复

### P1：线程系统调用号重复，分发表覆盖

- `source/crates/kernel/src/syscall.rs` 将扩展 `THREADCREATE`、`THREADEXIT`、`THREADWAIT` 编号放到现有编号范围之后的 84、85、86，并将 syscall 表长度更新为 87；既有 0–83 编号保持不变。
- 处理器不再被同一数组槽位覆盖。添加编号唯一性及表长度回归测试。
- 注：原报告对 `WSTAT` 的担忧不准确；本仓库 `WSTAT` 是 20，并未与 31 冲突。

### P1：内核线程 syscall（x86_64 已验证，跨架构未完成）

`threadcreate/threadexit/threadwait` 使用扩展 syscall 84–86；内核实现独立用户帧、共享根页引用、用户栈范围检查、退出状态缓存和阻塞 join。异常成员退出走统一状态发布/回收路径；join 链检测环并返回 `Einval`；note 中断会撤销 join 预留以允许重试。普通 `wait(pid)` 按组 leader PID 匹配，leader 先退出时仍能等到最后成员退出。note frame 写入和恢复受当前线程自定义栈范围约束。每组最多 128 个活动/未回收线程身份。新增定向烟测覆盖 join 中断后重试及 leader 先退出后的父进程 wait。

同组有其它活动成员时，exec 和改变段/映射元数据的 syscall 返回 `Ebusy`；这避免不安全更新，但不等价于全组 exec 或共享元数据实现。PID 回绕后的身份代际及统一 SMP 生命周期同步仍需解决。

### P1：IPC rendezvous 链表竞争及交换状态错误

- `source/crates/ipc/src/rendez.rs` 为插入、匹配、移除、打断及计数操作增加同一把锁，避免对链表和 `RThread` 普通字段的无同步读写。
- 匹配方把传入值写入等待线程独立的返回字段，再标记其就绪并移出链表；等待方观察到完成后取回对端值。此前唤醒者先移除等待者，等待方随后可能永远找不到匹配项的问题已修复。
- 添加双线程值交换及队列清空测试。
- 当前 IPC backend 经 syscall 进入内核 rendezvous：未匹配者阻塞，匹配后返回对端值并唤醒；单核/四核 QEMU smoke 均覆盖。`fiber.rs`/`sched_impl.rs` 的自定义 fiber 草稿仍未接入。
- 补充：用户态通道与自定义 fiber 属不同路径；通道目前使用安装的信号量 backend 阻塞等待。调度器唤醒发生在释放 selection 锁及 channel 状态锁之后，避免接收方重入时与持锁方死锁。
- 限制：用户态 `Rendez` 仅支持单 waiter，wake 不缓存。通道的原函数名已恢复，但现 API 要求 `Channel<T: Copy>` 且 `elemsize == size_of::<T>()`；原始动态元素尺寸契约和字段式 `AltEntry` 构造仍未兼容。

### P2：sleep/wake API 假成功

- `source/crates/cmd/src/ipc.rs` 安装内核 backend，将 park/wake、deadline 与 sleep 接至信号量、单调时钟和 syscall；未安装 backend 时仍返回 `Unsupported`。
- QEMU 覆盖阻塞唤醒、闲置 wake 不积存、超时和 note 取消；自定义 fiber 调度器仍未投入使用。

### P2：内核 RAM 根文件系统符号链接

- `source/crates/kernel/src/rootfs.rs` 为 RAM 节点保存链接目标，创建时验证名称、NUL 字节、父目录权限及重名；qid/stat 正确标记 LINK 类型。
- `source/crates/kernel/src/dev.rs`、`source/crates/kernel/src/vfs.rs` 增加设备接口；VFS 的 `symlink`、`readlink` 已连接到设备操作。
- 路径遍历跟随中间和最终链接，支持相对/绝对目标，并限制最多跟随 40 层；`readlink` 使用 no-follow lookup 返回原始目标字节。syscall 不再把读链接缓冲区硬截为 256 字节。
- rootdisk 继续使用现有磁盘格式，解码时由持久化的 `0o120000` 文件类型位恢复 `is_symlink`；链接在检查点恢复后仍可识别并跟随。syscall 层会将设备/VFS 的 `Enotsup` 原样转换为 syscall `Enotsup`。
- 当前 RAM rootfs 支持该功能；其它设备若未实现 Dev 链接操作会返回“不支持”，不会被错误宣称为通用文件系统能力。

### P2：NTFS 非 ASCII 名称损坏

- `source/crates/fs/src/ntfs.rs` 按 UTF-16LE 收集完整 code units，再以标准 UTF-16 解码为 UTF-8；无效代理项采用 replacement character，截断记录返回空名称，不再按低字节近似转换。
- 添加 BMP 汉字、补充平面代理对、非法代理项和截断输入测试。

### P2：伪内核测试入口

- `source/tests/kernel_tests.rs` 原入口不在 Cargo 测试目标中，且所有子测试只打印成功。现已移除无效的成功输出和占位断言，文件明确说明真实测试由 Cargo harness 执行。
- 本次新增的真实测试位于对应模块内；内核模块测试仍需裸机目标/项目支持的 QEMU 流程来运行。

## 验证

- `cargo test --locked -p plan9-ipc`：通过，9 项测试；新增 FIFO/backpressure、零容量、close 后缓冲 drain 和 ALT/default 单元测试。
- `cargo check --locked --target x86_64-unknown-none -p plan9-kernel -p plan9-cmd --bin procsmoke`：本轮通过。
- `SMP=1 make ARCH=x86_64 boot-smoke` 和 `SMP=4 make ARCH=x86_64 boot-smoke` 均通过；串口日志含 `thread-smoke-ok`、`ipc-runtime-smoke-ok`、`semaphore-smoke-ok`。IPC runtime 覆盖缓冲 send/recv 阻塞、sender backpressure、close 唤醒、零容量交接、ALT 选择及 note 中断取消。
- `cargo test -p plan9-kernel --target x86_64-unknown-none --lib`：失败于依赖 `sha1`、`poly1305` 的 nightly LLVM 代码生成错误，未进入内核测试。
- `cargo test --locked -p plan9-fs --features std --lib`：通过，23 项测试，包括新增 NTFS 解码用例。
- `cargo check --locked -p plan9-fs`：通过。
- `cargo check --locked -p plan9-kernel --lib`：未能进入 Rust 编译阶段；内核 build.rs 拒绝 `x86_64-unknown-linux-gnu`，项目要求裸机目标。需在已安装项目目标的环境运行 `cargo check --target x86_64-unknown-none -p plan9-kernel --lib` 或对应 CI/QEMU 验证。
- `cargo check --locked --target x86_64-unknown-none -p plan9-kernel --lib`：本轮通过；首次检查发现并修复了 rootdisk 的 `RamNode` 初始化遗漏。
- `cargo test --locked --target x86_64-unknown-none -p plan9-kernel --lib --no-run`：未完成；当前 nightly LLVM 在依赖 `sha1`、`poly1305` 的裸机代码生成阶段报错（`Do not know how to split the result of this operator`），因此内核单元测试无法通过该命令构建。普通裸机 `cargo check` 成功。
- `cargo fmt --all -- --check`：仓库大量既有文件不符合 rustfmt，输出包含大量未修改文件差异；未执行全仓格式化以避免产生无关改动。

## 尚未完成（不计入修复）

1. 实现共享组段元数据及原子组 exec；现有 `Ebusy` 是保守限制，不能视作完整线程进程语义。
2. 为进程表、组成员、PID 生命周期和 join 消费建立统一 SMP 同步/代际协议；当前四核 smoke 不等价于证明无竞态。
3. 已有 QEMU 用例覆盖 leader-first wait、中断重试及嵌套 join；仍需增加异常退出状态、join 环、自定义线程栈 note 与并发成员变更的定向回归。
4. 实现并验证其它架构及 native a.out 帧 ABI。裸机内核单测构建仍受依赖 crate nightly LLVM 代码生成失败影响；`cargo check` 与 QEMU 可运行。
5. 完成通道 API 兼容：保留的函数名已重新导出，但旧 `Channel` 动态元素尺寸布局及字段式 `AltEntry` 构造仍有 source compatibility 差异；为旧签名增加明确适配或版本化 API，并验证外部 crate 调用。
6. 扩展通道并发回归：多 sender/receiver 竞争、同时 close 与取消、重复/迟到 semaphore 唤醒；当前单核/四核 smoke 不构成穷尽竞态证明。
