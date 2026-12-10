# Rust Plan 9 P1/P2 问题修复记录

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
