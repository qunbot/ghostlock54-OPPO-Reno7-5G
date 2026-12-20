GhostLock54 for OPPO Reno7 5G

针对 OPPO Reno7 5G（型号 OP5227）的 GhostLock（CVE-2026-43499）移植版。

目标内核：5.4.254-qgki-gaa96eae94d32，Android 13。


设备支持

默认目标是 OPPO Reno7 5G（`DEVICE=reno7`）。Nothing Phone (1) / Spacewar
（A063，Android 15，内核 `5.4.289-qgki-g49c0dcb3dc63`）通过 `DEVICE=spacewar`
选择，偏移在 `src/kernel_offsets_spacewar.h`，编译与验证说明见 [SPACEWAR.md](SPACEWAR.md)。

```sh
make DEVICE=spacewar EMBED_STUB=1                    # 仅 userspace / -s / leak 模式
make DEVICE=spacewar KO_SRC=/path/to/kernelsu.ko     # 内嵌 Spacewar 对应的 KernelSU 模块
```

本程序通过 futex PI 越界写获得内核任意写原语，把目标进程的 cred 指针整体替换为 init_cred，并清掉 seccomp，达到：

· 真实 uid=0 / gid=0 / euid=0 / egid=0
· 完整 capability 集合（CapPrm / CapEff / CapBnd = 0x0000003fffffffff，来自 init_cred）
· SELinux 切换为 Permissive（enforce 1 → 0）
· 清目标任务的 task_struct.seccomp，让子进程 fork 后不再被 Android seccomp filter 拦截（Seccomp: 0）
· SELinux 域：**不做 setcon**，子进程保持 init_cred 绑定的 `u:r:kernel:s0`（exploit 已先把 SELinux 切到 permissive，kernel 域可直接执行命令）
· `-s/--shell` 模式：提权成功后直接在当前终端弹出拥有完整 Root 权限的 # Shell（不加载 KernelSU）

文件放置约定

与本 exploit 配套的文件统一放在 /data/local/tmp/ 根目录，不要再放子目录：

· /data/local/tmp/ghostlock54 —— 编译产物
· /data/local/tmp/kernelsu.ko —— KernelSU 模块，**内嵌在 ghostlock54 里，运行时释放（已存在则跳过，-f 覆盖）**

KernelSU 加载不再经过 shell 脚本：默认模式提权成功后，子进程直接用
`finit_module` 系统调用加载模块（`kln` 由 `runtime_text + 0x368354` 算出），
完成后提示手动打开 KernelSU Manager。

两种使用模式：

· **默认**：加载 KernelSU（late-load kernelsu.ko），完成后提示手动打开 Manager，root shell 由 KernelSU 提供（u:r:ksu:s0）；
· **`-s/--shell`**：只拿 root shell，**不加载 KernelSU**，适合临时执行一次 root 命令。

说明：`-s` 模式下终端里会直接出现 `#` 提示符（context `u:r:kernel:s0`，SELinux permissive）；退出 shell 后 root 即消失（无持久 root）。

`-s` 模式下不加载 KernelSU；需要加载时直接以默认模式运行 ghostlock54 即可，
程序内部用 `runtime_text + 固定偏移` 算出 kln，不需要查 `/proc/kallsyms`。

SELinux 修改隐藏（5.4 移植）

KernelSU Manager 的"隐藏 SELinux 修改"在官方实现里依赖 5.6+ 的 `selinux_policy` 指针替换，
本内核（5.4）没有该结构，因此在 `kernelsu/src/kernel/feature/selinux_hide54.c` 里单独实现：

1. 模块 init（`apply_kernelsu_rules()` 之前）用 `security_read_policy()` 序列化当前策略，
   再用 `policydb_read()` 解析成一份独立的"干净"策略快照
2. **AV 重定向**：kprobe 挂在 `context_struct_compute_av`，App（uid>=10000）的权限计算改用干净策略；
   若上下文里的 type/tclass 超出干净策略范围（KSU 新增的 ksu 类型），自动退回 live 策略
3. **伪造状态页**：kretprobe 挂在 `selinux_kernel_status_page`，返回固定 sequence/policyload 的假页，
   隐藏策略重载痕迹
4. **上下文查询拦截**：kretprobe 挂在 `security_context_to_sid`，干净策略里不存在的 type 返回 `-EINVAL`
5. **sid 反向查询拦截**：kretprobe 挂在 `security_sid_to_context`，映射到 ksu 类型的 sid 返回 `-EINVAL`
6. **策略文件隐藏**：kretprobe 挂在 `security_read_policy`，读取 `/sys/fs/selinux/policy` 时返回干净快照
7. **selinuxfs 写入拦截**：kprobe `sel_write_context`/`sel_write_access`（CFI 后缀名），
   仅当请求里出现干净策略没有的 type 时对 App 返回 `-EACCES`
8. App 的 `setprocattr` 由系统策略直接拒绝（无权限），不需要额外 hook
9. root / ksud / Manager 自身豁免

该特性由 Manager 的 `selinux_hide` 开关（`KSU_FEATURE_SELINUX_HIDE`）统一控制，
模块不额外导出 /proc 调试接口；开关状态可用 `GET_FEATURE` ioctl 查询。

防内核崩溃提示

由于漏洞利用后必须保持主进程存活以防内核悬挂指针引发崩溃（Kernel Panic），默认模式下父进程会 daemonize 并原地挂起保活（不承载交互 shell）；`-s` 模式下父进程等待 root shell 退出后正常结束。如果想彻底清理状态，直接按电源键重启手机即可。

编译

一条命令搞定（make 会先编模块，再编译 src/ 并链接成 ghostlock54）。源码结构：

```
src/common.h     # 公共声明（宏/常量/全局 extern/函数原型）
src/kernel_offsets.h  # 所有与内核构建相关的偏移（换内核只改这个文件）
src/globals.c    # 全局状态定义
src/util.c       # 日志、计时、等待辅助
src/leak.c       # KASLR / task / cred / selinux_state 泄漏
src/futex.c      # futex PI 原语、X/Y 线程、write_value
src/ksu.c        # 内嵌 kernelsu.ko 的释放
src/main.c       # 参数解析与 exploit 流程
```

产物就在模块源码旁边：

```
kernelsu/src/kernel/kernelsu.ko           # make 编出来的模块（带调试段）
kernelsu/src/kernel/kernelsu.stripped.ko  # 内嵌用的副本（STRIP=1 时 strip，约 356KB；STRIP=0 时是指向 kernelsu.ko 的符号链接）
kernelsu/src/kernel/kernelsu_ko.o         # objcopy 出来的 blob 对象（链接用，链接完可删）
ghostlock54                               # 最终单文件
```

运行时 ghostlock54 释放到 /data/local/tmp 的文件名始终是 `kernelsu.ko`。

```sh
make            # 默认 STRIP=1：内嵌前去掉 ko 的调试段（stripped ko 约 356KB，二进制约 397KB）
make STRIP=0    # 保留完整 ko（约 7.3MB，二进制约 7.4MB）
make KO_SRC=/path/to/kernelsu.ko   # 不编模块，直接内嵌自定义 ko
make KSU_VERSION=32767   # 指定模块版本号（需与 Manager 对齐；默认读 kernelsu/KSU_VERSION）
make module     # 只编模块 -> kernelsu/src/kernel/kernelsu.ko
make clean
```



验证动态库依赖：

```sh
nm -u ghostlock54 | grep -i selinux    # 应无输出（已不再链接 libselinux）
```

运行

ghostlock54 是**单文件**：kernelsu.ko 已内嵌，运行时释放到固定路径 /data/local/tmp/kernelsu.ko（存在则跳过，-f 覆盖）。模块路径不可用参数更改。

```sh
adb push ghostlock54 /data/local/tmp/ghostlock54
adb shell chmod 755 /data/local/tmp/ghostlock54
```

不再限制运行 uid（v12.4 起移除）；但 App 进程带 seccomp filter，实际请用 `adb shell`（uid 2000）或 root 启动。
`-s/--shell` 只开一个 root shell，**不加载 KernelSU**（适合临时执行一次 root 命令）：

```sh
adb shell -t /data/local/tmp/ghostlock54 -s
```

启动漏洞利用：

```sh
adb shell -t /data/local/tmp/ghostlock54
# 查看帮助：
adb shell -t /data/local/tmp/ghostlock54 -h
```

· `-s/--shell`：程序跑完后，终端会直接变成 # 提示符（uid=0，全 cap，context u:r:kernel:s0），可以直接执行 id / getenforce / cat /proc/self/attr/current；**不加载 KernelSU**，exit 后 root 消失。
· 默认：不弹 #。exploit 拿到内核任意写、把 cred 换成 init_cred、切 permissive，然后直接 finit_module 加载模块（默认 /data/local/tmp/kernelsu.ko），完成后提示手动打开 KernelSU Manager；之后用 Manager 授权 app，在 app 终端里 su 拿 u:r:ksu:s0 的 root shell。

程序输出示例（child 阶段）：

```
[+] [CHILD] uid=0 gid=0 euid=0 egid=0
[+] [CHILD] CapPrm:     0000003fffffffff
[+] [CHILD] CapEff:     0000003fffffffff
[+] [CHILD] CapBnd:     0000003fffffffff
[+] [CHILD] Running root action. Launching shell...
```

父进程侧会额外打印一行攻击完成后的 context（用于 debug，不影响利用）：

```
[*] parent post-exploit: u:r:untrusted_app:s0:c...
```

/proc/self/status 示例（`-s` root shell 内）：

```
Uid:    0       0       0       0
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
Seccomp:        0
```

CapEff 为 0x3fffffffff，即 bit 0..37 全 1，共 38 位，对应 Linux 5.4 内核已知的全部 capability（CAP_LAST_CAP = 37，CAP_AUDIT_READ）。这是因为 cred 指针被整体替换为 init_cred，而非逐位写入 cap 位图。init_cred 自带完整 cap 集合，且 user_ns 指向 init_user_ns，不受 SECURE_NOROOT 等 securebits 影响。

关于 SELinux 域

提权后子进程 uid=0、CapEff 全满，SELinux context 是 `u:r:kernel:s0`——因为 cred 被整体替换为 init_cred，而 init_cred->security 绑定的就是 kernel 域的 sid。

该版本**不调用 setcon**，直接用回原来的 kernel 域：

· exploit 在提权过程中已把 SELinux 切为 permissive（enforce 1 → 0），因此 kernel 域的 root shell 可以直接执行 /system/bin 命令、加载模块；
· 默认模式加载 KernelSU 后由模块自行决定 enforcing，root shell 由 KernelSU 提供 `u:r:ksu:s0`；
· `-s/--shell` 模式不加载模块，SELinux 保持 permissive，root shell 的 context 就是 `u:r:kernel:s0`。

实现要点

越界写必须选可写地址

反汇编 rb_erase 可见写入路径末尾会 dereference 被写值：

```
ffffffc011705d58:  str x9, [x8, #8]     ; *(target) = value
ffffffc011705d5c:  cbz x9, #0xffffffc011705e04
ffffffc011705d60:  str x10, [x9]        ; *(value) = x10   <-- 会解引用
```

因此 value 必须是可读写内核地址。这里用 k_write_value = (__log_buf 上界 + 0xffff) & ~0xffff 作为底，再或上 0xffff 掩码。deref 落在 __log_buf 同一 64 KiB 页内，安全。

cred 指针替换

本版本采用 cred 整体替换，不逐字段改 cred：

· 读 init_task 附近的 init_cred 静态地址（偏移 0x2caf850），由 KASLR slide 推导
· 把 child 的 task->cred（+0x808）和 task->real_cred（+0x800）都指向 init_cred
· 修补 init_cred->uid / gid（+0x04），确保 uid=0（init_cred 原本就是 0，保险起见再写一次）

相比逐字段改 uid / cap / securebits，指针替换只写 4 次，而且全 cap 天然生效，不会出现 cap_bset 与 cap_effective 不一致的问题。

### 换内核（同 5.4.x、不同构建 hash）

所有会随内核构建变化的偏移都集中在 `src/kernel_offsets.h`，换内核时只改这一个文件：

| 分组 | 宏 | 说明 |
|---|---|---|
| 内核标识 | `KERNEL_VERSION_STR` | 目标内核版本串 |
| 链接/KASLR | `LINK_TEXT`、`TEXT_BASE_ALIGN_MASK`、`TEXT_BASE_OFFSET` | 链接地址与 text base 推导 |
| 符号偏移 | `OFF_INIT_TASK` / `OFF_INIT_CRED` / `OFF_SELINUX_STATE` / `OFF_LOG_BUF` / `OFF_TASK_STATE` / `OFF_FUTEX_WAIT_REQUEUE_PI` / `OFF_SEL_READ_ENFORCE` / `OFF_KALLSYMS_LOOKUP_NAME` | 相对 `_text` |
| 结构体 | `TASK_REAL_CRED_OFF` / `TASK_CRED_OFF` / `CRED_UID_OFF` | task_struct/cred 布局 |
| 伪造结构 | `SELINUX_GHOST_TASK_OFF` / `SELINUX_FAKE_LOCK_OFF` / `FUTEX_FAKE_LOCK_WINDOWS` | selinux_state 页内偏移 |
| 泄漏窗口 | `LEAK_*` | 三个采样函数的指令区间 |
| waiter | `WAITER_FROM_SYSCALL_SP` | syscall_sp 到 waiter 的距离 |

推导方法写在头文件顶部注释里（unpack_bootimg → vmlinux-to-elf → nm/pahole/objdump）。

关键偏移

task_struct.seccomp 由 __secure_computing 的 mrs x8, sp_el0; ldr w9, [x8, #0x8d0] 反汇编得到；init_cred 地址由 init_task 符号和本地偏移交叉验证。

字段 偏移
cred->uid / gid +0x04 / +0x08
task->real_cred +0x800
task->cred +0x808
task->seccomp +0x8d0
init_task 0x2ca2800（静态链接基址相对偏移）
init_cred 0x2caf850

fake lock 窗口

write_value() 每次消耗一个 fake lock 窗口，windows[] 共 10 个：

```
0xa80, 0xb00, 0xb80, 0xc00, 0xc80,
0xd00, 0xd80, 0xe00, 0xe80,
0xf00
```

当前 exploit 只消耗 4 个（见下方写入顺序），剩余 6 个是预留窗口，供未来扩展使用。第 11 次写会 pr_error("Out of fake lock windows!") 直接退出。要加写操作必须同时扩 windows[]，并确认新偏移仍在 selinux_state 那一页内、不越过 empty_zero_page（0x1000）。

写入顺序（实际 4 次）

1. selinux_state ← k_write_value（enforce 1 → 0，切 Permissive）
2. child_task+0x808 ← init_cred（task->cred）
3. child_task+0x800 ← init_cred（task->real_cred）
4. init_cred+0x04 ← 0（init_cred 的 uid / gid 修复）

旧版本还有第 5 次写 child_task+0x8d0 ← 0（清 seccomp）。在 adb shell 场景下子进程 seccomp.mode 本来就是 0，这次写是空操作，已删除。若你在 App 进程内跑（父进程带 seccomp filter），需要把这步加回来，见「历史版本」说明。

顺序选择的原因：先切 SELinux permissive，确保后续写 task 字段不会被 SELinux 审计卡住（虽然本轮是内核任意写，不经 LSM 检查，但 permissive 能避免写完后系统行为异常）；然后写 cred、real_cred，最后修 init_cred 兜底。

历史版本曾逐字段写 cred 的 uid / gid / securebits / cap_inheritable / cap_permitted / cap_effective / cap_bset / cap_ambient，共 5 + 5 = 10 次写，且必须严格按 +0x38 → +0x30 → +0x40 → +0x28 → +0x48 的顺序避开 rb_erase 读取 parent 时的污染。本版本改为 cred 指针替换，已不需要这套严格顺序，仅保留 init_cred 修复作为兜底。

安全说明

· 仅针对上述设备/内核标定。换内核必须重新反汇编验证所有偏移和栈几何，否则极易 panic。
· 主进程保活机制：成功利用后，内核 PI 引用指向存活的工作线程内核栈。为了防止主进程退出导致 Y 线程栈释放而触发 Kernel Panic，主进程会进入 for(;;) pause(); 死循环。
· 不要试图 kill -9 挂起的漏洞主进程，否则悬挂的 fake waiter 被别的进程取到会瞬间 Panic 重启。
· 恢复系统到正常状态（SELinux 回 enforcing、清理内核内残留 PI 引用）只能靠重启（adb reboot）。
· 仅在你自己拥有或明确授权测试的设备上使用。

KernelSU 集成

本仓库附带 KernelSU 3.3.2 的 5.4.254 移植（kernelsu/ 目录），配合 GhostLock54 把手动 root 升级成完整的 root 管理方案。

加载逻辑已集成进 ghostlock54 本体，不再需要任何 sh 脚本。文件放置（重要）：两个文件都放在 /data/local/tmp/ 根目录：

```
/data/local/tmp/ghostlock54
/data/local/tmp/kernelsu.ko
```

流程：

1. 运行 ghostlock54（-s/--shell 只开 root shell 不加载 KSU；-h/--help 查看帮助）
2. exploit 提权成功后直接 finit_module 加载模块（kln 由 runtime_text 算出），完成后提示手动打开 KernelSU Manager
3. 在 Manager 里给需要的 app 授权；之后任意已授权 app 的终端里 su 即可得到 u:r:ksu:s0 的 root shell

模块是 runtime 加载（late-load），不修改 boot.img / 任何分区；重启后重新跑一次 ghostlock54 即可。

5.4 移植支持同一 boot 内安全卸载/重载模块（`rmmod kernelsu` 前需释放 KSU Manager 等 ksu fd 持有者，否则引用数非 0 会返回 busy）。重载复用本次 boot 的 kln；要恢复厂商原始内核状态（撤掉 OPLUS 文本补丁、SELinux 注入的 ksu 域等）仍需重启，正常使用仍在重启后重新跑 ghostlock54。

SELinux：模块默认 setenforce 1（强制模式）；若某状态（例如旧的 exploit 破坏过 SELinux）强制模式让系统异常，加载时加 permissive=1 参数保持当前模式。exploit 不再 setcon，提权阶段 SELinux 为 permissive（由 exploit 写入），模块加载不受影响。

详见 kernelsu/README.md 与 kernelsu/SUMMARY_5.4_KSU.md（移植全过程与踩坑记录，包括 ColorOS 隐藏内核反提权 oplus_root_check 的绕过、5.4 原生 sepolicy 注入、终端 su 修复、安全 rmmod/重载、卸载后 cred group_info 与 tracepoint 修复等）。

kernelsu/ 目录下的源代码派生自 [KernelSU](https://github.com/tiann/KernelSU)，按 [GPL-2.0](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html) 分发，与主仓库的 [Apache-2.0](LICENSE) 分开。

变更说明（v17.3）

· 5.4 卸载/重载安全：
  - syscall 钩子改为永久 CFI-slot gate：sys_call_table 仍指向原 `.cfi_jt` stub，只把 stub 的 B 改跳常驻 gate；卸载时清空 fn、等待在途 wrapper 与 allowlist/install-fd 的 task_work 归零，再恢复原 stub。修复卸载窗口内 `in_group_p` 访问已释放模块内存的 panic。
  - root cred 的 `group_info` 改为内核 `init_groups`（取不到时 `groups_alloc(0)`），不再指向模块静态 `root_groups`；修复卸载后 KSU root shell 下一次 fork 在 `prepare_creds()` 访问已卸载内存的 panic。
  - 修正 5.4 退出路径：未注册 `sys_enter` tracepoint 时不再调用 `tracepoint_probe_unregister`，消除 `rmmod` 时的 `tracepoint.c:321` WARNING。
  - 支持同一 boot 内 `rmmod kernelsu` + `insmod ... kln=... level=3` 重载；卸载前需释放 KSU Manager 等 ksu fd 持有者。
· ColorOS `OPLUS_ROOT_CHECK`：
  - 保留 kill 站点/printk 去噪，并把 uid/euid/fsuid 比较总入口分支改为无条件跳过，所有 syscall/所有 UID 都不再执行这些比较（vendor 代码仍在但不可达）。
  - vendor 文本补丁在 rmmod 后保留到重启；重装模块会打印一次 `kill site not found`（预期），比较仍被绕过。
· 验证范围：本机 5.4.254 上手动 rmmod 成功，同 boot insmod 重载成功；重载后 su（u:r:ksu:s0）正常，OPLUS_ROOT_CHECK 日志计数为 0。tracepoint 退出警告修复已包含在发布的模块中。

变更说明（v17.2）

· 移除“内嵌 ko 与磁盘 kernelsu.ko 尺寸不同”的告警：仍不覆盖已存在文件，只保留普通的 `exists, not overwritten (use -f to force)` 提示。自定义 ko（如 SukiSU-Nova）场景下这条告警只是噪音。

变更说明（v17.1，相对 v17.0）

· 移除 `-m/--module`：模块路径固定为 `/data/local/tmp/kernelsu.ko`；`-f` 保留（覆盖已存在的 ko）。旧的 `-m` 各种边界（不存在/文件/目录）随之不存在。
· 修复 5.4 移植层问题：
  - `ksu54_path_mount` 改用 5.4 的 `do_mount(dev, const char __user *dir, ...)` 原型（此前按新内核传 `struct path`，individual 挂载命名空间的 make-rprivate 必然 -EFAULT）
  - `rules54`：apply / SET_SEPOLICY 结束后对解析出的 policydb 调 `policydb_destroy()`，修复每次注入泄漏数 MB 内核内存
  - `ksu54_hooks`：manager ksud 的 seccomp 放行仅对 Manager（或 uid 0）生效，其它 App 不能再伪造 `libksud.so` 路径清除自己的 seccomp；execveat 路径同样处理
  - `throne_tracker`：只有签名校验通过的 Manager 才设置 ksud 路径
  - `compat54`：`copy_from_user_nofault`/`copy_to_user_nofault` 用 5.4 导出的 `probe_kernel_read/write` 实现，boot 模式下 init.rc 长度补丁恢复
  - exploit：`waitpid` 异常不再以 0 退出；leak 结果增加 `data_delta` 页对齐/范围校验
· 未改：`pkg_observer`（5.4 的 fsnotify 没有 `handle_inode_event`，需单独按旧 API 移植）、保活 daemon 语义（需确认设计意图）、policydb 写出缓冲的容量估计。

变更说明（v17.0，相对 v16.0）

· 内核模块 rebase 到上游 KernelSU v3.3.2（commit fdd2012），KSU_VERSION 32680/32715 → **32767**，UAPI 5/6 → **7**（UID policy 快照与变更通知），与 Manager v3.3.2 对齐。
· 5.4 移植增量整体前移：`include/compat54.h`、`ksu54_syms`（kln 蹦床）、`ksu54_hooks`（直钩 syscall 表）、`selinux_hide54`、`rules54`（原生 sepolicy 注入）、`ksu54_ksudpath`（Manager APK 内 libksud.so 作为 su 后端）全部保留。
· 新增 `ksu54_blr6` 六参蹦床 + `avc_has_perm` 运行时解析：上游 v3.3.2 要求 `SET_SEPOLICY` 具备 avc `LOAD_POLICY` 权限，而该 5.4 vendor 内核不导出 `avc_has_perm`/`selinux_state`。
· `symbol_resolver.c` 改为双实现：`#ifndef KSU_54` 保留上游全量实现，`#else` 为 kln 版本，后续 rebase 冲突面更小。
· 5.4 规则补齐上游新增的 `logd -> ksu process getattr`；late-load 下按上游关闭 ksud execve hook（`ksu_stop_ksud_execve_hook`）。
· 升级提示：默认路径已存在旧 `kernelsu.ko` 时仍不覆盖，但若尺寸与内嵌版本不一致会显式告警；升级请加 `-f`（或先删除旧 ko），否则会加载旧模块。
· 文档修正：`-s` 的 context 是 `u:r:kernel:s0`；移除从未实现的 `/proc/ksu54_hideinfo` 调试口描述；删除已不存在的 kernelsu.sh 相关说明。
· 编译命令不变：`make`（src/*.c 编译成 .o，与内嵌 kernelsu.ko 的 blob 对象一起链接）。
· **验证范围**：v17.0 目前只做了编译验证（零 warning、modpost 无未定义符号、vermagic 匹配、运行时 kln 符号名逐一比对 vmlinux）；BL 未解锁，未在设备上运行 exploit 做运行时验证。

许可证

本项目按 [Apache License 2.0](LICENSE) 分发。