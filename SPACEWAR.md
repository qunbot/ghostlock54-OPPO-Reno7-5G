# Nothing Phone (1) / Spacewar port

GhostLock54 support for the Nothing Phone (1) (A063 / Spacewar, Nothing OS 3.2,
Android 15).

## Target

| Item | Value |
|---|---|
| Device | Nothing Phone (1), A063 / SpacewarEEA |
| Build | Nothing OS 3.2 `V3.2-260618-1045`, SPL 2026-07-01 |
| Kernel | `5.4.289-qgki-g49c0dcb3dc63`, 4 KB pages |
| Kernel source reference | NothingOSS `android_kernel_msm-5.4_nothing_sm7325`, `sm7325/v/mr` |
| Boot image | stock `boot.img`, sha256 verified against archive manifest |

The exact build commit `49c0dcb3dc63` is not published. All offsets in
`src/kernel_offsets_spacewar.h` were derived from the stock `boot.img`:
reconstruct `vmlinux.elf` from the raw ARM64 Image (`vmlinux-to-elf`), then
verify every symbol, structure offset and leak window by disassembly.

## Spacewar offsets

| Macro | Value | Notes |
|---|---|---|
| `OFF_INIT_TASK` | `0x277f840` | `init_task` |
| `OFF_INIT_CRED` | `0x278c3f8` | `init_cred` |
| `OFF_SELINUX_STATE` | `0x2963000` | `.bss.rtic`, page-aligned |
| `OFF_LOG_BUF` | `0x2978e14` | `__log_buf` |
| `OFF_TASK_STATE` | `0x563f08` | `fs/proc/array.c` |
| `OFF_FUTEX_WAIT_REQUEUE_PI` | `0x34105c` | |
| `OFF_SEL_READ_ENFORCE` | `0x6cedd4` | `sel_read_enforce$hash` |
| `OFF_KALLSYMS_LOOKUP_NAME` | `0x350638` | |
| `TASK_REAL_CRED_OFF` / `TASK_CRED_OFF` | `0x800` / `0x808` | unchanged from 5.4 Reno7 layout |
| `TASK_SECCOMP_OFF` | `0x8d0` | `__secure_computing` |
| `LEAK_TASK_WIN_END` / `LEAK_TASK_REG_SPLIT` | `0x328` / `0x24` | |
| `LEAK_CRED_WIN_START` / `LEAK_CRED_WIN_END` | `0x94` / `0x3e0` | |
| `LEAK_WAITER_WIN_START` / `LEAK_WAITER_WIN_END` | `0x04` / `0x354` | |
| `LEAK_WAITER_SP_OFF` | `0x1a0` | |
| `WAITER_FROM_SYSCALL_SP` | `0x108` | `futex_wait_requeue_pi` frame `0x1a0`, waiter at `sp+0x98` |
| `SIGRETURN_STAMP_OFF` | `0x148` | differs from Reno7's `0x108` |

`SIGRETURN_STAMP_OFF` is `0x148` because on this build the futex syscall chain
ends at `SP0 - 0x1e8` for `rt_waiter`, while the `rt_sigreturn ->
restore_fpsimd_context` chain places `fpsimd.vregs` at `SP0 - 0x330`
(`0x330 - 0x1e8 = 0x148`). Using the Reno7 `0x108` offset would stamp the
wrong words.

## Build

Spacewar uses the same userspace sources as Reno7; only
`src/kernel_offsets_spacewar.h` is selected via `DEVICE=spacewar`.

For root-shell / leak modes (no embedded KernelSU module needed):

```sh
make DEVICE=spacewar EMBED_STUB=1
# If the host uses gcc instead of the Android clang toolchain:
make DEVICE=spacewar EMBED_STUB=1 CC=gcc CFLAGS="-O2 -pthread -static" OBJCOPY=objcopy
```

For the default KernelSU mode, supply a Spacewar-compatible `kernelsu.ko`
(vermagic `5.4.289-qgki-g49c0dcb3dc63`, `MODVERSIONS=y`, CFI/LTO) with:

```sh
make DEVICE=spacewar KO_SRC=/path/to/spacewar/kernelsu.ko
```

The repository does not include a built Spacewar KernelSU module. The stock
NothingOS kernel tree is not bundled here either, so `make DEVICE=spacewar`
without `EMBED_STUB=1`/`KO_SRC` expects a kernel tree prepared for Spacewar.

## Usage and verification

```sh
adb push ghostlock54 /data/local/tmp/ghostlock54
adb shell chmod 755 /data/local/tmp/ghostlock54
adb shell -t /data/local/tmp/ghostlock54 -s
```

Verified on a physical Spacewar (USB ADB) with the patched userspace binary:

- `ghostlock54 -s` completes all four writes without a kernel panic.
- Root shell reports `uid=0(root) gid=0(root) context=u:r:kernel:s0`,
  `CapPrm/CapEff/CapBnd = 0000003fffffffff`, `Seccomp: 0`.
- SELinux `enforce=0`.
- Device stays on the same boot; parent daemon remains alive until reboot to
  keep the stale PI stack reference valid.

Default (KernelSU) mode has not been tested on Spacewar because no matching
`kernelsu.ko` is included yet.

## Safety notes

- Offsets are specific to `5.4.289-qgki-g49c0dcb3dc63`; any OTA/kernel change
  requires re-deriving and re-validating them.
- Keep the daemon alive until reboot, otherwise the dangling PI reference can
  cause a kernel panic.
- The `-s` / permissive state and all kernel-side changes are cleared by a
  reboot.
