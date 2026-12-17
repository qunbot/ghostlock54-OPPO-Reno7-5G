/* kernel_offsets.h - device/kernel selector
 *
 * Device headers keep every build-dependent offset in one place:
 *   src/kernel_offsets_reno7.h   - OPPO Reno7 5G (5.4.254-qgki-gaa96eae94d32)
 *   src/kernel_offsets_spacewar.h - Nothing Phone (1) / Spacewar
 *                                   (5.4.289-qgki-g49c0dcb3dc63)
 *
 * Select with `make DEVICE=reno7` (default) or `make DEVICE=spacewar`.
 */
#ifndef GHOSTLOCK54_KERNEL_OFFSETS_H
#define GHOSTLOCK54_KERNEL_OFFSETS_H

#if defined(DEVICE_SPACEWAR)
#include "kernel_offsets_spacewar.h"
#else
#include "kernel_offsets_reno7.h"
#endif

#endif /* GHOSTLOCK54_KERNEL_OFFSETS_H */
