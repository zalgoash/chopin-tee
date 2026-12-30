# chopin-tee

Compile declarative AArch64 SMC policy rules into volatile ATF BL31 DRAM patches for MediaTek MT6891 (`chopin`) via `bromject`, with zero UFS writes.

[![License: GPL v3](https://img.shields.io/badge/License-GPL_3.0-0060DF?style=flat&logo=gnu&logoColor=white&labelColor=202124)](https://www.gnu.org/licenses/gpl-3.0)

Stock `tee_b` remains untouched and write-protected (`Part_WP`) on UFS. The `bromject` `[[dram]]` trampoline patches ATF BL31 at `0x48c01000` in DRAM at Preloader `jump64` before EL3 transfer. `tee.py` resolves AArch64 `MOVZ`/`MOVK` + `CMP` + `B.EQ`/`B.NE`/shared-`B` SMC dispatch sites dynamically and rewrites denied entries to `NOP` (`0xd503201f`) or `B <SMC_UNK>` while preserving EL2/KVM, PSCI, LK boot, modem EMI MPU init, and Microtrust TEE.

## Tested Hardware & Addresses

- Device: Poco X3 GT (`chopin`, MT6891, MIUI 14, kernel `4.14.357-openela`)
- Active TEE: Microtrust (`g_tee_type = 0x2`, `tee_b.bin` size `0x500000`, `sha256=3ce16222d1fd26384444182655eb1fd334fbb581d022412d65fe22a0b3a9b55c`; `mitee_b.bin` inactive)
- ATF BL31 layout: EET KTM header `0x240` at `0x200`, code `0x440..0x3c000` (`0x3bbc0` bytes, runtime VA `0x48c01000`)
- Verified EL3 boot sysregs (`0x48c03038..0x48c03134`): `SCR_EL3 = 0x238` (`SIF=1`, `EA=1`), `MDCR_EL3 = 0x18000` (`SDD=1`, `SPD32=DISABLE`), `CPTR_EL3 = 0x0`
- `devapc_hyp_set_protect` (`0x48c0e440`, table `0x48c39450`): entries `0..2` return `0`; entries `3..5` (`0x48c15a34`, `0x48c15ad8`, `0x48c15b64`) update DEVAPC slave sets for `w0 in {0, 1}`
- Default policy (`tee.policy`, 179 mapped SMCs, 17 DRAM records):
  - `0x820003a0..0x820003a3`, `0xc20003a0..0xc20003a3`: deny UDI JTAG clock, bit control, write, and read (`MTK_SIP_KERNEL_UDI_*`)
  - `0x82000201`, `0xc2000201`: deny GIC dump (`MTK_SIP_KERNEL_GIC_DUMP`)
  - `0x82000203`, `0xc2000203`: deny AEE dump (`MTK_SIP_KERNEL_AEE_DUMP`)
  - `0x82000204`, `0xc2000204`: deny ATF debug command channel (`MTK_SIP_KERNEL_ATF_DEBUG`)
  - `0x82000205`, `0xc2000205`: deny DFD cache dump setup (`MTK_SIP_KERNEL_DFD`)
  - `0x82000214`, `0xc2000214`: deny power-flow debug (`MTK_SIP_POWER_FLOW_DEBUG`)

## Files

- `tee.py`: Python 3 stdlib ATF sysreg/SMC auditor, dispatch graph mapper, `bromject` `module.toml` compiler, and read-only `adb` probe
- `tee.policy`: declarative `allow`/`deny` SMC policy rules

## Audit & Map

```sh
python3 tee.py audit --image ./tee_b.bin
python3 tee.py map --image ./tee_b.bin --kernel ./kernel
```

## Build Module

```sh
python3 tee.py build \
  --image ./tee_b.bin \
  --policy ./tee.policy \
  --out ./mods/60-tee-guard/module.toml
```

## Dry-Run & Boot

```sh
python3 bromject.py --modules ./mods dry-run --preloader ./preloader.bin
python3 bromject.py --modules ./mods boot --preloader ./preloader.bin
```

## Verify

```sh
adb root
python3 tee.py probe
```

## Observed Results

- `40-el2-nogz` + `60-tee-guard`: `/dev/kvm`, `/dev/teei_client`, `/dev/teei_config`, `/dev/teei_fp`, `teei_daemon`, and `11010000.spi1` (`fpc1022`) active
- `emimpu_probe` and `emimpu_ap_region_init` complete with zero `emimpu_violation_irq` faults and dual SIM active

## Notes & Limits

- Requires `bromject` and device-pulled `tee_b.bin` and `preloader` binaries; no proprietary firmware is distributed in this repository.
- Denying `0x82000260..0x82000262` (`MTK_SIP_KERNEL_EMIMPU_WRITE/READ/SET`) breaks LK boot-time EMI MPU setup, causing `emimpu_violation_irq` faults and modem/SIM init failure; keep allowed in `tee.policy`.
- Bootloader (`0x820004xx`), Hypervisor (`0x820001xx`, `0x820008xx`), PSCI/SMCCC (`0x8200ffxx..0x8400ffxx`), and Secure-world (`0x820000xx`) SMCs remain allowed by default.
- Normal reboot without `bromject` restores stock ATF behavior immediately.
