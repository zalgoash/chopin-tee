# chopin-tee

Compile declarative AArch64 SMC and Soter TA policy rules into volatile ATF BL31 and Microtrust `sboot64` DRAM patches for MediaTek MT6891 (`chopin`) via `bromject`, with zero UFS writes.

[![License: GPL v3](https://img.shields.io/badge/License-GPL_3.0-0060DF?style=flat&logo=gnu&logoColor=white&labelColor=202124)](https://www.gnu.org/licenses/gpl-3.0)

Stock `tee_b` remains untouched and write-protected (`Part_WP`) on UFS. The `bromject` `[[dram]]` trampoline patches ATF BL31 at `0x48c01000` and Microtrust `sboot64` at `0x70000000` in DRAM at Preloader `jump64` before EL3 transfer. `tee.py` resolves AArch64 `MOVZ`/`MOVK` + `CMP` + `B.EQ`/`B.NE`/shared-`B` SMC dispatch sites dynamically and rewrites denied entries to `NOP` (`0xd503201f`) or `B <SMC_UNK>`. For `denyTa` rules, `tee.py` dynamically locates the `sboot64` NOP cave, post-decompress `BL`, `SOTER.RAW` gzip stream, and `uTSecManager` ELF gate functions, emitting an AArch64 cave hook that validates `\x7fELF` and original ARM32 opcodes before patching `verify_whitelist` and flushing D/I caches.

## Tested Hardware & Addresses

- Device: Poco X3 GT (`chopin`, MT6891, MIUI 14, kernel `4.14.357-openela`)
- Active TEE: Microtrust (`g_tee_type = 0x2`, `tee_b.bin` size `0x500000`, `sha256=3ce16222d1fd26384444182655eb1fd334fbb581d022412d65fe22a0b3a9b55c`; `mitee_b.bin` inactive)
- ATF BL31 layout: EET KTM header `0x240` at `0x200`, code `0x440..0x3c000` (`0x3bbc0` bytes, runtime VA `0x48c01000`)
- Microtrust `sboot64` layout: MKIMG `tee` entry at `0x03ce70` (`dsize=0x245e00`), EET KTM header `0x240` at `0x03d070` (loaded at `0x6ffffdc0`), `sboot64` code at `0x03d2b0` (runtime base `0x70000000` inside `tee-reserved`), `SOTER.RAW` gzip stream at `0x0834c0` (`0x001fe7e1` bytes, decompressed `soter.img` size `0x49f000`, 82 valid ELFs, `uTSecManager` ARM32 ELF at `0x3cc000`)
- Verified EL3 boot sysregs (`0x48c03038..0x48c03134`): `SCR_EL3 = 0x238` (`SIF=1`, `EA=1`), `MDCR_EL3 = 0x18000` (`SDD=1`, `SPD32=DISABLE`), `CPTR_EL3 = 0x0`
- BL31 SMC router findings (`0x48c06780` and `0x48c0f8dc`):
  - `EMIMPU_WRITE/READ/SET` (`0x82000260..0x82000262`) reside in the LK-gated dispatcher (`0x48c0e780`)
  - HYP dispatchers (`0x48c06044` and `0x48c0e5e0`) are selected via `((smc_fid >> 14) & 3) == 2` without a post-LK lock check
  - `0x82000800`/`0xc2000800` invokes `sip_devmpu_rw_perm_set` (`0x48c1fa18`)
  - `0x82000804`/`0xc2000804` invokes `devapc_hyp_set_protect` (`0x48c0e3f8` -> `0x48c0e440`, table `0x48c39450`)
  - `0x82000830`/`0xc2000830` invokes `m4u_secure_handler` (`0x48c13440`)
- Default SMC policy (`tee.policy`, 179 mapped SMCs, 38 DRAM records):
  - `0x820003a0..0x820003a3`, `0xc20003a0..0xc20003a3`: deny UDI JTAG clock, bit control, write, and read (`MTK_SIP_KERNEL_UDI_*`)
  - `0x82000201`, `0xc2000201`: deny GIC dump (`MTK_SIP_KERNEL_GIC_DUMP`)
  - `0x82000203`, `0xc2000203`: deny AEE dump (`MTK_SIP_KERNEL_AEE_DUMP`)
  - `0x82000204`, `0xc2000204`: deny ATF debug command channel (`MTK_SIP_KERNEL_ATF_DEBUG`)
  - `0x82000205`, `0xc2000205`: deny DFD cache dump setup (`MTK_SIP_KERNEL_DFD`)
  - `0x82000214`, `0xc2000214`: deny power-flow debug (`MTK_SIP_POWER_FLOW_DEBUG`)
  - `0x82000800`, `0xc2000800`: deny `sip_devmpu_rw_perm_set`
  - `0x82000803..0x82000804`, `0xc2000803..0xc2000804`: deny HYP group including `devapc_hyp_set_protect`
  - `0x82000806..0x82000807`, `0xc2000806..0xc2000807`: deny unused HYP SMCs
  - `0x82000810..0x82000813`, `0xc2000810`, `0xc2000813`: deny unused HYP SMCs
  - `0x82000820`, `0xc2000820`: deny unused HYP SMCs
  - `0x82000830`, `0xc2000830`: deny `m4u_secure_handler`
- Default Soter TA policy (`denyTa` in `tee.policy`, 7 UUIDs returning error `7` in `verify_whitelist`):
  - `e5140b3376fa4c63ab18062caab2fb5c` (`libuTfp_alipay.so`)
  - `14498ace2a8f11e880c8509a4c146f4c` (`libuTfp_fido.so`)
  - `a985d3eb3b524d44be6c628a813561e8` (`libuTfp_ese.so`)
  - `8888c03fc30c4dd0a319ea29643d4d4b` (alternate fingerprint TA)
  - `86f623f6a2994dfdb560ffd3e5a62c29` (`cmd_widevine_dump`)
  - `08010203000000000000000000000000` (`IFAA`)
  - `bd038be8f6724256887c1fa734524012` (`FACEID`)

## Files

- `tee.py`: Python 3 stdlib ATF sysreg/SMC auditor, dispatch graph mapper, `bromject` compiler for `60-tee-guard` and optional `70-soter-guard`, and read-only `adb` probe
- `tee.policy`: declarative `default`/`allow`/`deny` SMC rules and `denyTa` UUID rules

## Audit & Map

```sh
python3 tee.py audit --image ./tee_b.bin
python3 tee.py map --image ./tee_b.bin --kernel ./kernel
```

## Build Modules

```sh
python3 tee.py build \
  --image ./tee_b.bin \
  --policy ./tee.policy \
  --out ./mods/60-tee-guard/module.toml \
  --soter-out ./mods/70-soter-guard \
  --tc-root ./toolchains
```

Omit `--soter-out` to generate only `60-tee-guard`. Tool lookup checks `PATH` first, then `--tc-root` or `TC_ROOT`.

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

- `40-el2-nogz` + `60-tee-guard` (38 DRAM records) + `70-soter-guard` (7 `denyTa` UUIDs):
  - `vendor.soter.teei.init = INIT_OK`, `vendor.soter.teei.rpmb.flag = ok`, `TEEI_BOOT_OK`
  - `md1:4`, `gsm.sim.state = LOADED,LOADED`, zero `emimpu_violation_irq` faults
  - `/dev/kvm`, `/dev/teei_client` (`0660`), `/dev/teei_config` (`0660`), `/dev/teei_fp` (`0660`), `/dev/isee_tee0` (`0666`), `teei_daemon`, `android.hardware.keymaster@4.0-service.beanpod`, `android.hardware.gatekeeper@1.0-service`, `vendor.microtrust.hardware.soter@1.0-service`, `gatekeeperd`, `android.hardware.biometrics.fingerprint-service.xiaomi`, and `irq/37-fingerpr` active
  - Live `smcprobe` (`arm_smccc_smc`): `0x8200ff03 -> 0x0`, `0x82000214 -> 0xffffffffffffffff` (`0x0` unpatched), `0xc2000214 -> 0xffffffffffffffff` (`0x0` unpatched)
- `70-soter-guard` staged boot verification:
  - 4-byte `b 0x3904` canary at `0x70000188` booted cleanly
  - Full cave hook with `is_whitelist_enabled` left at `0` booted cleanly
  - Strict 13-UUID allowlist returning `7` for `protocol != 2` stalled at boot logo, confirming `verify_whitelist` executes in S-EL0
  - 7-UUID `denyTa` hook (`protocol != 2 -> 0`) booted cleanly with all TEE, Keymaster, Gatekeeper, RPMB, modem, and fingerprint services active
- `tee.py build` reproduction:
  - `60-tee-guard/module.toml` matches the live-verified 38-record output byte-for-byte
  - `70-soter-guard` dynamically resolves `cave=0x70000188` and `hook=0x700021a4` (`hookLen=540/1656`, `+4` bytes relative to the initial `536`-byte live-tested hook due to dynamic `mov w5, #0xc40; add x3, x2, x5` cache flush sizing)

## Notes & Limits

- Requires `bromject` and device-pulled `tee_b.bin` and `preloader` binaries; no proprietary firmware, `module.toml`, or `hook.bin` artifacts are distributed in this repository.
- `--soter-out` requires `aarch64-linux-android-gcc`, `aarch64-linux-android-objcopy`, `arm-linux-androideabi-gcc`, and `arm-linux-androideabi-objcopy`.
- Denying `0x82000260..0x82000262` (`MTK_SIP_KERNEL_EMIMPU_WRITE/READ/SET`) breaks LK boot-time EMI MPU setup, causing `emimpu_violation_irq` faults and modem/SIM init failure; keep allowed in `tee.policy`.
- `0x820001xx`, `0x820004xx`, PSCI/SMCCC (`0x8200ffxx..0x8400ffxx`), and Secure-world (`0x820000xx`) SMCs remain allowed by default.
- Direct REE invocation of the 7 denied `denyTa` UUIDs to observe error `7` live has not yet been executed.
- All `70-soter-guard` edits stay strictly inside `is_whitelist_enabled`, `verify_blacklist`, and `verify_whitelist`; RPMB, eFuse, OTP, `active`, and `proinfo` code remain untouched, and normal reboot without `bromject` restores stock ATF and Soter behavior immediately.