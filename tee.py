import argparse
import hashlib
import math
import os
import re
import struct
import subprocess


def calcEntropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent


def decodeReg(rt):
    return "XZR" if rt == 31 else f"X{rt}"


def sext(val, bits):
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def decodeBranch(va, insn):
    if (insn & 0xFC000000) == 0x14000000:
        off = sext(insn & 0x03FFFFFF, 26) << 2
        return ("B", None, va + off)
    if (insn & 0xFF000010) == 0x54000000:
        cond = insn & 0xF
        off = sext((insn >> 5) & 0x7FFFF, 19) << 2
        return ("BCOND", cond, va + off)
    return None


def encodeBranch(srcVa, dstVa):
    delta = dstVa - srcVa
    if (delta & 3) != 0:
        raise ValueError(f"unaligned branch 0x{srcVa:x} 0x{dstVa:x}")
    imm26 = delta >> 2
    if imm26 < -(1 << 25) or imm26 >= (1 << 25):
        raise ValueError(f"branch range 0x{srcVa:x} 0x{dstVa:x}")
    return struct.pack("<I", 0x14000000 | (imm26 & 0x03FFFFFF))


def isCmpRegs(insn):
    if (insn & 0xFFE0001F) == 0x6B00001F:
        rn = (insn >> 5) & 0x1F
        rm = (insn >> 16) & 0x1F
        return rn, rm
    return None


def clobbersFlags(insn):
    if (insn & 0x3F800000) == 0x31000000:
        return True
    if (insn & 0x3F200000) == 0x2B000000:
        return True
    if (insn & 0x7F800000) == 0x72000000:
        return True
    if (insn & 0x7F200000) == 0x6A000000:
        return True
    if (insn & 0x3FE00000) == 0x3A400000:
        return True
    return False


def scanSysregs(code, baseVa):
    targets = {
        0xD51E1100: ("MSR", "SCR_EL3"),
        0xD53E1100: ("MRS", "SCR_EL3"),
        0xD51E1140: ("MSR", "CPTR_EL3"),
        0xD53E1140: ("MRS", "CPTR_EL3"),
        0xD51E1320: ("MSR", "MDCR_EL3"),
        0xD53E1320: ("MRS", "MDCR_EL3"),
        0xD51C1100: ("MSR", "HCR_EL2"),
        0xD53C1100: ("MRS", "HCR_EL2"),
    }
    hits = []
    for off in range(0, len(code) - 3, 4):
        insn = struct.unpack_from("<I", code, off)[0]
        op = insn & 0xFFFFFFE0
        if op in targets:
            kind, name = targets[op]
            rt = decodeReg(insn & 0x1F)
            hits.append((baseVa + off, kind, name, rt, insn))
    return hits


def scanDispatchSites(code, baseVa):
    prefixes = (0x8200, 0xC200, 0x8400, 0xC400, 0x8300, 0xC300)
    insns = [struct.unpack_from("<I", code, off)[0] for off in range(0, len(code) - 3, 4)]
    incomingB = {}
    for idx, insn in enumerate(insns):
        br = decodeBranch(baseVa + idx * 4, insn)
        if br and br[0] == "B":
            incomingB.setdefault(br[2], []).append(baseVa + idx * 4)

    sites = []
    recentMovz = {}
    for idx, insn in enumerate(insns):
        va = baseVa + idx * 4
        op = insn & 0xFFE00000
        rd = insn & 0x1F
        imm16 = (insn >> 5) & 0xFFFF
        smcVal = None
        if op in (0x52800000, 0xD2800000):
            recentMovz[rd] = (idx, imm16)
        elif op in (0x72A00000, 0xF2A00000) and imm16 in prefixes:
            prev = recentMovz.get(rd)
            if prev and 0 < (idx - prev[0]) <= 6:
                smcVal = (imm16 << 16) | prev[1]
        elif op in (0x52A00000, 0xD2A00000) and imm16 in prefixes:
            smcVal = imm16 << 16

        if smcVal is None:
            continue

        resolved = False
        for j in range(idx + 1, min(idx + 9, len(insns))):
            jVa = baseVa + j * 4
            jInsn = insns[j]
            cmpPair = isCmpRegs(jInsn)
            if cmpPair and (cmpPair[0] == rd or cmpPair[1] == rd):
                for k in range(j + 1, min(j + 24, len(insns))):
                    kVa = baseVa + k * 4
                    kInsn = insns[k]
                    br = decodeBranch(kVa, kInsn)
                    if br and br[0] == "BCOND":
                        if br[1] == 0:
                            sites.append({
                                "smc": smcVal,
                                "kind": "BEQ_NOP",
                                "patchVa": kVa,
                                "origInsn": kInsn,
                                "handlerVa": br[2],
                                "unkVa": None,
                                "shared": False,
                            })
                        elif br[1] == 1:
                            sites.append({
                                "smc": smcVal,
                                "kind": "BNE_UNK",
                                "patchVa": kVa,
                                "origInsn": kInsn,
                                "handlerVa": kVa + 4,
                                "unkVa": br[2],
                                "shared": len(incomingB.get(jVa, [])) > 0,
                            })
                        resolved = True
                        break
                    if br and br[0] == "B":
                        break
                    if clobbersFlags(kInsn):
                        break
                break
            br = decodeBranch(jVa, jInsn)
            if br and br[0] == "B":
                tIdx = (br[2] - baseVa) // 4
                if 0 <= tIdx < len(insns) - 1:
                    tCmp = isCmpRegs(insns[tIdx])
                    if tCmp and (tCmp[0] == rd or tCmp[1] == rd):
                        tBr = decodeBranch(br[2] + 4, insns[tIdx + 1])
                        if tBr and tBr[0] == "BCOND" and tBr[1] == 1:
                            sites.append({
                                "smc": smcVal,
                                "kind": "SHARED_B",
                                "patchVa": jVa,
                                "origInsn": jInsn,
                                "handlerVa": br[2] + 8,
                                "unkVa": tBr[2],
                                "shared": False,
                            })
                            resolved = True
                break
            if br and br[0] == "BCOND":
                break
        if not resolved:
            sites.append({
                "smc": smcVal,
                "kind": "UNRESOLVED",
                "patchVa": va,
                "origInsn": insn,
                "handlerVa": None,
                "unkVa": None,
                "shared": False,
            })
    return sites


def dumpWords(code, baseVa, targetVa, count):
    rel = targetVa - baseVa
    if rel < 0 or rel + count * 4 > len(code):
        return []
    out = []
    for i in range(count):
        va = targetVa + i * 4
        val = struct.unpack_from("<I", code, rel + i * 4)[0]
        out.append((va, val))
    return out


def loadKernelMacros(kernelDir):
    macros = {}
    usedNames = set()
    if not kernelDir:
        return macros, usedNames
    for root, _, files in os.walk(kernelDir):
        for fn in files:
            if not fn.endswith((".c", ".h")):
                continue
            full = os.path.join(root, fn)
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
            except OSError:
                continue
            flat = txt.replace("\\\n", " ")
            for m in re.finditer(r"#define\s+(MTK_SIP_[A-Z0-9_]+)\s+([^\n]+)", flat):
                name, expr = m.group(1), m.group(2)
                hx = re.search(r"0x[0-9a-fA-F]{8}", expr)
                if hx:
                    val = int(hx.group(0), 16)
                    macros.setdefault(val, []).append(name)
                    if "MTK_SIP_SMC_AARCH_BIT" in expr:
                        macros.setdefault(val | 0x40000000, []).append(name)
            if fn not in ("mtk_secure_api.h", "mtk_sip_svc.h"):
                if "mt_secure_call" in txt or "arm_smccc_smc" in txt or "MTK_SIP_" in txt:
                    for u in re.findall(r"\bMTK_SIP_[A-Z0-9_]+\b", txt):
                        usedNames.add(u)
    return macros, usedNames


def parseSmcRange(token):
    if ".." in token:
        a, b = token.split("..", 1)
        return int(a, 0), int(b, 0)
    v = int(token, 0)
    return v, v


def loadPolicy(policyPath):
    defaultAction = "allow"
    rules = []
    with open(policyPath, "r", encoding="utf-8") as f:
        for lineNo, raw in enumerate(f, 1):
            line = raw.strip()
            if not line:
                continue
            parts = line.split()
            op = parts[0]
            if op == "default" and len(parts) == 2 and parts[1] in ("allow", "deny"):
                defaultAction = parts[1]
            elif op in ("allow", "deny") and len(parts) >= 2:
                lo, hi = parseSmcRange(parts[1])
                rules.append((lineNo, op, lo, hi))
            else:
                raise ValueError(f"bad policy line {lineNo}")
    return defaultAction, rules


def evalPolicy(smc, defaultAction, rules):
    decision = defaultAction
    for _, op, lo, hi in rules:
        if lo <= smc <= hi:
            decision = op
    return decision


def coalescePatches(records):
    if not records:
        return []
    ordered = sorted(records, key=lambda x: x[0])
    merged = []
    curAddr, curBytes = ordered[0]
    for addr, data in ordered[1:]:
        if addr == curAddr + len(curBytes):
            curBytes += data
        elif addr < curAddr + len(curBytes):
            raise ValueError(f"patch overlap 0x{addr:x}")
        else:
            merged.append((curAddr, curBytes))
            curAddr, curBytes = addr, data
    merged.append((curAddr, curBytes))
    return merged


def cmdAudit(args):
    with open(args.image, "rb") as f:
        raw = f.read()
    sha = hashlib.sha256(raw).hexdigest()
    end = args.codeOff + args.codeLen
    code = raw[args.codeOff:end]
    print(f"imageSize=0x{len(raw):x} sha256={sha}")
    print(f"codeRange=0x{args.codeOff:x}..0x{end:x} len=0x{len(code):x} baseVa=0x{args.baseVa:x} entropy={calcEntropy(code):.2f}")

    sysHits = scanSysregs(code, args.baseVa)
    print(f"sysregHits={len(sysHits)}")
    for va, kind, name, rt, insn in sysHits:
        if kind == "MSR":
            print(f"  0x{va:08x}: MSR {name}, {rt} (0x{insn:08x})")
        else:
            print(f"  0x{va:08x}: MRS {rt}, {name} (0x{insn:08x})")

    sites = scanDispatchSites(code, args.baseVa)
    uniqueSmcs = sorted({s["smc"] for s in sites})
    unresolved = sum(1 for s in sites if s["kind"] == "UNRESOLVED")
    print(f"smcIds={len(uniqueSmcs)} dispatchSites={len(sites)} unresolved={unresolved}")

    if args.tableVa:
        words = dumpWords(code, args.baseVa, args.tableVa, args.tableWords)
        print(f"tableDump=0x{args.tableVa:08x} count={len(words)}")
        for va, val in words:
            print(f"  0x{va:08x}: 0x{val:08x}")


def cmdMap(args):
    with open(args.image, "rb") as f:
        raw = f.read()
    code = raw[args.codeOff:args.codeOff + args.codeLen]
    sites = scanDispatchSites(code, args.baseVa)
    macros, usedNames = loadKernelMacros(args.kernel)

    bySmc = {}
    for s in sites:
        bySmc.setdefault(s["smc"], []).append(s)

    for smc in sorted(bySmc):
        names = sorted(set(macros.get(smc, [])))
        used = any(n in usedNames for n in names)
        nameStr = ",".join(names) if names else "-"
        usedStr = "USED" if used else "-"
        for s in bySmc[smc]:
            hStr = f"0x{s['handlerVa']:08x}" if s["handlerVa"] else "-"
            shStr = " SHARED" if s["shared"] else ""
            print(f"0x{smc:08x}  {usedStr:4s}  {s['kind']:10s}  patch=0x{s['patchVa']:08x}  target={hStr}{shStr}  {nameStr}")


def cmdBuild(args):
    with open(args.image, "rb") as f:
        raw = f.read()
    code = raw[args.codeOff:args.codeOff + args.codeLen]
    sites = scanDispatchSites(code, args.baseVa)
    defaultAction, rules = loadPolicy(args.policy)

    patchOwners = {}
    for s in sites:
        action = evalPolicy(s["smc"], defaultAction, rules)
        if s["kind"] == "UNRESOLVED":
            if action == "deny":
                raise ValueError(f"unresolved smc 0x{s['smc']:08x} 0x{s['patchVa']:08x}")
            continue
        patchOwners.setdefault(s["patchVa"], []).append((s, action))

    records = []
    for patchVa, entries in sorted(patchOwners.items()):
        actions = {a for _, a in entries}
        if len(actions) > 1:
            smcs = ",".join(f"0x{s['smc']:08x}:{a}" for s, a in entries)
            raise ValueError(f"policy conflict 0x{patchVa:08x} {smcs}")
        action = next(iter(actions))
        if action != "deny":
            continue
        s = entries[0][0]
        rel = patchVa - args.baseVa
        curWord = struct.unpack_from("<I", code, rel)[0]
        if curWord != s["origInsn"]:
            raise ValueError(f"orig mismatch 0x{patchVa:08x}")
        if s["kind"] == "BEQ_NOP":
            payload = struct.pack("<I", 0xD503201F)
        elif s["kind"] in ("BNE_UNK", "SHARED_B"):
            payload = encodeBranch(patchVa, s["unkVa"])
        else:
            raise ValueError(f"bad kind {s['kind']}")
        records.append((patchVa, payload))

    merged = coalescePatches(records)
    lines = [
        f'id = "{args.modId}"',
        f'name = "{args.modName}"',
        "enabled = true",
        "",
    ]
    for addr, data in merged:
        lines.append("[[dram]]")
        lines.append(f"addr = 0x{addr:08x}")
        lines.append(f'write = "{data.hex()}"')
        lines.append("")

    outDir = os.path.dirname(os.path.abspath(args.out))
    if outDir:
        os.makedirs(outDir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"out={args.out} rawPatches={len(records)} dramRecords={len(merged)}")


def runAdb(adbBin, shellCmd):
    res = subprocess.run([adbBin, "shell", shellCmd], capture_output=True, text=True)
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def cmdProbe(args):
    adbBin = args.adb or os.environ.get("ADB", "adb")
    checks = [
        ("devs", "ls -l /dev/teei* /dev/kvm 2>&1"),
        ("procs", "ps -A -o PID,USER,NAME | grep -E 'teei|fpc|kvm' 2>&1"),
        ("spi1", "ls -l /sys/bus/spi/devices/*spi1* /sys/bus/platform/devices/*spi1* 2>&1"),
        ("irq", "grep -E 'spi|fpc|teei' /proc/interrupts 2>&1"),
        ("emimpu", "dmesg | grep -i emimpu | tail -n 20 2>&1"),
    ]
    for label, cmd in checks:
        rc, out, err = runAdb(adbBin, cmd)
        print(f"[{label}] rc={rc}")
        if out:
            print(out)
        if err:
            print(err)


def addImageArgs(parser):
    parser.add_argument("--image", required=True)
    parser.add_argument("--code-off", dest="codeOff", type=lambda x: int(x, 0), default=0x440)
    parser.add_argument("--code-len", dest="codeLen", type=lambda x: int(x, 0), default=0x3BBC0)
    parser.add_argument("--base-va", dest="baseVa", type=lambda x: int(x, 0), default=0x48C01000)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    pAudit = sub.add_parser("audit")
    addImageArgs(pAudit)
    pAudit.add_argument("--table-va", dest="tableVa", type=lambda x: int(x, 0), default=0x48C39450)
    pAudit.add_argument("--table-words", dest="tableWords", type=int, default=24)
    pAudit.set_defaults(func=cmdAudit)

    pMap = sub.add_parser("map")
    addImageArgs(pMap)
    pMap.add_argument("--kernel", default="")
    pMap.set_defaults(func=cmdMap)

    pBuild = sub.add_parser("build")
    addImageArgs(pBuild)
    pBuild.add_argument("--policy", required=True)
    pBuild.add_argument("--out", required=True)
    pBuild.add_argument("--mod-id", dest="modId", default="60-tee-guard")
    pBuild.add_argument("--mod-name", dest="modName", default="TEE Guard")
    pBuild.set_defaults(func=cmdBuild)

    pProbe = sub.add_parser("probe")
    pProbe.add_argument("--adb", default="")
    pProbe.set_defaults(func=cmdProbe)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
