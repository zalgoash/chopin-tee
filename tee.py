import argparse
import gzip
import hashlib
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import uuid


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


def encodeBl(srcVa, dstVa):
    delta = dstVa - srcVa
    if (delta & 3) != 0:
        raise ValueError(f"unaligned bl 0x{srcVa:x} 0x{dstVa:x}")
    imm26 = delta >> 2
    if imm26 < -(1 << 25) or imm26 >= (1 << 25):
        raise ValueError(f"bl range 0x{srcVa:x} 0x{dstVa:x}")
    return struct.pack("<I", 0x94000000 | (imm26 & 0x03FFFFFF))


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


def parseUuidToken(token, lineNo):
    cleaned = token.replace("-", "").lower()
    if not re.fullmatch(r"[0-9a-f]{32}", cleaned):
        raise ValueError(f"bad uuid line {lineNo}")
    return uuid.UUID(hex=cleaned).hex


def loadPolicy(policyPath):
    defaultAction = "allow"
    rules = []
    denyTas = []
    seenTas = set()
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
            elif op == "denyTa" and len(parts) == 2:
                uhex = parseUuidToken(parts[1], lineNo)
                if uhex not in seenTas:
                    seenTas.add(uhex)
                    denyTas.append(uhex)
            else:
                raise ValueError(f"bad policy line {lineNo}")
    return defaultAction, rules, denyTas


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


def findTool(tcRoot, name):
    direct = shutil.which(name)
    if direct:
        return direct
    root = tcRoot or os.environ.get("TC_ROOT", "")
    if root and os.path.isdir(root):
        matches = []
        for dirPath, _, files in os.walk(root):
            if name in files:
                full = os.path.join(dirPath, name)
                if os.access(full, os.X_OK):
                    matches.append(full)
        if matches:
            matches.sort()
            return matches[0]
    raise ValueError(f"missing tool {name}")


def findMkimgEntry(raw, name):
    target = name.encode("ascii")
    off = 0
    while off + 0x200 <= len(raw):
        magic, dsize = struct.unpack_from("<II", raw, off)
        if magic != 0x58881688:
            break
        entryName = raw[off + 8:off + 40].split(b"\x00", 1)[0]
        if entryName == target:
            if off + 0x200 + dsize > len(raw):
                raise ValueError(f"truncated mkimg {name}")
            return off, dsize
        off = (off + 0x200 + dsize + 0xF) & ~0xF
    raise ValueError(f"missing mkimg {name}")


def extractSbootAndSoter(raw):
    teeOff, teeSize = findMkimgEntry(raw, "tee")
    hdrOff = teeOff + 0x200
    if raw[hdrOff:hdrOff + 8] != b"EET KTM ":
        raise ValueError("bad tee hdr")
    hdrSize = struct.unpack_from("<I", raw, hdrOff + 8)[0]
    payloadSize = struct.unpack_from("<I", raw, hdrOff + 0x14)[0]
    if hdrSize < 0x40 or hdrSize + payloadSize > teeSize:
        raise ValueError("bad tee bounds")
    sbootCode = raw[hdrOff + hdrSize:hdrOff + hdrSize + payloadSize]

    marker = b"\xc2\x88\x5d\x8d\x00\x00\x00\x00"
    hits = []
    pos = 0
    while True:
        idx = sbootCode.find(marker, pos)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + 1
    if len(hits) != 1:
        raise ValueError(f"bad soter marker count={len(hits)}")
    metaRel = hits[0]
    compSize = struct.unpack_from("<I", sbootCode, metaRel + 8)[0]
    gzRel = metaRel + 16
    if gzRel + compSize > len(sbootCode) or sbootCode[gzRel:gzRel + 3] != b"\x1f\x8b\x08":
        raise ValueError("bad soter gzip")
    soterImg = gzip.decompress(sbootCode[gzRel:gzRel + compSize])
    return sbootCode, metaRel, soterImg


def findNopCave(blob, endOff, minBytes):
    nop = b"\x1f\x20\x03\xd5"
    bestOff = -1
    bestLen = 0
    i = 0
    limit = endOff & ~3
    while i < limit:
        if blob[i:i + 4] == nop:
            j = i + 4
            while j < limit and blob[j:j + 4] == nop:
                j += 4
            if (j - i) > bestLen:
                bestOff = i
                bestLen = j - i
            i = j
        else:
            i += 4
    if bestLen < minBytes:
        raise ValueError(f"cave small {bestLen}")
    return bestOff, bestLen


def findAdrpAddRefs(blob, targetOff):
    hits = []
    regs = {}
    for off in range(0, len(blob) - 3, 4):
        insn = struct.unpack_from("<I", blob, off)[0]
        if (insn & 0x9F000000) == 0x90000000:
            rd = insn & 0x1F
            imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
            regs[rd] = (off, (off & ~0xFFF) + (sext(imm, 21) << 12))
        elif (insn & 0xFFC00000) == 0x91000000:
            rn = (insn >> 5) & 0x1F
            imm12 = (insn >> 10) & 0xFFF
            prev = regs.get(rn)
            if prev and 0 < (off - prev[0]) <= 24:
                if prev[1] + imm12 == targetOff:
                    hits.append(off)
    return hits


def findSbootHookSite(sbootCode, metaRel):
    errIdx = sbootCode.find(b"Error: Uncompress ISEE failed!")
    if errIdx < 0 or errIdx >= metaRel:
        raise ValueError("missing sboot anchor")
    refs = findAdrpAddRefs(sbootCode[:metaRel], errIdx)
    if len(refs) != 1:
        raise ValueError(f"bad sboot ref count={len(refs)}")
    matches = []
    scanStart = refs[0]
    scanEnd = min(metaRel - 8, scanStart + 0x80)
    for off in range(scanStart, scanEnd, 4):
        w0, w1 = struct.unpack_from("<II", sbootCode, off)
        if w0 == 0xAA1403E0 and (w1 & 0xFC000000) == 0x94000000:
            hookRel = off + 4
            targetRel = hookRel + (sext(w1 & 0x03FFFFFF, 26) << 2)
            if 0 <= targetRel < metaRel:
                matches.append((hookRel, targetRel))
    if len(matches) != 1:
        raise ValueError(f"bad sboot hook count={len(matches)}")
    return matches[0]


def findSoterModule(soterImg, targetName):
    cnt, tblOff, imgSz = struct.unpack_from("<III", soterImg, 0x14)
    if imgSz != len(soterImg) or tblOff + cnt * 16 > len(soterImg):
        raise ValueError("bad soter table")
    rawTarget = targetName.encode("ascii")
    for i in range(cnt):
        st, en, nm, _ = struct.unpack_from("<IIII", soterImg, tblOff + i * 16)
        if en > len(soterImg) or st >= en or nm >= len(soterImg):
            raise ValueError("bad soter entry")
        endNm = soterImg.index(b"\x00", nm)
        if soterImg[nm:endNm] == rawTarget:
            return st, soterImg[st:en]
    raise ValueError(f"missing module {targetName}")


def parseElf32Sections(elf):
    if len(elf) < 52 or elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        raise ValueError("bad elf32")
    eMach = struct.unpack_from("<H", elf, 18)[0]
    if eMach != 40:
        raise ValueError("bad elf arch")
    shOff = struct.unpack_from("<I", elf, 32)[0]
    shEnt, shNum, shStr = struct.unpack_from("<HHH", elf, 46)
    if shEnt < 40 or shOff + shNum * shEnt > len(elf) or shStr >= shNum:
        raise ValueError("bad shdrs")
    shdrs = [struct.unpack_from("<IIIIIIIIII", elf, shOff + i * shEnt) for i in range(shNum)]
    strOff = shdrs[shStr][4]
    out = {}
    for sh in shdrs:
        endNm = elf.index(b"\x00", strOff + sh[0])
        nm = elf[strOff + sh[0]:endNm].decode("ascii", "replace")
        out[nm] = (sh[3], sh[4], sh[5])
    return out


def findArm32MovRefs(text, textVa, targetVa):
    hits = []
    movw = {}
    for off in range(0, len(text) - 3, 4):
        insn = struct.unpack_from("<I", text, off)[0]
        va = textVa + off
        rd = (insn >> 12) & 0xF
        imm16 = ((insn >> 4) & 0xF000) | (insn & 0xFFF)
        if (insn & 0x0FF00000) == 0x03000000:
            movw[rd] = (va, imm16)
        elif (insn & 0x0FF00000) == 0x03400000:
            prev = movw.get(rd)
            if prev and 0 < (va - prev[0]) <= 24:
                if ((imm16 << 16) | prev[1]) == targetVa:
                    hits.append(va)
    return hits


def decodeArm32Bl(va, insn):
    if (insn & 0x0F000000) == 0x0B000000:
        return (va + 8 + (sext(insn & 0x00FFFFFF, 24) << 2)) & 0xFFFFFFFF
    return None


def findUtsmGates(utsm):
    secs = parseElf32Sections(utsm)
    if ".text" not in secs or ".rodata" not in secs:
        raise ValueError("missing elf sections")
    textVa, textOff, textSz = secs[".text"]
    roVa, roOff, roSz = secs[".rodata"]
    text = utsm[textOff:textOff + textSz]
    ro = utsm[roOff:roOff + roSz]
    vaToOff = textVa - textOff

    def findRoStr(needle):
        idx = ro.find(needle)
        if idx < 0 or ro.find(needle, idx + 1) >= 0:
            raise ValueError("bad rodata anchor")
        return roVa + idx

    wlMsgVa = findRoStr(b"TA whitelist verify enable.")
    blStrVa = findRoStr(b"verify_blacklist\x00")
    wlStrVa = findRoStr(b"verify_whitelist\x00")

    refs = findArm32MovRefs(text, textVa, wlMsgVa)
    if len(refs) != 1:
        raise ValueError(f"bad wl ref count={len(refs)}")
    refVa = refs[0]
    refIdx = (refVa - textVa) // 4

    isWlVa = None
    isWlCallVa = None
    for idx in range(refIdx - 1, max(-1, refIdx - 16), -1):
        va = textVa + idx * 4
        tgt = decodeArm32Bl(va, struct.unpack_from("<I", text, idx * 4)[0])
        if tgt is not None and textVa <= tgt < textVa + textSz:
            isWlVa = tgt
            isWlCallVa = va
            break
    if isWlVa is None:
        raise ValueError("missing wl flag fn")

    verifyWlVa = None
    for idx in range(refIdx + 1, min(len(text) // 4, refIdx + 16)):
        va = textVa + idx * 4
        tgt = decodeArm32Bl(va, struct.unpack_from("<I", text, idx * 4)[0])
        if tgt is not None and textVa <= tgt < textVa + textSz:
            verifyWlVa = tgt
            break
    if verifyWlVa is None:
        raise ValueError("missing wl fn")

    blCallIdx = (isWlCallVa - textVa) // 4
    verifyBlVa = None
    blStrWord = struct.pack("<I", blStrVa)
    for idx in range(blCallIdx - 1, max(-1, blCallIdx - 48), -1):
        va = textVa + idx * 4
        tgt = decodeArm32Bl(va, struct.unpack_from("<I", text, idx * 4)[0])
        if tgt is not None and textVa <= tgt < verifyWlVa:
            tOff = tgt - vaToOff
            scanEnd = min(verifyWlVa - vaToOff, tOff + 0x140)
            if blStrWord in utsm[tOff:scanEnd]:
                verifyBlVa = tgt
                break
    if verifyBlVa is None:
        raise ValueError("missing bl fn")

    wlOff = verifyWlVa - vaToOff
    wlLimit = min(len(utsm), wlOff + 0x180)
    wlEnd = wlLimit
    for off in range(wlOff + 4, wlLimit - 3, 4):
        w = struct.unpack_from("<I", utsm, off)[0]
        if w == wlStrVa or (w & 0xFFFF4000) == 0xE92D4000:
            wlEnd = off
            break

    isWlOff = isWlVa - vaToOff
    blOff = verifyBlVa - vaToOff
    origIsWl, origIsWlRet = struct.unpack_from("<II", utsm, isWlOff)
    if origIsWl != 0xE3A00000 or origIsWlRet != 0xE12FFF1E:
        raise ValueError("bad wl flag stub")
    origBl = struct.unpack_from("<I", utsm, blOff)[0]
    origWl = struct.unpack_from("<I", utsm, wlOff)[0]

    return {
        "isWlOff": isWlOff,
        "blOff": blOff,
        "wlOff": wlOff,
        "blSpace": wlOff - blOff,
        "wlSpace": wlEnd - wlOff,
        "verifyBlVa": verifyBlVa,
        "verifyWlVa": verifyWlVa,
        "origIsWl": origIsWl,
        "origBl": origBl,
        "origWl": origWl,
    }


def emitMovImm32(reg, val):
    lo = val & 0xFFFF
    hi = (val >> 16) & 0xFFFF
    if hi:
        return f"mov {reg}, #0x{lo:x}\n    movk {reg}, #0x{hi:x}, lsl #16"
    return f"mov {reg}, #0x{lo:x}"


def writeAtomic(path, data):
    outDir = os.path.dirname(os.path.abspath(path))
    os.makedirs(outDir, exist_ok=True)
    fd, tmpPath = tempfile.mkstemp(dir=outDir)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmpPath, path)
    except Exception:
        try:
            os.unlink(tmpPath)
        except OSError:
            pass
        raise


def buildSoterGuard(raw, denyTas, soterOutDir, soterBase, modId, modName, tcRoot):
    sbootCode, metaRel, soterImg = extractSbootAndSoter(raw)
    caveRel, caveLen = findNopCave(sbootCode, metaRel, 1024)
    hookRel, targetRel = findSbootHookSite(sbootCode, metaRel)
    utsmOff, utsm = findSoterModule(soterImg, "uTSecManager")
    gates = findUtsmGates(utsm)

    wlData = bytearray(struct.pack("<IIII", 0xE3A00000, 0xE12FFF1E, 0xE320F000, 0xE320F000))
    for uhex in denyTas:
        wlData += uuid.UUID(hex=uhex).bytes_le
    if len(wlData) > gates["blSpace"] or (len(wlData) & 3) != 0:
        raise ValueError(f"ta table overflow {len(wlData)}/{gates['blSpace']}")

    tblVa = gates["verifyBlVa"] + 16
    pcDelta = (gates["verifyWlVa"] + 0x28 + 8) - tblVa
    if pcDelta <= 0:
        raise ValueError("bad pc delta")

    gcc64 = findTool(tcRoot, "aarch64-linux-android-gcc")
    oc64 = findTool(tcRoot, "aarch64-linux-android-objcopy")
    gcc32 = findTool(tcRoot, "arm-linux-androideabi-gcc")
    oc32 = findTool(tcRoot, "arm-linux-androideabi-objcopy")

    with tempfile.TemporaryDirectory() as td:
        wlDataPath = os.path.join(td, "wlData.bin")
        wlCodeS = os.path.join(td, "wlCode.S")
        wlCodeO = os.path.join(td, "wlCode.o")
        wlCodeBin = os.path.join(td, "wlCode.bin")
        hookS = os.path.join(td, "hook.S")
        hookO = os.path.join(td, "hook.o")
        hookBin = os.path.join(td, "hook.bin")

        with open(wlDataPath, "wb") as f:
            f.write(wlData)

        wlCodeSrc = "\n".join([
            ".arm",
            ".syntax unified",
            ".text",
            ".global _start",
            "_start:",
            "    ldrb r3, [r0, #4]",
            "    cmp r3, #0",
            "    moveq r0, #3",
            "    bxeq lr",
            "    ldr r3, [r0, #0x5c]",
            "    cmp r3, #2",
            "    movne r0, #0",
            "    bxne lr",
            "    push {r4, r5}",
            "    add r0, r0, #0x1c",
            f"    sub r1, pc, #0x{pcDelta:x}",
            f"    mov r2, #{len(denyTas)}",
            "outerLoop:",
            "    mov r3, #0",
            "innerLoop:",
            "    ldrb r4, [r0, r3]",
            "    ldrb r5, [r1, r3]",
            "    cmp r4, r5",
            "    bne nextUuid",
            "    add r3, r3, #1",
            "    cmp r3, #16",
            "    bne innerLoop",
            "    pop {r4, r5}",
            "    mov r0, #7",
            "    bx lr",
            "nextUuid:",
            "    add r1, r1, #16",
            "    subs r2, r2, #1",
            "    bne outerLoop",
            "    pop {r4, r5}",
            "    mov r0, #0",
            "    bx lr",
            "",
        ])
        with open(wlCodeS, "w", encoding="utf-8") as f:
            f.write(wlCodeSrc)
        subprocess.check_call([gcc32, "-c", wlCodeS, "-o", wlCodeO])
        subprocess.check_call([oc32, "-O", "binary", wlCodeO, wlCodeBin])
        with open(wlCodeBin, "rb") as f:
            wlCode = f.read()
        if len(wlCode) > gates["wlSpace"] or (len(wlCode) & 3) != 0:
            raise ValueError(f"wl code overflow {len(wlCode)}/{gates['wlSpace']}")

        subInsn = struct.unpack_from("<I", wlCode, 0x28)[0]
        if (subInsn & 0xFFFFF000) != 0xE24F1000:
            raise ValueError(f"bad adr insn 0x{subInsn:08x}")
        rot = ((subInsn >> 8) & 0xF) * 2
        imm8 = subInsn & 0xFF
        decodedImm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
        if ((gates["verifyWlVa"] + 0x28 + 8 - decodedImm) & 0xFFFFFFFF) != tblVa:
            raise ValueError("bad adr target")

        flushStart = min(gates["isWlOff"], gates["blOff"]) & ~0x3F
        flushEnd = (max(gates["isWlOff"] + 4, gates["wlOff"] + len(wlCode)) + 0x3F) & ~0x3F
        flushLen = flushEnd - flushStart

        hookSrc = "\n".join([
            ".text",
            ".global _start",
            "_start:",
            "    stp x0, x1, [sp, #-64]!",
            "    stp x2, x3, [sp, #16]",
            "    stp x4, x5, [sp, #32]",
            "    stp x6, x30, [sp, #48]",
            f"    {emitMovImm32('x1', utsmOff)}",
            "    add x1, x0, x1",
            "    ldr w2, [x1]",
            f"    {emitMovImm32('w3', 0x464C457F)}",
            "    cmp w2, w3",
            "    b.ne done",
            f"    {emitMovImm32('w4', gates['isWlOff'])}",
            "    ldr w2, [x1, x4]",
            f"    {emitMovImm32('w3', gates['origIsWl'])}",
            "    cmp w2, w3",
            "    b.ne done",
            f"    {emitMovImm32('w4', gates['blOff'])}",
            "    ldr w2, [x1, x4]",
            f"    {emitMovImm32('w3', gates['origBl'])}",
            "    cmp w2, w3",
            "    b.ne done",
            f"    {emitMovImm32('w4', gates['wlOff'])}",
            "    ldr w2, [x1, x4]",
            f"    {emitMovImm32('w3', gates['origWl'])}",
            "    cmp w2, w3",
            "    b.ne done",
            f"    {emitMovImm32('w4', gates['isWlOff'])}",
            f"    {emitMovImm32('w3', 0xE3A00001)}",
            "    str w3, [x1, x4]",
            "    adr x2, wlData",
            f"    {emitMovImm32('w4', gates['blOff'])}",
            "    add x3, x1, x4",
            f"    mov w5, #{len(wlData) // 4}",
            "1:",
            "    ldr w6, [x2], #4",
            "    str w6, [x3], #4",
            "    subs w5, w5, #1",
            "    b.ne 1b",
            "    adr x2, wlCode",
            f"    {emitMovImm32('w4', gates['wlOff'])}",
            "    add x3, x1, x4",
            f"    mov w5, #{len(wlCode) // 4}",
            "2:",
            "    ldr w6, [x2], #4",
            "    str w6, [x3], #4",
            "    subs w5, w5, #1",
            "    b.ne 2b",
            f"    {emitMovImm32('w4', flushStart)}",
            "    add x2, x1, x4",
            f"    {emitMovImm32('w5', flushLen)}",
            "    add x3, x2, x5",
            "3:",
            "    dc cvau, x2",
            "    add x2, x2, #64",
            "    cmp x2, x3",
            "    b.lo 3b",
            "    dsb ish",
            "    ic iallu",
            "    dsb ish",
            "    isb",
            "done:",
            "    ldp x6, x30, [sp, #48]",
            "    ldp x4, x5, [sp, #32]",
            "    ldp x2, x3, [sp, #16]",
            "    ldp x0, x1, [sp], #64",
            "    nop",
            ".align 2",
            "wlData:",
            f'    .incbin "{wlDataPath}"',
            ".align 2",
            "wlCode:",
            f'    .incbin "{wlCodeBin}"',
            "",
        ])
        with open(hookS, "w", encoding="utf-8") as f:
            f.write(hookSrc)
        subprocess.check_call([gcc64, "-c", hookS, "-o", hookO])
        subprocess.check_call([oc64, "-O", "binary", hookO, hookBin])
        with open(hookBin, "rb") as f:
            hook = bytearray(f.read())

    codeEnd = len(hook) - len(wlCode) - len(wlData)
    nopOffsets = [o for o in range(0, codeEnd, 4) if struct.unpack_from("<I", hook, o)[0] == 0xD503201F]
    if len(nopOffsets) != 1:
        raise ValueError(f"bad nop count={len(nopOffsets)}")
    bOff = nopOffsets[0]
    hook[bOff:bOff + 4] = encodeBranch(caveRel + bOff, targetRel)
    if len(hook) > caveLen:
        raise ValueError(f"cave overflow {len(hook)}/{caveLen}")
    blBytes = encodeBl(hookRel, caveRel)

    hookPath = os.path.join(soterOutDir, "hook.bin")
    tomlPath = os.path.join(soterOutDir, "module.toml")
    tomlLines = [
        f'id = "{modId}"',
        f'name = "{modName}"',
        "enabled = true",
        "",
        "[[dram]]",
        f"addr = 0x{soterBase + caveRel:08x}",
        'file = "hook.bin"',
        "",
        "[[dram]]",
        f"addr = 0x{soterBase + hookRel:08x}",
        f'write = "{blBytes.hex()}"',
        "",
    ]
    writeAtomic(hookPath, bytes(hook))
    writeAtomic(tomlPath, "\n".join(tomlLines).encode("utf-8"))
    print(f"soterOut={soterOutDir} denyTas={len(denyTas)} cave=0x{soterBase + caveRel:08x} hook=0x{soterBase + hookRel:08x} hookLen={len(hook)}/{caveLen}")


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
    defaultAction, rules, denyTas = loadPolicy(args.policy)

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

    writeAtomic(args.out, "\n".join(lines).encode("utf-8"))
    print(f"out={args.out} rawPatches={len(records)} dramRecords={len(merged)}")

    if args.soterOut:
        if not denyTas:
            raise ValueError("empty denyTa")
        buildSoterGuard(raw, denyTas, args.soterOut, args.soterBase, args.soterModId, args.soterModName, args.tcRoot)
    elif denyTas:
        print("soterSkipped=noOut")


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
    pBuild.add_argument("--soter-out", dest="soterOut", default="")
    pBuild.add_argument("--soter-base", dest="soterBase", type=lambda x: int(x, 0), default=0x70000000)
    pBuild.add_argument("--soter-mod-id", dest="soterModId", default="70-soter-guard")
    pBuild.add_argument("--soter-mod-name", dest="soterModName", default="Soter TA Guard")
    pBuild.add_argument("--tc-root", dest="tcRoot", default="")
    pBuild.set_defaults(func=cmdBuild)

    pProbe = sub.add_parser("probe")
    pProbe.add_argument("--adb", default="")
    pProbe.set_defaults(func=cmdProbe)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
