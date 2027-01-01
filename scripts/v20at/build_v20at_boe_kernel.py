#!/usr/bin/env python3
"""Build the complete v20at BOE iPadOS 27.0.1 (24A446, arm64e) XNU kernel in CI.

Zero hardcoded developer paths. Embeds deterministic DMCA-clean non-zero firmware
placeholders (mali_csffw.bin + novatek_ts_fw_boe.bin) via patch_fw_const.py so real
operator-local vendor blobs are injected strictly offline on Linux before packing.

Produces under --out:
  kernel/kernel.macho             Sealed MH_FILESET kernel collection (prelinked + HMAC sealed)
  kernel/kernel.json              XnuPrelink report
  kernel/kernel.map.json          XnuPrelink pairing map
  kernel/build-summary.json       Verification & audit summary
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tomllib

SCRIPT_DIR = Path(__file__).resolve().parent

# 24A446 verified ABI constants (unslid VAs; slide = 0x1F000000000)
BSD_VT_VA = 0xFFFFFE00083A98F0
BSD_C2_VA = 0xFFFFFE000A409848
BSD_D2_VA = 0xFFFFFE000A409880
IOSURFACE_CREATE_VA = 0xFFFFFE000A444A68
AGX_VT_VA = 0xFFFFFE000832F2E8
IOHID_SLOTS = 207
IOSERVICE_SLOTS = 168
HID_PURE_SLOT = 181
EXPECTED_OWNER_KEY_SHA256 = "a1e25f857df77d9ab88a302984a8542ac291e6c11521165f9628e9b4a05bf16a"

THREAD_TID_ORIG_VA = "0xfffffe000ad94128"
THREAD_SET_ALLOC_NAME_ORIG_VA = "0xfffffe000ad94e9c"


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def replace_exact(text: str, old: str, new: str, label: str, expected: int = 1) -> str:
    cnt = text.count(old)
    if cnt != expected:
        raise RuntimeError(f"Anchor mismatch [{label}]: expected {expected}, got {cnt}")
    return text.replace(old, new)


def replace_if_present(text: str, old: str, new: str, label: str) -> tuple[str, bool]:
    cnt = text.count(old)
    if cnt == 0:
        print(f"      [skip] {label} (anchor absent / already applied)", flush=True)
        return text, False
    if cnt != 1:
        raise RuntimeError(f"Anchor mismatch [{label}]: expected 1, got {cnt}")
    return text.replace(old, new, 1), True


def c_bytes(data: bytes) -> str:
    rows = [", ".join(f"0x{b:02x}" for b in data[i : i + 16]) for i in range(0, len(data), 16)]
    return "{\n    " + ",\n    ".join(rows) + "\n}"


def collect_syms(img, wanted: set[str]) -> dict[str, int]:
    return {
        name: addr
        for addr, names in img.symbols().items()
        for name in names
        if name in wanted
    }


def nm_syms_map(macho_path: Path, nm_bin: str) -> dict[str, int]:
    syms: dict[str, int] = {}
    out = subprocess.check_output([nm_bin, "-n", str(macho_path)], text=True)
    for line in out.splitlines():
        if line.startswith("Symbols for ") and not line.startswith("Symbols for com.apple.kernel:"):
            break
        parts = line.split()
        if len(parts) == 3 and parts[0] != "Symbols":
            try:
                syms[parts[2]] = int(parts[0], 16)
            except ValueError:
                pass
    return syms


def assert_zero_mod_init(objdump_bin: str, path: Path) -> None:
    oh = subprocess.check_output([objdump_bin, "-h", str(path)], text=True)
    if "__mod_init_func" in oh:
        raise RuntimeError(f"Unexpected __mod_init_func in {path.name}!\n{oh}")


def mod_init_sizes(objdump_bin: str, macho: Path) -> list[int]:
    oh = subprocess.check_output([objdump_bin, "-h", str(macho)], text=True)
    return [int(l.split()[2], 16) for l in oh.splitlines() if "__mod_init_func" in l and len(l.split()) >= 3]


def compile_from_rec(s4, rec: dict, src: Path, out: Path, extra_flags=(), prepend_flags=(), drop_prefixes=(), cwd: str | None = None) -> Path:
    src_p, out_p = Path(src), Path(out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    cmd = s4.build_compile_command(
        rec,
        src_p,
        out_p,
        extra_flags=extra_flags,
        prepend_flags=prepend_flags,
        drop_prefixes=drop_prefixes,
    )
    res = subprocess.run(cmd, cwd=cwd or rec.get("directory") or str(s4.OBJ_DIR), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Compile FAILED for {src_p.name}:\n{res.stderr}\n{res.stdout}")
    s4.KERNEL_TARGET.check_object(out_p.read_bytes(), out_p.name)
    return out_p


def find_vtable_fileoff(obj_bytes: bytes, vt_sym: str) -> tuple[int, int, int, list[tuple[int, int, int, int]]]:
    """Return (vt_va, sec_va, sec_fileoff, commands) for vt_sym inside an MH_OBJECT."""
    commands = []
    off = 32
    for _ in range(struct.unpack_from("<I", obj_bytes, 16)[0]):
        k, sz = struct.unpack_from("<II", obj_bytes, off)
        commands.append((k, off, sz))
        off += sz
    (symtab,) = [o for k, o, _ in commands if k == 2]
    symoff, symcount, strings, _ = struct.unpack_from("<4I", obj_bytes, symtab + 8)
    vt_va = None
    for i in range(symcount):
        strx, n_type, _, _, va = struct.unpack_from("<IBBHQ", obj_bytes, symoff + 16 * i)
        if (n_type & 0xE0) == 0 and (n_type & 0x0E) == 0x0E:
            at = strings + strx
            if obj_bytes[at : obj_bytes.index(b"\0", at)].decode() == vt_sym:
                vt_va = va
                break
    if vt_va is None:
        raise KeyError(f"{vt_sym} not found in object")
    for k, o, _ in commands:
        if k == 0x19:
            sc = struct.unpack_from("<I", obj_bytes, o + 64)[0]
            for idx in range(sc):
                at = o + 72 + idx * 80
                sva, ssz, sfo = struct.unpack_from("<QQI", obj_bytes, at + 32)
                if sva <= vt_va < sva + ssz:
                    return vt_va, sva, sfo, commands
    raise RuntimeError(f"Section containing {vt_sym} ({vt_va:#x}) not found")


def repair_slot16_dispatch(obj_bytes: bytearray, vt_sym: str, s4) -> tuple[bool, list]:
    compiled, _, symoff, symcount, strings = s4.parse_object_vtable(bytes(obj_bytes), vt_sym)
    legacy_sym = "__ZN15OSMetaClassBase25_RESERVEDOSMetaClassBase3Ev"
    dispatch_sym = "__ZN15OSMetaClassBase8DispatchE5IORPC"
    repaired = False
    if len(compiled) > 16 and compiled[16][0] == legacy_sym:
        matches = []
        for idx in range(symcount):
            strx, kind, _, _, _ = struct.unpack_from("<IBBHQ", obj_bytes, symoff + 16 * idx)
            at = strings + strx
            nm = obj_bytes[at : obj_bytes.index(b"\0", at)].decode()
            if kind == 1 and nm == dispatch_sym:
                matches.append(idx)
        if len(matches) != 1:
            raise RuntimeError(f"{vt_sym}: expected 1 undefined {dispatch_sym}, got {matches}")
        reloc_off = compiled[16][2]
        orig_word = struct.unpack_from("<I", obj_bytes, reloc_off)[0]
        struct.pack_into("<I", obj_bytes, reloc_off, (orig_word & 0xFF000000) | matches[0])
        repaired = True
        compiled, _, _, _, _ = s4.parse_object_vtable(bytes(obj_bytes), vt_sym)
    return repaired, compiled


def patch_object_blraa(obj_bytes: bytearray, div_remap: dict[int, tuple[int, int]]) -> list[tuple[str, str, int, str, str]]:
    if not div_remap:
        return []
    off = 32
    ncmds = struct.unpack_from("<I", obj_bytes, 16)[0]
    text_va = text_sz = text_fo = None
    for _ in range(ncmds):
        k, sz = struct.unpack_from("<II", obj_bytes, off)
        if k == 0x19:
            sc = struct.unpack_from("<I", obj_bytes, off + 64)[0]
            for i in range(sc):
                at = off + 72 + i * 80
                sname = obj_bytes[at : at + 16].split(b"\x00", 1)[0].decode("latin1")
                sva, ssz, sfo = struct.unpack_from("<QQI", obj_bytes, at + 32)
                if sname == "__text":
                    text_va, text_sz, text_fo = sva, ssz, sfo
        off += sz
    if text_fo is None:
        return []
    patched = []
    for p in range(0, text_sz - 4, 4):
        fo = text_fo + p
        insn, next_insn = struct.unpack_from("<II", obj_bytes, fo)
        if (insn & 0xFFE0001E) == 0xF2E00010:
            rd = insn & 0x1F
            imm16 = (insn >> 5) & 0xFFFF
            if (next_insn & 0xFFDFFC00) == 0xD71F0800 and (next_insn & 0x1F) == rd and imm16 in div_remap:
                slot_idx, apple_div = div_remap[imm16]
                struct.pack_into("<I", obj_bytes, fo, (insn & ~(0xFFFF << 5)) | (apple_div << 5))
                kind = "blraa" if (next_insn & 0x00200000) else "braa"
                patched.append((hex(text_va + p), kind, slot_idx, hex(imm16), hex(apple_div)))
    return patched


def decode_adrp_add(insns: tuple[int, ...], pc0: int, reg: int) -> int | None:
    if len(insns) < 2:
        return None
    a, add = insns[0], insns[1]
    if (a & 0x9F00001F) != (0x90000000 | reg):
        return None
    if (add & 0xFFC003FF) != (0x91000000 | (reg << 5) | reg):
        return None
    imm = (((a >> 5) & 0x7FFFF) << 2) | ((a >> 29) & 3)
    if imm & 0x100000:
        imm -= 0x200000
    return (pc0 & ~4095) + imm * 4096 + ((add >> 10) & 4095)


def sign_extend_26(v: int) -> int:
    return v - 0x4000000 if (v & 0x2000000) else v


def scan_24a446_ioaes(kc, s4) -> dict:
    """Dynamically scan 24A446 com.apple.iokit.IOCryptoAcceleratorFamily for IOAESAccelerator ABI."""
    bid = "com.apple.iokit.IOCryptoAcceleratorFamily"
    if bid not in kc.entries:
        raise RuntimeError(f"Missing {bid} in kernelcache")
    _va0, foff0 = kc.entries[bid]
    kimg = s4.Image(kc.data, at=foff0)
    segs = {s["name"]: s for s in kimg.segments}
    text = segs["__TEXT_EXEC"]
    const = segs["__DATA_CONST"]
    t_lo, t_hi = text["va"], text["va"] + text["size"]
    data = kc.data

    def read_va(va: int, n: int) -> bytes | None:
        for s in kimg.segments:
            if s["va"] <= va and va + n <= s["va"] + s["filesize"]:
                o = s["fileoff"] + (va - s["va"])
                return data[o : o + n]
        return None

    def ret_addr(fn_va: int) -> int | None:
        raw = read_va(fn_va, 16)
        if not raw or len(raw) < 16:
            return None
        ins = struct.unpack("<4I", raw)
        idx = 1 if ins[0] in (0xD503245F, 0xD503249F, 0xD50324DF) else 0
        a, add, ret = ins[idx : idx + 3]
        if (a & 0x9F00001F) != 0x90000000 or (add & 0xFFC003FF) != 0x91000000 or ret != 0xD65F03C0:
            return None
        return decode_adrp_add((a, add), fn_va + idx * 4, 0)

    fixups = kc.fixups()
    hits = []
    for v in range(const["va"], const["va"] + const["size"] - 32, 8):
        if read_va(v, 16) != b"\x00" * 16 or (v + 16) not in fixups:
            continue
        slots = []
        cur = v + 16
        while cur in fixups:
            slots.append(fixups[cur])
            cur += 8
        for si, (tgt, _auth, _key, _div, _ad) in enumerate(slots):
            if t_lo <= tgt < t_hi:
                sa = ret_addr(tgt)
                if sa is not None and read_va(sa, 8) == b"AES-CBC\x00":
                    hits.append((v, slots, si))
                    break
    if len(hits) != 1:
        raise RuntimeError(f"Expected unique IOAESAccelerator vtable in {bid}, got {len(hits)}")
    vt_va, target_slots, alg_slot = hits[0]
    if len(target_slots) != 181:
        raise RuntimeError(f"Expected 181 IOAESAccelerator slots, got {len(target_slots)}")
    if alg_slot != 168:
        raise RuntimeError(f"Unexpected getAlgorithmName slot {alg_slot} (expected 168)")

    meta_va = ret_addr(target_slots[7][0])
    if meta_va is None:
        raise RuntimeError("Could not decode IOAESAccelerator::getMetaClass() -> gMetaClass")

    # D1 is slot 0; verify D2 sits at D1 - 8 (with bti c) and shares the same tail-call target.
    d1_va = target_slots[0][0]
    d2_va = d1_va - 8
    d2_w0, d2_w1 = struct.unpack("<II", read_va(d2_va, 8))
    d1_w0, d1_w1 = struct.unpack("<II", read_va(d1_va, 8))
    if d2_w0 != 0xD503245F or d1_w0 != 0xD503245F:
        raise RuntimeError(f"Expected BTI C at D2 ({d2_va:#x}) and D1 ({d1_va:#x})")
    if (d2_w1 & 0xFC000000) != 0x14000000 or (d1_w1 & 0xFC000000) != 0x14000000:
        raise RuntimeError("Expected unconditional branch tail-calls at D2/D1")
    d2_tgt = d2_va + 4 + sign_extend_26(d2_w1 & 0x3FFFFFF) * 4
    d1_tgt = d1_va + 4 + sign_extend_26(d1_w1 & 0x3FFFFFF) * 4
    if d2_tgt != d1_tgt or not (t_lo <= d2_tgt < t_hi):
        raise RuntimeError(f"D2/D1 branch targets mismatch: {d2_tgt:#x} vs {d1_tgt:#x}")

    # Find the 2 arm64e pacibsp protected constructors storing signed vt_va+16 (via adrp x16; add x16, #off; add x16, x16, #0x10).
    ctors = []
    for pva in range(t_lo, t_hi - 48, 4):
        ins = struct.unpack("<12I", read_va(pva, 48))
        # pacibsp; stp x29, x30, [sp, #-16]!; mov x29, sp; bl parent; adrp x16, ...; add x16, x16, #lo; add x16, x16, #0x10
        if ins[0:3] != (0xD503237F, 0xA9BF7BFD, 0x910003FD):
            continue
        if (ins[3] & 0xFC000000) != 0x94000000:
            continue
        base_vt = decode_adrp_add((ins[4], ins[5]), pva + 16, 16)
        if base_vt == vt_va and ins[6] == 0x91004210:
            callee = pva + 12 + sign_extend_26(ins[3] & 0x3FFFFFF) * 4
            if t_lo <= callee < t_hi:
                ctors.append((pva, callee))
    if len(ctors) != 2 or ctors[0][1] != ctors[1][1]:
        raise RuntimeError(f"Expected 2 identical IOAESAccelerator protected constructors, got {ctors}")

    overrides_lt168 = [i for i in range(168) if t_lo <= target_slots[i][0] < t_hi]
    print(
        f"[aes-scan] 24A446 IOAESAccelerator vt={vt_va:#x} meta={meta_va:#x} "
        f"C2={ctors[0][0]:#x} D2={d2_va:#x} slots=181 lt168={overrides_lt168}",
        flush=True,
    )
    return {
        "vt_va": vt_va,
        "meta_va": meta_va,
        "c2_va": ctors[0][0],
        "c2_alias_va": ctors[1][0],
        "d2_va": d2_va,
        "d1_va": d1_va,
        "target_slots": target_slots,
        "t_lo": t_lo,
        "t_hi": t_hi,
        "overrides_lt168": overrides_lt168,
    }


def extract_link_command(work_dir: Path, obj_dir: Path) -> tuple[list[str], Path, list[str], list[str]]:
    """Extract (flags, filelist_path, common_objs, orig_archives) from built XNU obj_dir."""
    fl_path = obj_dir / "link.filelist"
    ldflags_path = obj_dir / ".LDFLAGS"
    arch_path = obj_dir / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
    if not fl_path.is_file():
        alt = obj_dir / "mach.development.bcm2837.link/mach.development.bcm2837.linkfilelist"
        if alt.is_file():
            fl_path = alt
    for req in (fl_path, ldflags_path, arch_path):
        if not req.is_file():
            raise RuntimeError(f"Missing XNU link metadata: {req}")
    flags = shlex.split(ldflags_path.read_text().replace("\x00", ""))
    orig_archives = shlex.split(arch_path.read_text())
    common = [c for c in ("version.o", "lastkerneldataconst.o", "lastkernelconstructor.o") if (obj_dir / c).is_file()]
    if len(common) != 3:
        raise RuntimeError(f"Expected version.o/lastkerneldataconst.o/lastkernelconstructor.o in {obj_dir}, found {common}")
    return flags, fl_path, common, orig_archives


def build_armcpu_archive(s4, device: Path, tmp: Path, ar_bin: str, objdump_bin: str) -> Path:
    src = device / "nativemali/drivers/ipados27-nativemali/kdriver/ArmCpu.cpp"
    obj = tmp / "armcpu/ArmCpu.o"
    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    compile_from_rec(s4, cpp_rec, src, obj, extra_flags=["-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations"])
    arc = tmp / "armcpu/libArmCpu.boe.a"
    s4.make_archive(arc, [obj])
    print(f"[1/12] Built {arc.name} ({arc.stat().st_size:,} B)", flush=True)
    return arc


def build_power_obj(s4, device: Path, tmp: Path) -> Path:
    pdir = tmp / "power"
    pdir.mkdir(parents=True, exist_ok=True)
    orig = (device / "nativemali/drivers/power/Tb375fcPower.cpp").read_text()
    txt = replace_exact(
        orig,
        "extern void clock_get_calendar_microtime(clock_sec_t *secs, clock_usec_t *microsecs);\n}",
        "extern void clock_get_calendar_microtime(clock_sec_t *secs, clock_usec_t *microsecs);\n"
        "extern volatile uint32_t gTb375fcDisplayOff __attribute__((weak));\n"
        "void tb375fc_power_dump_history(void);\n}",
        "Tb375fcPower v20as decls",
    )
    txt = replace_exact(
        txt,
        "static AppleSmartBattery *g_battery = nullptr;\n",
        "static AppleSmartBattery *g_battery = nullptr;\n"
        "struct Tb375fcPwrSample {\n"
        "    uint32_t uptime_s;\n"
        "    uint8_t  pwr;\n"
        "    uint8_t  soc;\n"
        "    uint8_t  disp_off;\n"
        "    uint8_t  pad;\n"
        "    uint16_t vbat_mv;\n"
        "    int16_t  ibat_ma;\n"
        "    uint16_t temp_dk;\n"
        "};\n"
        "static constexpr uint32_t kPwrHistCap = 64U;\n"
        "static Tb375fcPwrSample g_pwr_hist[kPwrHistCap] = {};\n"
        "static volatile uint32_t g_pwr_hist_head = 0U;\n"
        "static volatile uint32_t g_pwr_hist_count = 0U;\n"
        'extern "C" void tb375fc_power_dump_history(void) {\n'
        "    const uint32_t head = __atomic_load_n(&g_pwr_hist_head, __ATOMIC_ACQUIRE);\n"
        "    const uint32_t cnt  = __atomic_load_n(&g_pwr_hist_count, __ATOMIC_ACQUIRE);\n"
        "    const uint32_t n    = (cnt > kPwrHistCap) ? kPwrHistCap : cnt;\n"
        '    kprintf("[tb375fc-pwr-hist] BEGIN count=%u total=%u\\n", n, head);\n'
        "    for (uint32_t i = 0; i < n; ++i) {\n"
        "        const uint32_t slot = (head - n + i) & (kPwrHistCap - 1U);\n"
        "        const Tb375fcPwrSample s = g_pwr_hist[slot];\n"
        "        const int32_t mw = (static_cast<int32_t>(s.vbat_mv) * static_cast<int32_t>(s.ibat_ma)) / 1000;\n"
        '        kprintf("[tb375fc-pwr-hist] #%02u t=%us pwr=%u disp_off=%u soc=%u%% vbat=%umV ibat=%dmA p=%dmW temp=%udK\\n",\n'
        "                i, s.uptime_s, (unsigned)s.pwr, (unsigned)s.disp_off, (unsigned)s.soc,\n"
        "                (unsigned)s.vbat_mv, (int)s.ibat_ma, (int)mw, (unsigned)s.temp_dk);\n"
        "    }\n"
        '    kprintf("[tb375fc-pwr-hist] END\\n");\n'
        "}\n",
        "Tb375fcPower v20as ring buffer",
    )
    txt = replace_exact(
        txt,
        "        bool is_charging = ext && ((chg_st == 4U) || (chg_st == 3U) || (ibat > 10)) && (soc < 100U);\n"
        "        tb375fc_ensure_battery_service(soc, vbat, ibat, temp_dk, cycles, ext, is_charging, aicr_ma);",
        "        bool is_charging = ext && ((chg_st == 4U) || (chg_st == 3U) || (ibat > 10)) && (soc < 100U);\n"
        "        {\n"
        "            uint64_t up_t = 0, up_ns = 0;\n"
        "            clock_get_uptime(&up_t);\n"
        "            absolutetime_to_nanoseconds(up_t, &up_ns);\n"
        "            const uint8_t d_off = (&gTb375fcDisplayOff != nullptr &&\n"
        "                                   __atomic_load_n(&gTb375fcDisplayOff, __ATOMIC_ACQUIRE) != 0u) ? 1U : 0U;\n"
        "            const uint32_t h = g_pwr_hist_head;\n"
        "            const uint32_t idx = h & (kPwrHistCap - 1U);\n"
        "            g_pwr_hist[idx].uptime_s = static_cast<uint32_t>(up_ns / 1000000000ULL);\n"
        "            g_pwr_hist[idx].pwr      = ext ? 1U : 0U;\n"
        "            g_pwr_hist[idx].soc      = static_cast<uint8_t>(soc > 100U ? 100U : soc);\n"
        "            g_pwr_hist[idx].disp_off = d_off;\n"
        "            g_pwr_hist[idx].pad      = 0U;\n"
        "            g_pwr_hist[idx].vbat_mv  = vbat;\n"
        "            g_pwr_hist[idx].ibat_ma  = ibat;\n"
        "            g_pwr_hist[idx].temp_dk  = static_cast<uint16_t>(temp_dk);\n"
        "            __atomic_store_n(&g_pwr_hist_head, h + 1U, __ATOMIC_RELEASE);\n"
        "            if (g_pwr_hist_count < kPwrHistCap) {\n"
        "                __atomic_store_n(&g_pwr_hist_count, g_pwr_hist_count + 1U, __ATOMIC_RELEASE);\n"
        "            }\n"
        "        }\n"
        "        tb375fc_ensure_battery_service(soc, vbat, ibat, temp_dk, cycles, ext, is_charging, aicr_ma);",
        "Tb375fcPower v20as record sample",
    )
    assert "tb375fc_cdc_flush_now" not in txt
    src = pdir / "Tb375fcPower.cpp"
    src.write_text(txt)
    obj = pdir / "Tb375fcPower.o"
    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    compile_from_rec(s4, cpp_rec, src, obj, extra_flags=["-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations"])
    print(f"[2/12] Built {obj.name} ({obj.stat().st_size:,} B)", flush=True)
    return obj


def build_stubs_archive(s4, device: Path, tmp: Path, objdump_bin: str) -> Path:
    sdir = tmp / "stubs"
    sdir.mkdir(parents=True, exist_ok=True)
    stubs_c = sdir / "Tb375fcStubsBoe.c"
    stubs_c.write_text(
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "volatile uint32_t boot_log_rounds;\n"
        "int sheng_boot_watchdog_policy(void *process, uint64_t scratch) { (void)process; (void)scratch; return 0; }\n"
        "void tb375fc_bluetooth_probe(void) {}\n"
        "bool native_adreno_fences(uint32_t *submitted, uint32_t *retired) { (void)submitted; (void)retired; return false; }\n"
        "bool native_adreno_fences_detail(uint32_t *submitted, uint32_t *retired, uint32_t *detail) { (void)submitted; (void)retired; (void)detail; return false; }\n"
        "int native_gpu_trace_enabled(void) { return 0; }\n"
        "void native_gpu_trace_record(uint32_t event, uint32_t pid, const uint64_t *values, uint32_t count) { (void)event; (void)pid; (void)values; (void)count; }\n"
        "uint32_t native_ufs_dpu_map(unsigned slot, const uint64_t *pages, unsigned count) { (void)slot; (void)pages; (void)count; return 0u; }\n"
        "volatile uint32_t native_ufs_dpu_state = 0u;\n"
        "void tb375fc_diag_early_init(void) {}\n"
        "int tb375fc_diag_vm_ready(void) { return 0; }\n"
        "void tb375fc_diag_putc(char c) { (void)c; }\n"
        "void tb375fc_diag_msgbuf_putc(char c) { (void)c; }\n"
        "void tb375fc_diag_stage(const char *text) { (void)text; }\n"
        "void tb375fc_diag_panic(const char *text) { (void)text; }\n"
        "void tb375fc_diag_poll(void) {}\n"
        "int tb375fc_diag_flush(void) { return 0; }\n"
        "int tb375fc_diag_stop(void) { return 0; }\n"
        "uint32_t tb375fc_diag_last_error(void) { return 0u; }\n"
    )
    c_rec = s4.load_compile_record("osfmk/DEVELOPMENT/startup.o.json")
    kit = device / "package"
    diag_glue_boe_c = sdir / "Tb375fcDiagGlueBoe.c"
    diag_glue_txt = (kit / "Tb375fcDiagGlue.c").read_text()
    diag_glue_txt = replace_exact(
        diag_glue_txt,
        "if (wdt && seconds < WDT_PET_SECONDS) {",
        "if (wdt) {",
        "Tb375fcDiagGlue continuous TOPRGU pet",
    )
    diag_glue_boe_c.write_text(diag_glue_txt)
    objs = []
    for src in (stubs_c, diag_glue_boe_c):
        obj = sdir / (src.stem + ".o")
        compile_from_rec(
            s4, c_rec, src, obj,
            extra_flags=["-I", str(kit), "-mgeneral-regs-only", "-Wno-error"],
        )
        objs.append(obj)
    arc = sdir / "libTb375fcStubsBoe.a"
    s4.make_archive(arc, objs)
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[3/12] Built {arc.name} ({arc.stat().st_size:,} B, no native_ufs_store_* collision)", flush=True)
    return arc


def build_storage_archive(
    s4, framework: Path, device: Path, work: Path, tmp: Path, kc, data_uuid: str, deferred_hdr: Path, objdump_bin: str
) -> Path:
    sdir = tmp / "storage"
    sdir.mkdir(parents=True, exist_ok=True)
    nm_root = device / "nativemali/drivers/ipados27-nativemali/mt6897-drivers"
    drv_dir = nm_root / "drivers"
    stor_dir = nm_root / "storage-build"

    tree = work / "tree" if (work / "tree/build/xnu").is_dir() else framework
    stor_inc = tree / "build/tb375fc-storage/headers/include"
    if not stor_inc.is_dir():
        stor_inc = sdir / "headers/include"
        subprocess.run(
            [
                sys.executable, str(framework / "scripts/prepare-storage-headers.py"),
                str(tree / "refer/IOStorageFamily"), "7edb88fbae296fb7c8ce2f64e115e116e566d51c",
                str(sdir / "headers"),
            ],
            check=True,
        )

    # Copy layout header (verified byte-exact against work/roots-24A446)
    shutil.copy2(stor_dir / "ipados-root-layout.generated.h", sdir / "ipados-root-layout.generated.h")

    # Emit VerifiedTableCache.h (paged SHA-256 hash-table cache required by Tb375fcIpadosRoot.h).
    # Every table page loaded from UFS is authenticated against the immutable VM_PROT_READ pageHashes
    # array before caching, and every data block is authenticated against its 32-byte entry.
    (sdir / "VerifiedTableCache.h").write_text(r"""/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "verified_root.h"

static inline bool vrootSame(const void *a, const void *b, size_t n)
{
    const uint8_t *pa = static_cast<const uint8_t *>(a);
    const uint8_t *pb = static_cast<const uint8_t *>(b);
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(pa[i] ^ pb[i]);
    return diff == 0;
}

struct VrootTable {
    const uint8_t *pageHashes;
    uint32_t *pageIndex;
    uint64_t bytes;
    uint64_t pages;
    uint32_t firstLba;
};

struct VrootCacheEntry {
    const VrootTable *table;
    uint64_t page;
    uint8_t loading;
    uint8_t valid;
    uint8_t ref;
    uint8_t pad;
};

struct VrootTableCache {
    uint8_t *pages;
    VrootCacheEntry *entries;
    uint32_t count;
    uint32_t clock;
};

template <typename Ops>
static inline int vrootVerifyBlock(
    VrootTableCache &cache,
    Ops &ops,
    const VrootTable &table,
    const struct vr_view &view,
    uint64_t block,
    const uint8_t *data,
    size_t length,
    const struct vr_crypto *crypto)
{
    if (!cache.pages || !cache.entries || !cache.count || !crypto || !crypto->sha256 || !data)
        return VR_FORMAT;
    if (block >= view.block_count || length != VR_BLOCK_BYTES)
        return VR_BLOCK;
    if (!table.pageHashes || !table.pageIndex || !table.pages)
        return VR_HASH_TABLE;

    const uint64_t hashOff = block * 32ULL;
    if (hashOff + 32ULL > table.bytes)
        return VR_HASH_TABLE;
    const uint64_t page = hashOff / VR_BLOCK_BYTES;
    const size_t inPage = static_cast<size_t>(hashOff % VR_BLOCK_BYTES);
    if (page >= table.pages || inPage + 32U > VR_BLOCK_BYTES)
        return VR_HASH_TABLE;

    uint8_t blockDigest[32];
    if (!crypto->sha256(data, length, blockDigest))
        return VR_BLOCK;

    ops.lock();
    uint32_t slot = 0;
    for (;;) {
        const uint32_t cur = table.pageIndex[page];
        if (cur != 0U) {
            const uint32_t idx = cur - 1U;
            if (idx >= cache.count) { ops.unlock(); return VR_HASH_TABLE; }
            VrootCacheEntry &e = cache.entries[idx];
            if (e.table == &table && e.page == page) {
                if (e.loading) {
                    ops.sleep(&cache);
                    continue;
                }
                if (e.valid) {
                    e.ref = 1U;
                    const bool ok = vrootSame(blockDigest, cache.pages + static_cast<size_t>(idx) * VR_BLOCK_BYTES + inPage, 32U);
                    ops.unlock();
                    return ok ? VR_OK : VR_BLOCK;
                }
            }
            table.pageIndex[page] = 0U;
        }

        // Find a free or clock-evicted slot that is not currently loading.
        uint32_t victim = cache.count;
        for (uint32_t tries = 0; tries < cache.count * 2U; ++tries) {
            const uint32_t cand = cache.clock % cache.count;
            cache.clock = (cand + 1U) % cache.count;
            VrootCacheEntry &e = cache.entries[cand];
            if (e.loading) continue;
            if (!e.valid || !e.ref) { victim = cand; break; }
            e.ref = 0U;
        }
        if (victim == cache.count) {
            ops.sleep(&cache);
            continue;
        }
        VrootCacheEntry &ev = cache.entries[victim];
        if (ev.valid && ev.table && ev.page < ev.table->pages && ev.table->pageIndex[ev.page] == victim + 1U) {
            ev.table->pageIndex[ev.page] = 0U;
        }
        ev.table = &table;
        ev.page = page;
        ev.valid = 0U;
        ev.ref = 1U;
        ev.loading = 1U;
        table.pageIndex[page] = victim + 1U;
        slot = victim;
        break;
    }
    ops.unlock();

    uint8_t *target = cache.pages + static_cast<size_t>(slot) * VR_BLOCK_BYTES;
    const uint64_t pageStart = page * VR_BLOCK_BYTES;
    const size_t validBytes = (table.bytes - pageStart < VR_BLOCK_BYTES)
        ? static_cast<size_t>(table.bytes - pageStart) : VR_BLOCK_BYTES;
    uint8_t pageDigest[32];
    const bool loaded = ops.readPage(table, page, target) &&
        ops.sha256(target, validBytes, pageDigest) &&
        vrootSame(pageDigest, table.pageHashes + page * 32ULL, 32U);

    ops.lock();
    VrootCacheEntry &done = cache.entries[slot];
    bool match = false;
    if (loaded) {
        done.valid = 1U;
        done.ref = 1U;
        match = vrootSame(blockDigest, target + inPage, 32U);
    } else {
        if (table.pageIndex[page] == slot + 1U) table.pageIndex[page] = 0U;
        done.table = nullptr;
        done.page = 0U;
        done.valid = 0U;
        done.ref = 0U;
    }
    done.loading = 0U;
    ops.wakeup(&cache);
    ops.unlock();

    if (!loaded) return VR_HASH_TABLE;
    return match ? VR_OK : VR_BLOCK;
}
""")

    # Emit write-back PersistOverlay.h and DirectDisk.h matching mt6897-drivers/storage-build/NativeRamBlock.cpp
    # (sdir precedes framework/drivers/RamBlock in -I, leaving framework untouched).
    (sdir / "PersistOverlay.h").write_text(r"""// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>
#include <string.h>

namespace persist {
constexpr uint32_t kBlock = 4096;
constexpr uint32_t kHeaderBytes = 64;

inline uint32_t crc32(const uint8_t *data, size_t bytes)
{
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < bytes; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1)));
    }
    return ~crc;
}
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (8 * i)); }
inline void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = uint8_t(v >> (8 * i)); }
inline uint32_t get32(const uint8_t *p) { uint32_t v = 0; for (int i = 3; i >= 0; --i) v = (v << 8) | p[i]; return v; }
inline uint64_t get64(const uint8_t *p) { uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | p[i]; return v; }

inline uint64_t bitmapBlocks(uint64_t pages) { return (pages + 8ULL * kBlock - 1) / (8ULL * kBlock); }
inline uint64_t windowBlocks(uint64_t pages) { return 1 + bitmapBlocks(pages) + pages; }
inline uint64_t pageBlock(uint64_t pages, uint64_t index) { return 1 + bitmapBlocks(pages) + index; }

inline void encodeHeader(uint8_t block[kBlock], uint64_t pages, const uint8_t seed[32], uint64_t generation)
{
    memset(block, 0, kBlock);
    memcpy(block, "SHNGDATA", 8);
    put32(block + 8, 1);
    put32(block + 12, kHeaderBytes);
    put64(block + 16, pages);
    memcpy(block + 24, seed, 32);
    put32(block + 56, uint32_t(generation));
    put32(block + 60, crc32(block, 60));
}
inline int checkHeader(const uint8_t block[kBlock], uint64_t pages, const uint8_t seed[32], uint64_t *generation)
{
    if (memcmp(block, "SHNGDATA", 8)) return 1;
    if (get32(block + 8) != 1 || get32(block + 12) != kHeaderBytes || get32(block + 60) != crc32(block, 60)) return 2;
    if (generation) *generation = get32(block + 56);
    if (get64(block + 16) != pages || memcmp(block + 24, seed, 32)) return 3;
    return 0;
}

enum class Open { Resumed, Fresh, Blank, Kept, Failed };

struct Overlay {
    uint64_t pages = 0, generation = 0, present = 0;
    uint8_t *bitmap = nullptr;
    uint8_t *dirty = nullptr;
    uint64_t dirtyBlocks = 0;
    bool readOnly = true, active = false;
    int header = -1;

    bool has(uint64_t i) const { return (bitmap[i >> 3] >> (i & 7)) & 1; }

    template <class Ops> Open open(Ops &ops, uint64_t pageCount, const uint8_t seed[32], bool ro, uint8_t *bits, bool reset = false)
    {
        pages = pageCount; bitmap = bits; readOnly = ro; present = 0; active = false; dirtyBlocks = 0;
        uint64_t bb = bitmapBlocks(pages);
        uint8_t block[kBlock];
        if (!pages || !ops.read(0, 1, block)) return Open::Failed;
        header = checkHeader(block, pages, seed, &generation);
        if (header == 0 && reset && !ro) header = 3;
        if (header == 0) {
            for (uint64_t b = 0; b < bb; ++b)
                if (!ops.read(1 + b, 1, bitmap + b * kBlock)) return Open::Failed;
            for (uint64_t i = pages; i < bb * 8ULL * kBlock; ++i)
                if (has(i)) return Open::Failed;
            for (uint64_t i = 0; i < pages; ++i) present += has(i);
            active = true;
            return Open::Resumed;
        }
        memset(bitmap, 0, bb * kBlock);
        if (ro) return Open::Blank;
        if (!reset) return Open::Kept;
        uint8_t zero[kBlock] = {};
        for (uint64_t b = 0; b < bb; ++b)
            if (!ops.write(1 + b, 1, zero)) return Open::Failed;
        if (!ops.sync()) return Open::Failed;
        generation = (header == 3 || header == 2) ? generation + 1 : 1;
        encodeHeader(block, pages, seed, generation);
        if (!ops.write(0, 1, block) || !ops.sync()) return Open::Failed;
        active = true;
        return Open::Fresh;
    }

    template <class Ops, class Load> bool forEachPresent(Ops &ops, Load &load, uint8_t *scratch, uint32_t maxRun)
    {
        if (!maxRun) return false;
        for (uint64_t i = 0; i < pages;) {
            if (!has(i)) { ++i; continue; }
            uint32_t n = 1;
            while (n < maxRun && i + n < pages && has(i + n)) ++n;
            if (!ops.read(pageBlock(pages, i), n, scratch)) return false;
            for (uint32_t k = 0; k < n; ++k)
                if (!load(i + k, scratch + (uint64_t)k * kBlock)) return false;
            i += n;
        }
        return true;
    }

    template <class Ops> bool commitRun(Ops &ops, uint64_t index, uint32_t count)
    {
        if (readOnly || !active || !count || index >= pages || count > pages - index) return false;
        uint64_t firstBlock = ~0ULL, lastBlock = 0;
        for (uint64_t i = index; i < index + count; ++i) {
            if (has(i)) continue;
            uint64_t b = i / (8ULL * kBlock);
            if (firstBlock == ~0ULL) firstBlock = b;
            lastBlock = b;
            bitmap[i >> 3] |= uint8_t(1 << (i & 7));
            ++present;
            if (dirty) {
                const uint8_t mask = uint8_t(1 << (b & 7));
                if (!(dirty[b >> 3] & mask)) {
                    dirty[b >> 3] |= mask;
                    ++dirtyBlocks;
                }
            }
        }
        if (firstBlock == ~0ULL || dirty) return true;
        for (uint64_t b = firstBlock; b <= lastBlock; ++b)
            if (!ops.write(1 + b, 1, bitmap + b * kBlock)) return false;
        return true;
    }

    template <class Ops> bool writeRun(Ops &ops, uint64_t index, uint32_t count, const void *data)
    {
        if (readOnly || !active || !count || index >= pages || count > pages - index) return false;
        if (!ops.write(pageBlock(pages, index), count, data)) return false;
        return commitRun(ops, index, count);
    }

    template <class Ops> bool flush(Ops &ops, uint64_t *written = nullptr)
    {
        if (written) *written = 0;
        if (readOnly || !active) return false;
        if (!dirty || !dirtyBlocks) return ops.sync();
        // Flush data pages first so no bitmap bit ever points to an unpersisted page.
        if (!ops.sync()) return false;
        const uint64_t bb = bitmapBlocks(pages);
        uint64_t count = 0;
        for (uint64_t b = 0; b < bb; ++b) {
            const uint8_t mask = uint8_t(1 << (b & 7));
            if (!(dirty[b >> 3] & mask)) continue;
            if (!ops.write(1 + b, 1, bitmap + b * kBlock)) return false;
            dirty[b >> 3] &= uint8_t(~mask);
            ++count;
        }
        dirtyBlocks = 0;
        if (!ops.sync()) return false;
        if (written) *written = count;
        return true;
    }

    template <class Ops> bool writePage(Ops &ops, uint64_t index, const void *page) { return writeRun(ops, index, 1, page); }
};
}  // namespace persist
""")

    (sdir / "DirectDisk.h").write_text(r"""// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "SparseDisk.h"
#include "SeedDisk.h"
#include "PersistOverlay.h"

template<class Seed, class Store, class Buf, class Commit>
static uint64_t directDiskIO(const Seed &seed, persist::Overlay &ov, Store &store, uint8_t *stage, uint32_t stagePages, bool write,
                             uint64_t offset, uint64_t length, Buf &buf, bool *storeError, Commit &commit)
{
    static const uint8_t zero[4096] = {};
    *storeError = false;
    if (!stagePages || !length || offset > seed.bytes || length > seed.bytes - offset) return 0;
    if (!ov.active || (write && ov.readOnly)) return 0;
    const uint64_t lastIndex = (offset + length - 1) / 4096;
    uint64_t done = 0;
    while (done < length) {
        uint64_t at = offset + done, index = at / 4096, skip = at & 4095;
        if (!write) {
            if (ov.has(index)) {
                uint32_t n = 1;
                while (n < stagePages && index + n <= lastIndex && ov.has(index + n)) ++n;
                if (!store.read(persist::pageBlock(ov.pages, index), n, stage)) { *storeError = true; break; }
                uint64_t avail = (uint64_t)n * 4096 - skip;
                if (avail > length - done) avail = length - done;
                uint64_t got = buf.copy(done, stage + skip, avail);
                done += got;
                if (got != avail) break;
                continue;
            }
            uint64_t n = 4096 - skip;
            if (n > length - done) n = length - done;
            const uint8_t *page = seed.find(index);
            uint64_t got = buf.copy(done, (page ? page : zero) + skip, n);
            done += got;
            if (got != n) break;
            continue;
        }
        if (skip == 0 && length - done >= 4096) {
            uint32_t n = 0;
            while (n < stagePages && (uint64_t)(n + 1) * 4096 <= length - done) ++n;
            if (buf.read(done, stage, (uint64_t)n * 4096) != (uint64_t)n * 4096) break;
            if (!store.write(persist::pageBlock(ov.pages, index), n, stage) || !commit(index, n)) { *storeError = true; break; }
            done += (uint64_t)n * 4096;
            continue;
        }
        uint64_t n = 4096 - skip;
        if (n > length - done) n = length - done;
        if (ov.has(index)) {
            if (!store.read(persist::pageBlock(ov.pages, index), 1, stage)) { *storeError = true; break; }
        } else {
            const uint8_t *page = seed.find(index);
            memcpy(stage, page ? page : zero, 4096);
        }
        if (buf.read(done, stage + skip, n) != n) break;
        if (!store.write(persist::pageBlock(ov.pages, index), 1, stage) || !commit(index, 1)) { *storeError = true; break; }
        done += n;
    }
    return done;
}

template<class Seed, class Store, class Buf>
static uint64_t directDiskIO(const Seed &seed, persist::Overlay &ov, Store &store, uint8_t *stage, uint32_t stagePages, bool write,
                             uint64_t offset, uint64_t length, Buf &buf, bool *storeError)
{
    struct DefaultCommit {
        persist::Overlay &ov;
        Store &store;
        bool operator()(uint64_t index, uint32_t count) { return ov.commitRun(store, index, count); }
    } commit = {ov, store};
    return directDiskIO(seed, ov, store, stage, stagePages, write, offset, length, buf, storeError, commit);
}
""")

    # Regenerate owner root key strictly from device/package/root-key/owner-public.pem (NEVER author's IpadosRootKey.cpp!)
    manifest_mod = load_mod("_vroot_manifest", framework / "kits/VerifiedRoot/tools/manifest.py")
    anchor = bytes(manifest_mod.public_anchor(device / "package/root-key/owner-public.pem"))
    anchor_sha = hashlib.sha256(anchor).hexdigest()
    if len(anchor) != 395 or anchor_sha != EXPECTED_OWNER_KEY_SHA256:
        raise RuntimeError(f"Owner root key anchor mismatch: len={len(anchor)} sha256={anchor_sha}")
    key_c = sdir / "IpadosRootKey.c"
    key_c.write_text(f"#include <stdint.h>\nconst uint8_t verified_root_key[] = {c_bytes(anchor)};\n")

    # Patch Tb375fcUfsTransport.{h,c} with v20ak 256 KiB dynamic DMA bounce + wait_dbr_done + fast memset/memcpy
    ut_h = (drv_dir / "Tb375fcUfsTransport.h").read_text()
    ut_h = replace_exact(
        ut_h,
        "int tb375fc_ufs_sync_cache(void);",
        "int tb375fc_ufs_sync_cache(void);\n"
        "uint32_t tb375fc_ufs_upgrade_bounce(void *va, uint64_t pa, uint32_t max_blocks);",
        "Tb375fcUfsTransport.h upgrade_bounce",
    )
    (sdir / "Tb375fcUfsTransport.h").write_text(ut_h)

    ut_c = (drv_dir / "Tb375fcUfsTransport.c").read_text()
    for bad in ("33128000u", "49906176u", "54220000u", "62410744u"):
        if bad in ut_c:
            raise RuntimeError(f"Forbidden non-Plan-A LBA {bad} in Tb375fcUfsTransport.c")
    if "9101568u" not in ut_c or "25879568u" not in ut_c:
        raise RuntimeError("128G LBA window [9101568u..25879568u) missing from Tb375fcUfsTransport.c")

    ut_c = replace_exact(
        ut_c,
        "extern uintptr_t ml_io_map(uintptr_t pa, uintptr_t size);\nextern uint64_t kvtophys(uintptr_t va);",
        "extern uintptr_t ml_io_map(uintptr_t pa, uintptr_t size);\n"
        "extern uint64_t kvtophys(uintptr_t va);\n"
        "extern void delay_for_interval(uint32_t interval, uint32_t scale_factor);\n"
        "extern volatile uint32_t armcpu_boot_done;",
        "UfsTransport decls",
    )
    ut_c = replace_exact(
        ut_c,
        "static uint8_t bounce[BLOCK * TB375FC_UFS_MAX_BLOCKS] ALIGN_DMA;\nstatic uint32_t bounce_xfer_bytes = BLOCK;",
        "static uint8_t bounce[BLOCK * TB375FC_UFS_MAX_BLOCKS] ALIGN_DMA;\n"
        "static uint8_t *active_bounce = bounce;\n"
        "static uint64_t active_bounce_pa = 0;\n"
        "static uint32_t active_max_blocks = TB375FC_UFS_MAX_BLOCKS;\n"
        "static uint32_t bounce_xfer_bytes = BLOCK;",
        "UfsTransport active_bounce",
    )
    ut_c = replace_exact(
        ut_c,
        "    if (lun != write_win_lun || !count || count > TB375FC_UFS_MAX_BLOCKS) return 0;",
        "    if (lun != write_win_lun || !count || count > active_max_blocks) return 0;",
        "UfsTransport write_range_allowed",
    )
    ut_c = replace_exact(
        ut_c,
        "static void zero(void *p, size_t n)\n{\n    uint8_t *b = (uint8_t *)p;\n    while (n--) *b++ = 0;\n}",
        "static void zero(void *p, size_t n)\n{\n    __builtin_memset(p, 0, n);\n}",
        "UfsTransport zero memset",
    )
    ut_c = replace_exact(
        ut_c,
        "static int wait_bits(unsigned r, uint32_t mask, uint32_t want, uint64_t deadline)\n{\n"
        "    do {\n        if ((rd(r) & mask) == want) return 1;\n    } while (ticks() < deadline);\n    return 0;\n}",
        "static int wait_bits(unsigned r, uint32_t mask, uint32_t want, uint64_t deadline)\n{\n"
        "    do {\n        if ((rd(r) & mask) == want) return 1;\n        __asm__ volatile(\"yield\" ::: \"memory\");\n"
        "    } while (ticks() < deadline);\n    return 0;\n}\n\n"
        "static int wait_dbr_done(uint64_t deadline)\n{\n"
        "    uint64_t fast_until = ticks() + (frequency * 120ULL) / 1000000ULL;\n"
        "    if (fast_until > deadline) fast_until = deadline;\n"
        "    do {\n        if ((rd(DBR) & 1u) == 0u) return 1;\n        __asm__ volatile(\"yield\" ::: \"memory\");\n"
        "    } while (ticks() < fast_until);\n"
        "    while (ticks() < deadline) {\n"
        "        if ((rd(DBR) & 1u) == 0u) return 1;\n"
        "        if (__atomic_load_n(&enabled, __ATOMIC_RELAXED) && __atomic_load_n(&armcpu_boot_done, __ATOMIC_ACQUIRE)) {\n"
        "            delay_for_interval(40u, 1000u);\n"
        "        } else {\n            __asm__ volatile(\"yield\" ::: \"memory\");\n        }\n"
        "    }\n    return (rd(DBR) & 1u) == 0u;\n}",
        "UfsTransport wait_dbr_done",
    )
    ut_c = replace_exact(
        ut_c,
        "    if (prdt_entries) cache_dma(bounce, bounce_xfer_bytes);\n\n"
        "    wr(DBR, 1u);\n    uint64_t deadline = ticks() + timeout_ticks;\n    if (!wait_bits(DBR, 1u, 0u, deadline)) {",
        "    if (prdt_entries) cache_dma(active_bounce, bounce_xfer_bytes);\n\n"
        "    wr(DBR, 1u);\n    uint64_t deadline = ticks() + timeout_ticks;\n    if (!wait_dbr_done(deadline)) {",
        "UfsTransport submit_utrd pre",
    )
    ut_c = replace_exact(
        ut_c,
        "    if (prdt_entries) cache_dma(bounce, bounce_xfer_bytes);",
        "    if (prdt_entries) cache_dma(active_bounce, bounce_xfer_bytes);",
        "UfsTransport submit_utrd post",
    )
    ut_c = replace_exact(
        ut_c,
        "    __atomic_store_n(&error_code, 0u, __ATOMIC_RELAXED);\n    __atomic_store_n(&enabled, 1u, __ATOMIC_RELEASE);",
        "    active_bounce = bounce;\n    active_bounce_pa = bounce_pa;\n"
        "    active_max_blocks = TB375FC_UFS_MAX_BLOCKS;\n"
        "    __atomic_store_n(&error_code, 0u, __ATOMIC_RELAXED);\n"
        "    __atomic_store_n(&enabled, 1u, __ATOMIC_RELEASE);",
        "UfsTransport init active_bounce",
    )
    ut_c = replace_exact(
        ut_c,
        "    if (!count || count > TB375FC_UFS_MAX_BLOCKS) return fail(TB375FC_UFS_POLICY);",
        "    if (!count || count > active_max_blocks) return fail(TB375FC_UFS_POLICY);",
        "UfsTransport transfer_read max_blocks",
    )
    ut_c = replace_exact(
        ut_c,
        "        prdt[0] = (uint32_t)bounce_pa;\n        prdt[1] = (uint32_t)(bounce_pa >> 32);",
        "        prdt[0] = (uint32_t)active_bounce_pa;\n        prdt[1] = (uint32_t)(active_bounce_pa >> 32);",
        "UfsTransport PRDT active_bounce_pa",
        expected=2,
    )
    ut_c = replace_exact(
        ut_c,
        "    if (!out || !count || count > TB375FC_UFS_MAX_BLOCKS) return -(int)TB375FC_UFS_POLICY;",
        "    if (!out || !count || count > active_max_blocks) return -(int)TB375FC_UFS_POLICY;",
        "UfsTransport read_lun_blocks max_blocks",
    )
    ut_c = replace_exact(
        ut_c,
        "    if (!result) {\n        uint8_t *p = (uint8_t *)out;\n        uint32_t nbytes = count * BLOCK;\n"
        "        for (uint32_t i = 0; i < nbytes; i++) p[i] = bounce[i];\n    }",
        "    if (!result) {\n        __builtin_memcpy(out, active_bounce, (size_t)count * BLOCK);\n    }",
        "UfsTransport read memcpy",
    )
    ut_c = replace_exact(
        ut_c,
        "    const uint8_t *p = (const uint8_t *)in;\n    uint32_t nbytes = count * BLOCK;\n"
        "    for (uint32_t i = 0; i < nbytes; i++) bounce[i] = p[i];",
        "    __builtin_memcpy(active_bounce, in, (size_t)count * BLOCK);",
        "UfsTransport write memcpy",
    )
    ut_c = replace_exact(
        ut_c,
        "    int result = transfer_sync_cache(LUN, ticks() + frequency * 2ULL);\n    unlock(&io_lock);\n    return result;\n}",
        "    int result = transfer_sync_cache(LUN, ticks() + frequency * 2ULL);\n    unlock(&io_lock);\n    return result;\n}\n\n"
        "uint32_t tb375fc_ufs_upgrade_bounce(void *va, uint64_t pa, uint32_t max_blocks)\n{\n"
        "    if (!__atomic_load_n(&enabled, __ATOMIC_ACQUIRE)) return active_max_blocks;\n"
        "    if (!va || !pa || (pa & (BLOCK - 1u)) != 0u || max_blocks < TB375FC_UFS_MAX_BLOCKS || max_blocks > 64u) return active_max_blocks;\n"
        "    if (!(rd(CAP) & (1u << 24)) && ((pa + (uint64_t)max_blocks * BLOCK - 1ULL) >> 32)) return active_max_blocks;\n"
        "    uint64_t limit = ticks() + frequency;\n"
        "    while (!try_lock(&io_lock)) if (ticks() > limit) return active_max_blocks;\n"
        "    active_bounce = (uint8_t *)va;\n    active_bounce_pa = pa;\n    active_max_blocks = max_blocks;\n"
        "    unlock(&io_lock);\n    return active_max_blocks;\n}",
        "UfsTransport upgrade_bounce impl",
    )
    ut_src = sdir / "Tb375fcUfsTransport.c"
    ut_src.write_text(ut_c)

    ps_txt = (drv_dir / "Tb375fcPersistStore.cpp").read_text()
    ps_txt = replace_exact(
        ps_txt,
        "#include <IOKit/IOLib.h>",
        "#include <IOKit/IOLib.h>\n#include <IOKit/IOBufferMemoryDescriptor.h>",
        "PersistStore include IOBMD",
    )
    ps_txt = replace_exact(
        ps_txt,
        "static bool     g_opened = false;",
        "static bool     g_opened = false;\n"
        "static uint32_t g_max_chunk = TB375FC_UFS_MAX_BLOCKS;\n"
        "static IOBufferMemoryDescriptor *g_dyn_bounce = nullptr;",
        "PersistStore dyn_bounce",
    )
    ps_txt = replace_exact(
        ps_txt,
        "    g_mode = mode;\n    g_first_lba = chosen_first;\n    g_win_blocks = (uint32_t)window_blocks;\n"
        "    g_opened = true;\n    if (first_lba_out) *first_lba_out = chosen_first;\n"
        '    IOLog("Tb375fcPersistStore(iPadOS27): OPEN mode=%u (%s) lba=[%u..%u] blocks=%u gpt=0 hdr=\'%s\' sample_nz=(%u,%u,%u,%u,%u)\\n",',
        "    if (!g_dyn_bounce) {\n"
        "        IOBufferMemoryDescriptor *bdesc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(\n"
        "            kernel_task, static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous),\n"
        "            64u * 4096u, 0x0000FFFFFFFFF000ULL);\n"
        "        if (bdesc && bdesc->prepare() == kIOReturnSuccess) {\n"
        "            IOByteCount segLen = 0;\n"
        "            uint64_t bpa = static_cast<uint64_t>(bdesc->getPhysicalSegment(0, &segLen));\n"
        "            void *bva = bdesc->getBytesNoCopy();\n"
        "            if (bva && bpa && segLen >= 64u * 4096u && tb375fc_ufs_upgrade_bounce(bva, bpa, 64u) == 64u) {\n"
        "                g_dyn_bounce = bdesc; g_max_chunk = 64u; bdesc = nullptr;\n"
        "            }\n        }\n"
        "        if (bdesc) { bdesc->complete(); bdesc->release(); }\n    }\n"
        "    g_mode = mode;\n    g_first_lba = chosen_first;\n    g_win_blocks = (uint32_t)window_blocks;\n"
        "    g_opened = true;\n    if (first_lba_out) *first_lba_out = chosen_first;\n"
        '    IOLog("Tb375fcPersistStore(iPadOS27): OPEN mode=%u (%s) lba=[%u..%u] blocks=%u chunk=%ublk gpt=0 hdr=\'%s\' sample_nz=(%u,%u,%u,%u,%u)\\n",',
        "PersistStore OPEN 256K bounce",
    )
    ps_txt = replace_exact(
        ps_txt,
        "          chosen_first, (uint32_t)(end_lba_excl - 1ULL), g_win_blocks, hdr_sig,",
        "          chosen_first, (uint32_t)(end_lba_excl - 1ULL), g_win_blocks, g_max_chunk, hdr_sig,",
        "PersistStore OPEN log chunk",
    )
    ps_txt = replace_exact(
        ps_txt,
        "        uint32_t chunk = (count > TB375FC_UFS_MAX_BLOCKS) ? TB375FC_UFS_MAX_BLOCKS : count;",
        "        uint32_t chunk = (count > g_max_chunk) ? g_max_chunk : count;",
        "PersistStore read chunk",
    )
    ps_txt = replace_exact(
        ps_txt,
        "        uint32_t chunk = (rem > TB375FC_UFS_MAX_BLOCKS) ? TB375FC_UFS_MAX_BLOCKS : rem;",
        "        uint32_t chunk = (rem > g_max_chunk) ? g_max_chunk : rem;",
        "PersistStore write chunk",
    )
    ps_src = sdir / "Tb375fcPersistStore.cpp"
    ps_src.write_text(ps_txt)

    # Copy Tb375fcUfs.cpp and NativeRamBlock.cpp (Plan A verified)
    ufs_src = sdir / "Tb375fcUfs.cpp"
    nrb_src = sdir / "NativeRamBlock.cpp"
    shutil.copy2(stor_dir / "Tb375fcUfs.cpp", ufs_src)
    shutil.copy2(stor_dir / "NativeRamBlock.cpp", nrb_src)

    weak_mfree = sdir / "MlStaticMfreeWeak.c"
    weak_mfree.write_text(
        "#include <stdbool.h>\n#include <stdint.h>\n#include <stddef.h>\n"
        '__attribute__((weak, visibility("hidden"))) bool ml_static_mfree_prepare(uintptr_t a, size_t b) { (void)a; (void)b; return false; }\n'
    )

    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    c_rec = s4.load_compile_record("osfmk/DEVELOPMENT/startup.o.json")
    common_flags = [
        "-I", str(stor_inc),
        "-I", str(sdir),
        "-I", str(drv_dir),
        "-I", str(framework / "drivers/RamBlock"),
        "-I", str(device / "package"),
        "-I", str(framework / "kits/VerifiedRoot/include"),
        "-I", str(tree / ".cache/xnu-work/osfmk"),
        "-DNATIVE_VERIFIED_POLICY_HANDOFF=1",
        "-Os", "-fno-sanitize=signed-integer-overflow", "-Wno-error",
    ]
    ufs_o = compile_from_rec(
        s4, cpp_rec, ufs_src, sdir / "Tb375fcUfs.o",
        extra_flags=[*common_flags, "-include", str(deferred_hdr)],
    )
    nrb_o = compile_from_rec(
        s4, cpp_rec, nrb_src, sdir / "NativeRamBlock.o",
        extra_flags=[*common_flags, "-include", str(deferred_hdr), f'-DXNU_OWNER_DATA_VOLUME_UUID="{data_uuid}"'],
        drop_prefixes=("-DXNU_OWNER_DATA_VOLUME_UUID=",),
    )

    fixups = kc.fixups()
    target_slots = []
    cur = BSD_VT_VA + 16
    while cur in fixups:
        target_slots.append(fixups[cur])
        cur += 8
    assert len(target_slots) == 190
    ioservice_slots = s4.load_native_ioservice_slots()
    k_lo, k_hi = s4.kext_text_bounds(kc, "com.apple.iokit.IOStorageFamily")

    def audit_bsd(obj_path: Path, vt_sym: str, cls_pfx: tuple[str, ...]):
        ob = bytearray(obj_path.read_bytes())
        _s16, compiled = repair_slot16_dispatch(ob, vt_sym, s4)
        assert len(compiled) == 190, f"{vt_sym}: expected 190 slots, got {len(compiled)} (tail={compiled[-5:]})"
        rep = obj_path.with_suffix(".repaired.o")
        rep.write_bytes(bytes(ob))
        s4.KERNEL_TARGET.check_object(rep.read_bytes(), rep.name)
        slot_b = {}
        pvt = []
        for idx, ((sym_name, raw_qword, _), (tgt_va, auth, key, div, addr_div)) in enumerate(zip(compiled, target_slots)):
            if [raw_qword >> 63, (raw_qword >> 49) & 3, (raw_qword >> 32) & 0xFFFF, (raw_qword >> 48) & 1] != [auth, key, div, addr_div]:
                raise RuntimeError(f"{vt_sym} PAC mismatch at slot {idx} ({sym_name})")
            if sym_name.startswith(cls_pfx):
                if idx < 2 or not (k_lo <= tgt_va < k_hi):
                    pvt.append((ioservice_slots[idx] if (2 <= idx < 168) else "___cxa_pure_virtual", div))
                else:
                    ps = f"__unixnu_IOBlockStorageDevice_slot_{idx}"
                    slot_b[ps] = tgt_va
                    pvt.append((ps, div))
            elif "IOBlockStorageDevice" in sym_name:
                if k_lo <= tgt_va < k_hi:
                    slot_b[sym_name] = tgt_va
                    pvt.append((sym_name, div))
                else:
                    pvt.append((ioservice_slots[idx] if idx < 168 else "___cxa_pure_virtual", div))
            else:
                pvt.append((sym_name, div))
        return rep, slot_b, pvt

    ufs_rep, ufs_sb, ufs_pvt = audit_bsd(ufs_o, "__ZTV10Tb375fcUfs", ("__ZN10Tb375fcUfs", "__ZNK10Tb375fcUfs"))
    nrb_rep, nrb_sb, nrb_pvt = audit_bsd(nrb_o, "__ZTV14NativeRamBlock", ("__ZN14NativeRamBlock", "__ZNK14NativeRamBlock"))
    all_sb = {**nrb_sb, **ufs_sb}
    undefs = s4.nm_undefined(ufs_rep) | s4.nm_undefined(nrb_rep)
    bsd_undefs = sorted(u for u in undefs if "IOBlockStorageDevice" in u)
    func_bindings = {
        "__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass": BSD_C2_VA,
        "__ZN20IOBlockStorageDeviceD2Ev": BSD_D2_VA,
    }
    for u in bsd_undefs:
        if u in all_sb:
            func_bindings[u] = all_sb[u]
    need_pvt = "__ZTV20IOBlockStorageDevice" in undefs
    if need_pvt:
        for s_sym, _ in nrb_pvt:
            if s_sym in all_sb:
                func_bindings[s_sym] = all_sb[s_sym]
    unhandled = [u for u in bsd_undefs if u not in func_bindings and u != "__ZTV20IOBlockStorageDevice"]
    if unhandled:
        raise RuntimeError(f"Unhandled IOBlockStorageDevice imports: {unhandled}")
    stubs_asm, abs_asm = s4.emit_bti_stubs_asm(func_bindings, [("__ZTV20IOBlockStorageDevice", nrb_pvt)] if need_pvt else None)
    (sdir / "storage-24A446-bindings.S").write_text(stubs_asm)
    (sdir / "storage-24A446-abs.S").write_text(abs_asm)
    bind_o = s4.assemble_bindings(sdir / "storage-24A446-bindings.S", sdir / "storage-24A446-bindings.o")
    abs_o = s4.assemble_bindings(sdir / "storage-24A446-abs.S", sdir / "storage-24A446-abs.o")
    ufs_late, _ = s4.make_late_object(ufs_rep, "Tb375fcUfs.cpp")
    nrb_late, _ = s4.make_late_object(nrb_rep, "NativeRamBlock.cpp")

    objs = [ufs_late, nrb_late, bind_o, abs_o]
    for rec, src in (
        (c_rec, ut_src),
        (cpp_rec, ps_src),
        (c_rec, key_c),
        (cpp_rec, device / "package/SourceRootPolicies.cpp"),
        (cpp_rec, device / "package/SourceRootBinding.cpp"),
        (c_rec, framework / "kits/VerifiedRoot/src/verified_root.c"),
        (c_rec, framework / "kits/VerifiedRoot/adapters/xnu_crypto.c"),
        (c_rec, weak_mfree),
    ):
        objs.append(compile_from_rec(s4, rec, src, sdir / (src.stem + ".o"), extra_flags=common_flags))

    arc = sdir / "libTb375fcIpadosStorage.boe.a"
    s4.make_archive(arc, objs)
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[4/12] Built {arc.name} ({arc.stat().st_size:,} B, owner key verified, 128G [9101568..25879568))", flush=True)
    return arc


def build_keystore_archive(s4, framework: Path, tmp: Path, deferred_hdr: Path, objdump_bin: str) -> Path:
    kdir = tmp / "keystore"
    kdir.mkdir(parents=True, exist_ok=True)
    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    src = framework / "drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp"
    obj = compile_from_rec(
        s4, cpp_rec, src, kdir / "NativeKeyStoreEvents.o",
        extra_flags=["-include", str(deferred_hdr), "-Wno-unused-parameter", "-Wno-error"],
    )
    late_o, _ = s4.make_late_object(obj, "NativeKeyStoreEvents.cpp")
    glue = kdir / "AppleKeyStoreGlue.cpp"
    glue.write_text(r"""#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSString.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <string.h>

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
void native_keyevents_mod_init(void) __asm("__GLOBAL__sub_I_NativeKeyStoreEvents.cpp");
IOService *native_keyevents_allocate(void);
void native_keyevents_open_refused(void) {}
bool native_aks_state_enabled(void) {
    uint32_t v = 0;
    if (PE_parse_boot_argn("sheng-aks", &v, sizeof(v)) && v == 1) return true;
    if (PE_parse_boot_argn("aks", &v, sizeof(v)) && v == 1) return true;
    return false;
}
uint32_t native_aks_lock_state(void) { return 0; }
void native_aks_call(uint32_t selector, int32_t result) { (void)selector; (void)result; }
void native_aks_opened(void) {}
size_t native_aks_device_id(uint8_t *out, size_t capacity) {
    if (!out || !capacity) return 0;
    IORegistryEntry *dt = IORegistryEntry::fromPath("/", gIODTPlane);
    if (dt) {
        OSObject *prop = dt->copyProperty("serial-number");
        dt->release();
        if (OSData *d = OSDynamicCast(OSData, prop)) {
            size_t n = d->getLength();
            if (n > 0) {
                if (n > capacity) n = capacity;
                memcpy(out, d->getBytesNoCopy(), n);
                prop->release();
                return n;
            }
        } else if (OSString *s = OSDynamicCast(OSString, prop)) {
            size_t n = s->getLength();
            if (n > 0) {
                if (n > capacity) n = capacity;
                memcpy(out, s->getCStringNoCopy(), n);
                prop->release();
                return n;
            }
        }
        if (prop) prop->release();
    }
    static const char kFallback[] = "TB375FC-IPADOS27-BOE";
    size_t n = sizeof(kFallback) - 1;
    if (n > capacity) n = capacity;
    memcpy(out, kFallback, n);
    return n;
}
void tb375fc_keystore_late_start(void) {
    static bool started = false;
    if (started) return;
    started = true;
    if (!native_aks_state_enabled()) {
        IOLog("AppleKeyStoreState: disabled (aks=0)\n");
        return;
    }
    void *h = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!h) { IOLog("AppleKeyStoreState: preModLoad failed\n"); return; }
    native_keyevents_mod_init();
    if (OSMetaClass::postModLoad(h) != kOSReturnSuccess) {
        IOLog("AppleKeyStoreState: postModLoad failed\n");
        return;
    }
    IOService *root = IOService::getPlatform();
    IOService *svc = native_keyevents_allocate();
    if (!root || !svc || !svc->init(nullptr) || !svc->attach(root)) {
        if (svc) svc->release();
        IOLog("AppleKeyStoreState: init/attach failed\n");
        return;
    }
    if (!svc->start(root)) {
        svc->detach(root);
        svc->release();
        IOLog("AppleKeyStoreState: start failed\n");
        return;
    }
    IOLog("AppleKeyStoreState: registered\n");
}
}
""")
    glue_o = compile_from_rec(s4, cpp_rec, glue, kdir / "AppleKeyStoreGlue.o", extra_flags=["-Wno-unused-parameter", "-Wno-error"])
    arc = kdir / "libAppleKeyStoreState.boe.a"
    s4.make_archive(arc, [late_o, glue_o])
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[5/12] Built {arc.name} ({arc.stat().st_size:,} B)", flush=True)
    return arc


def build_software_aes_archive(s4, framework: Path, tmp: Path, kc, deferred_hdr: Path, objdump_bin: str) -> Path:
    adir = tmp / "software-aes"
    adir.mkdir(parents=True, exist_ok=True)
    info = scan_24a446_ioaes(kc, s4)
    target_slots = info["target_slots"]
    t_lo, t_hi = info["t_lo"], info["t_hi"]

    # Wrapper includes NativeAES.cpp directly so we can export native_aes_allocate() without touching UniXNU.
    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    wrap = adir / "NativeAES.cpp"
    wrap.write_text(
        f'#include "{framework / "drivers/SoftwareAES/NativeAES.cpp"}"\n'
        'extern "C" IOService *native_aes_allocate(void) { return new NativeAES; }\n'
    )
    aes_o = compile_from_rec(
        s4, cpp_rec, wrap, adir / "NativeAES.o",
        extra_flags=["-I", str(framework / "drivers/SoftwareAES"), "-include", str(deferred_hdr), "-Wno-error"],
    )

    ab = bytearray(aes_o.read_bytes())
    _s16, compiled = repair_slot16_dispatch(ab, "__ZTV9NativeAES", s4)
    if len(compiled) != 181:
        raise RuntimeError(f"NativeAES vtable slots mismatch: got {len(compiled)}, expected 181")
    vt_va, sec_va, sec_fo, _ = find_vtable_fileoff(bytes(ab), "__ZTV9NativeAES")

    ioservice_slots = s4.load_native_ioservice_slots()
    div_remap: dict[int, tuple[int, int]] = {}
    pac_fixed = 0
    slot_bindings: dict[str, int] = {}
    parent_vt_specs: list[tuple[str, int]] = []
    for idx, ((sym_name, raw_qword, _), (tgt_va, auth, key, div, addr_div)) in enumerate(zip(compiled, target_slots)):
        exact_qword = (auth << 63) | (key << 49) | (addr_div << 48) | (div << 32)
        if raw_qword != exact_qword:
            clang_div = (raw_qword >> 32) & 0xFFFF
            div_remap[clang_div] = (idx, div)
            struct.pack_into("<Q", ab, sec_fo + (vt_va + 16 + idx * 8 - sec_va), exact_qword)
            pac_fixed += 1
        if sym_name.startswith(("__ZN9NativeAES", "__ZNK9NativeAES")):
            if idx < 2 or not (t_lo <= tgt_va < t_hi):
                parent_vt_specs.append((ioservice_slots[idx] if (2 <= idx < 168) else "___cxa_pure_virtual", div))
            else:
                ps = f"__unixnu_IOAESAccelerator_slot_{idx}"
                slot_bindings[ps] = tgt_va
                parent_vt_specs.append((ps, div))
        elif "16IOAESAccelerator" in sym_name:
            if t_lo <= tgt_va < t_hi:
                slot_bindings[sym_name] = tgt_va
                parent_vt_specs.append((sym_name, div))
            else:
                parent_vt_specs.append((ioservice_slots[idx] if idx < 168 else "___cxa_pure_virtual", div))
        else:
            parent_vt_specs.append((sym_name, div))

    blraa = patch_object_blraa(ab, div_remap)
    pac_o = adir / "NativeAES.pac.o"
    pac_o.write_bytes(bytes(ab))
    s4.KERNEL_TARGET.check_object(pac_o.read_bytes(), pac_o.name)

    undefs = s4.nm_undefined(pac_o)
    aes_undefs = sorted(u for u in undefs if "16IOAESAccelerator" in u)
    func_bindings = {
        "__ZN16IOAESAcceleratorC2EPK11OSMetaClass": info["c2_va"],
        "__ZN16IOAESAcceleratorD2Ev": info["d2_va"],
    }
    for u in aes_undefs:
        if u in slot_bindings:
            func_bindings[u] = slot_bindings[u]
    need_pvt = "__ZTV16IOAESAccelerator" in undefs
    if need_pvt:
        for s_sym, _ in parent_vt_specs:
            if s_sym in slot_bindings:
                func_bindings[s_sym] = slot_bindings[s_sym]
    unhandled = [u for u in aes_undefs if u not in func_bindings and u != "__ZTV16IOAESAccelerator"]
    if unhandled:
        raise RuntimeError(f"Unhandled IOAESAccelerator imports: {unhandled}")

    stubs_asm, abs_asm = s4.emit_bti_stubs_asm(
        func_bindings,
        [("__ZTV16IOAESAccelerator", parent_vt_specs)] if need_pvt else None,
    )
    (adir / "aes-24A446-bindings.S").write_text(stubs_asm)
    (adir / "aes-24A446-abs.S").write_text(abs_asm)
    bind_o = s4.assemble_bindings(adir / "aes-24A446-bindings.S", adir / "aes-24A446-bindings.o")
    abs_o = s4.assemble_bindings(adir / "aes-24A446-abs.S", adir / "aes-24A446-abs.o")
    late_o, _ = s4.make_late_object(pac_o, "NativeAES.cpp")

    glue = adir / "SoftwareAESGlue.cpp"
    glue.write_text(r"""#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
void native_aes_mod_init(void) __asm("__GLOBAL__sub_I_NativeAES.cpp");
IOService *native_aes_allocate(void);
void tb375fc_software_aes_late_start(void) {
    static bool started = false;
    if (started) return;
    started = true;
    uint32_t en = 0;
    if (!PE_parse_boot_argn("native-aes", &en, sizeof(en)) || en != 1) {
        IOLog("SoftwareAES: disabled (native-aes=%u)\n", en);
        return;
    }
    OSReturn kr = OSKextLoadKextWithIdentifier("com.apple.iokit.IOCryptoAcceleratorFamily");
    IOLog("SoftwareAES: load IOCryptoAcceleratorFamily = 0x%x\n", kr);
    void *h = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!h) { IOLog("SoftwareAES: preModLoad failed\n"); return; }
    native_aes_mod_init();
    if (OSMetaClass::postModLoad(h) != kOSReturnSuccess) {
        IOLog("SoftwareAES: postModLoad failed\n");
        return;
    }
    IOService *root = IOService::getPlatform();
    IOService *svc = native_aes_allocate();
    if (!root || !svc || !svc->init(nullptr) || !svc->attach(root)) {
        if (svc) svc->release();
        IOLog("SoftwareAES: init/attach failed\n");
        return;
    }
    if (!svc->start(root)) {
        svc->detach(root);
        svc->release();
        IOLog("SoftwareAES: start failed\n");
        return;
    }
    IOLog("SoftwareAES: registered (AES-CBC software keys only)\n");
}
}
""")
    glue_o = compile_from_rec(s4, cpp_rec, glue, adir / "SoftwareAESGlue.o", extra_flags=["-Wno-unused-parameter", "-Wno-error"])
    arc = adir / "libSoftwareAES.boe.a"
    s4.make_archive(arc, [late_o, bind_o, abs_o, glue_o])
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[6/12] Built {arc.name} ({arc.stat().st_size:,} B, pac_fixed={pac_fixed}, blraa={len(blraa)})", flush=True)
    return arc


def build_gop_archive(s4, framework: Path, device: Path, tmp: Path, kc, orig_classes: dict, deferred_hdr: Path, objdump_bin: str) -> Path:
    gdir = tmp / "gop"
    gdir.mkdir(parents=True, exist_ok=True)
    nm_kdrv = device / "nativemali/drivers/ipados27-nativemali/kdriver"
    gop_m3 = device / "nativemali/drivers/ipados27-nativemali/mt6897-drivers/gop-m3"
    gop_fw = framework / "drivers/GopFramebuffer"

    info = orig_classes["classes"]["IOMobileFramebufferLegacy"]
    assert info["slots"] == 379 and info["base_slots"] == 168
    leg_vt_va = int(info["vtable"], 16)
    leg_c2_va = int(info["constructor"], 16)
    leg_d2_va = int(info["destructor"], 16)
    fixups = kc.fixups()
    target_slots = [fixups[leg_vt_va + 16 + i * 8] for i in range(379)]

    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    flags = ["-I", str(gop_m3), "-I", str(gop_fw), "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations", "-Wno-error"]
    disp_o = compile_from_rec(s4, cpp_rec, nm_kdrv / "NativeLegacyDisplay.cpp", gdir / "NativeLegacyDisplay.o", extra_flags=[*flags, "-include", str(deferred_hdr)])

    disp_bytes = bytearray(disp_o.read_bytes())
    _s16, compiled = repair_slot16_dispatch(disp_bytes, "__ZTV19NativeLegacyDisplay", s4)
    assert len(compiled) == 379, f"Expected 379 NativeLegacyDisplay slots, got {len(compiled)}"
    vt_va, sec_va, sec_fo, commands = find_vtable_fileoff(bytes(disp_bytes), "__ZTV19NativeLegacyDisplay")
    text_va = text_sz = text_fo = None
    for k, o, _ in commands:
        if k == 0x19:
            sc = struct.unpack_from("<I", disp_bytes, o + 64)[0]
            for idx in range(sc):
                at = o + 72 + idx * 80
                sname = disp_bytes[at : at + 16].split(b"\x00", 1)[0].decode("latin1")
                sva, ssz, sfo = struct.unpack_from("<QQI", disp_bytes, at + 32)
                if sname == "__text":
                    text_va, text_sz, text_fo = sva, ssz, sfo
    assert text_fo is not None

    synth_div_map = {}
    for slot_idx in (261, 307, 312, 319, 375):
        clang_div = (compiled[slot_idx][1] >> 32) & 0xFFFF
        apple_div = target_slots[slot_idx][3]
        assert clang_div not in synth_div_map
        synth_div_map[clang_div] = (slot_idx, apple_div)
    patched_sites = patch_object_blraa(disp_bytes, synth_div_map)
    if len(patched_sites) < 9:
        raise RuntimeError(f"Expected >= 9 synthetic blraa/braa PAC sites, got {len(patched_sites)}: {patched_sites}")
    for off_in_text in range(0, text_sz, 4):
        insn = struct.unpack_from("<I", disp_bytes, text_fo + off_in_text)[0]
        if (insn & 0xFFE00000) == 0xF2E00000:
            imm16 = (insn >> 5) & 0xFFFF
            if imm16 in synth_div_map:
                raise RuntimeError(f"Unpatched Clang synthetic PAC movk {imm16:#x} at {text_va + off_in_text:#x}")

    ioservice_slots = s4.load_native_ioservice_slots()
    k_lo, k_hi = s4.kext_text_bounds(kc, "com.apple.iokit.IOMobileGraphicsFamily")
    pure_set = set(info["pure_slots"])
    pure_callsite_divs = {216: 0xBD70, 214: 0xB486, 257: 0x358B}
    slot_func_bindings = {}
    parent_vt_specs = []
    missed_imf = []
    bound_base = []
    for idx, ((sym_name, raw_qword, _), (tgt_va, auth, key, div, addr_div)) in enumerate(zip(compiled, target_slots)):
        eff_div = pure_callsite_divs.get(idx, div)
        exact_qword = (auth << 63) | (key << 49) | (addr_div << 48) | (eff_div << 32)
        if raw_qword != exact_qword:
            struct.pack_into("<Q", disp_bytes, sec_fo + (vt_va + 16 + idx * 8 - sec_va), exact_qword)
        if sym_name.startswith(("__ZN19NativeLegacyDisplay", "__ZNK19NativeLegacyDisplay")):
            if idx in pure_set or idx < 2 or not (k_lo <= tgt_va < k_hi):
                fb = ioservice_slots[idx] if (2 <= idx < 168 and idx not in pure_set) else "___cxa_pure_virtual"
                parent_vt_specs.append((fb, div))
            else:
                ps = f"__unixnu_IOMobileFramebufferLegacy_slot_{idx}"
                slot_func_bindings[ps] = tgt_va
                parent_vt_specs.append((ps, div))
        elif "IOMobileFramebufferLegacy" in sym_name:
            if k_lo <= tgt_va < k_hi:
                slot_func_bindings[sym_name] = tgt_va
                parent_vt_specs.append((sym_name, div))
                if idx < 168:
                    bound_base.append(idx)
            else:
                parent_vt_specs.append((ioservice_slots[idx] if idx < 168 else "___cxa_pure_virtual", div))
        else:
            if k_lo <= tgt_va < k_hi:
                missed_imf.append((idx, sym_name, hex(tgt_va)))
            parent_vt_specs.append((sym_name, div))
    assert not missed_imf, f"Missed IOMobileGraphicsFamily overrides: {missed_imf}"
    assert len(bound_base) == 5, f"Expected 5 base overrides, got {bound_base}"

    pac_o = gdir / "NativeLegacyDisplay.pac.o"
    pac_o.write_bytes(bytes(disp_bytes))
    s4.KERNEL_TARGET.check_object(pac_o.read_bytes(), pac_o.name)

    undefs = s4.nm_undefined(pac_o)
    mfb_undefs = sorted(u for u in undefs if "IOMobileFramebufferLegacy" in u)
    iosurf = orig_classes["classes"]["IOSurface"]["function"]
    mfb_fn = info["function"]
    func_bindings = {
        "__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass": leg_c2_va,
        "__ZN25IOMobileFramebufferLegacyD2Ev": leg_d2_va,
        "_native_legacy_vsync_notify": int(mfb_fn["vsync_notify"], 16),
        "_native_legacy_set_refresh_properties": int(mfb_fn["set_refresh_properties"], 16),
        "_native_legacy_surface_descriptor": int(iosurf["descriptor"], 16),
        "_native_legacy_surface_width": int(iosurf["width"], 16),
        "_native_legacy_surface_height": int(iosurf["height"], 16),
        "_native_legacy_surface_stride": int(iosurf["stride"], 16),
        "_native_legacy_surface_allocation": int(iosurf["allocation"], 16),
        "_native_legacy_surface_format": int(iosurf["format"], 16),
        "_native_legacy_surface_planes": int(iosurf["planes"], 16),
        "_native_legacy_iosurface_create": IOSURFACE_CREATE_VA,
    }
    for u in mfb_undefs:
        if u in slot_func_bindings:
            func_bindings[u] = slot_func_bindings[u]
    need_pvt = "__ZTV25IOMobileFramebufferLegacy" in undefs
    if need_pvt:
        for s_sym, _ in parent_vt_specs:
            if s_sym in slot_func_bindings:
                func_bindings[s_sym] = slot_func_bindings[s_sym]
    unhandled = [u for u in mfb_undefs if u not in func_bindings and u != "__ZTV25IOMobileFramebufferLegacy"]
    assert not unhandled, f"Unhandled GopFramebuffer imports: {unhandled}"

    stubs_asm, abs_asm = s4.emit_bti_stubs_asm(func_bindings, [("__ZTV25IOMobileFramebufferLegacy", parent_vt_specs)] if need_pvt else None)
    (gdir / "gop-24A446-bindings.S").write_text(stubs_asm)
    (gdir / "gop-24A446-abs.S").write_text(abs_asm)
    bind_o = s4.assemble_bindings(gdir / "gop-24A446-bindings.S", gdir / "gop-24A446-bindings.o")
    abs_o = s4.assemble_bindings(gdir / "gop-24A446-abs.S", gdir / "gop-24A446-abs.o")
    disp_late, _ = s4.make_late_object(pac_o, "NativeLegacyDisplay.cpp")

    pres_o = compile_from_rec(s4, cpp_rec, gop_fw / "NativeGOPPresenter.cpp", gdir / "NativeGOPPresenter.o", extra_flags=[*flags, "-include", str(deferred_hdr)])
    pres_late, _ = s4.make_late_object(pres_o, "NativeGOPPresenter.cpp")
    glue_o = compile_from_rec(s4, cpp_rec, gop_m3 / "LegacyDisplayGlue24A446.cpp", gdir / "LegacyDisplayGlue24A446.o", extra_flags=flags)

    arc = gdir / "libGopFramebuffer.boe.a"
    s4.make_archive(arc, [disp_late, pres_late, glue_o, bind_o, abs_o])
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[7/12] Built {arc.name} ({arc.stat().st_size:,} B, {len(patched_sites)} PAC call sites)", flush=True)
    return arc


def build_touch_archive(
    s4, device: Path, tmp: Path, placeholder_dir: Path, kc, orig_classes: dict, deferred_hdr: Path, objdump_bin: str
) -> Path:
    tdir = tmp / "touch"
    tdir.mkdir(parents=True, exist_ok=True)
    nm_kdrv = device / "nativemali/drivers/ipados27-nativemali/kdriver"
    touch_src = device / "nativemali/drivers/ipados27-nativemali/mt6897-drivers/touch-m4/src"

    c_rec = s4.load_compile_record("bsd/DEVELOPMENT/bsd_init.o.json")
    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    inc = ["-I", str(placeholder_dir), "-I", str(touch_src), "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations", "-Wno-error"]
    spi_o = compile_from_rec(s4, c_rec, touch_src / "Mt6897Spi.c", tdir / "Mt6897Spi.o", extra_flags=inc)
    nvt_o = compile_from_rec(s4, c_rec, touch_src / "Nvt36532Protocol.c", tdir / "Nvt36532Protocol.o", extra_flags=inc)
    hid_o = compile_from_rec(s4, cpp_rec, touch_src / "Tb375fcTouchHid.cpp", tdir / "Tb375fcTouchHid.o", extra_flags=[*inc, "-include", str(deferred_hdr)])
    sty_o = compile_from_rec(s4, cpp_rec, touch_src / "Tb375fcStylusHid.cpp", tdir / "Tb375fcStylusHid.o", extra_flags=[*inc, "-include", str(deferred_hdr)])
    prb_o = compile_from_rec(s4, cpp_rec, nm_kdrv / "Tb375fcTouchProbe.cpp", tdir / "Tb375fcTouchProbe.o", extra_flags=inc)
    btn_hid_o = compile_from_rec(s4, cpp_rec, touch_src / "Tb375fcButtonsHid.cpp", tdir / "Tb375fcButtonsHid.o", extra_flags=[*inc, "-include", str(deferred_hdr)])
    btn_prb_o = compile_from_rec(s4, cpp_rec, nm_kdrv / "Tb375fcButtonsProbe.cpp", tdir / "Tb375fcButtonsProbe.o", extra_flags=inc)

    info = orig_classes["classes"]["IOHIDDevice"]
    assert info["slots"] == IOHID_SLOTS and info["base_slots"] == IOSERVICE_SLOTS and int(info["size"], 16) == 0xD0
    hid_vt_va = int(info["vtable"], 16)
    hid_c2_va = int(info["constructor"], 16)
    hid_d2_va = int(info["destructor"], 16)
    fixups = kc.fixups()
    target_slots = [fixups[hid_vt_va + 16 + i * 8] for i in range(IOHID_SLOTS)]
    ioservice_slots = s4.load_native_ioservice_slots()
    k_lo, k_hi = s4.kext_text_bounds(kc, "com.apple.iokit.IOHIDFamily")

    def audit_hid(obj_p: Path, probe_p: Path, cls_len: int, cls_name: str, out_pac: Path):
        vt_sym = f"__ZTV{cls_len}{cls_name}"
        zn_pfx = f"__ZN{cls_len}{cls_name}"
        znk_pfx = f"__ZNK{cls_len}{cls_name}"
        hb = bytearray(obj_p.read_bytes())
        _s16, compiled = repair_slot16_dispatch(hb, vt_sym, s4)
        assert len(compiled) == IOHID_SLOTS
        vt_va, sec_va, sec_fo, _ = find_vtable_fileoff(bytes(hb), vt_sym)
        slot_fb = {}
        pvt = []
        missed = []
        div_remap = {}
        for idx, ((sym_name, raw_qword, _), (tgt_va, auth, key, div, addr_div)) in enumerate(zip(compiled, target_slots)):
            exact_qword = (auth << 63) | (key << 49) | (addr_div << 48) | (div << 32)
            clang_div = (raw_qword >> 32) & 0xFFFF
            if idx < IOSERVICE_SLOTS or idx == HID_PURE_SLOT:
                if raw_qword != exact_qword:
                    raise RuntimeError(f"{cls_name} real-slot PAC mismatch at {idx} ({sym_name}): {clang_div:#x} != {div:#x}")
            elif raw_qword != exact_qword:
                div_remap[clang_div] = (idx, div)
                struct.pack_into("<Q", hb, sec_fo + (vt_va + 16 + idx * 8 - sec_va), exact_qword)
            if sym_name.startswith((zn_pfx, znk_pfx)):
                if idx == HID_PURE_SLOT or idx < 2 or not (k_lo <= tgt_va < k_hi):
                    fb = ioservice_slots[idx] if (2 <= idx < IOSERVICE_SLOTS and idx != HID_PURE_SLOT) else "___cxa_pure_virtual"
                    pvt.append((fb, div))
                else:
                    ps = f"__unixnu_IOHIDDevice_slot_{idx}"
                    slot_fb[ps] = tgt_va
                    pvt.append((ps, div))
            elif "11IOHIDDevice" in sym_name:
                if k_lo <= tgt_va < k_hi:
                    slot_fb[sym_name] = tgt_va
                    pvt.append((sym_name, div))
                else:
                    pvt.append((ioservice_slots[idx] if idx < IOSERVICE_SLOTS else "___cxa_pure_virtual", div))
            else:
                if k_lo <= tgt_va < k_hi:
                    missed.append((idx, sym_name, hex(tgt_va)))
                pvt.append((sym_name, div))
        assert not missed, f"{cls_name} missed IOHIDFamily overrides: {missed}"
        patch_object_blraa(hb, div_remap)
        out_pac.write_bytes(bytes(hb))
        s4.KERNEL_TARGET.check_object(out_pac.read_bytes(), out_pac.name)
        pb = bytearray(probe_p.read_bytes())
        if patch_object_blraa(pb, div_remap):
            probe_p.write_bytes(bytes(pb))
            s4.KERNEL_TARGET.check_object(probe_p.read_bytes(), probe_p.name)
        return slot_fb, pvt

    t_fb, t_pvt = audit_hid(hid_o, prb_o, 15, "Tb375fcTouchHid", tdir / "Tb375fcTouchHid.pac.o")
    s_fb, s_pvt = audit_hid(sty_o, prb_o, 16, "Tb375fcStylusHid", tdir / "Tb375fcStylusHid.pac.o")
    b_fb, b_pvt = audit_hid(btn_hid_o, btn_prb_o, 17, "Tb375fcButtonsHid", tdir / "Tb375fcButtonsHid.pac.o")
    assert t_pvt == s_pvt == b_pvt, "Parent IOHIDDevice vtable specs diverged!"

    all_fb = {**t_fb, **s_fb, **b_fb}
    rep_h, rep_s, rep_b = tdir / "Tb375fcTouchHid.pac.o", tdir / "Tb375fcStylusHid.pac.o", tdir / "Tb375fcButtonsHid.pac.o"
    undefs = s4.nm_undefined(rep_h) | s4.nm_undefined(rep_s) | s4.nm_undefined(rep_b)
    hid_undefs = sorted(u for u in undefs if "11IOHIDDevice" in u)
    func_bindings = {"__ZN11IOHIDDeviceC2EPK11OSMetaClass": hid_c2_va, "__ZN11IOHIDDeviceD2Ev": hid_d2_va}
    for u in hid_undefs:
        if u in all_fb:
            func_bindings[u] = all_fb[u]
    need_pvt = "__ZTV11IOHIDDevice" in undefs
    if need_pvt:
        for s_sym, _ in t_pvt:
            if s_sym in all_fb:
                func_bindings[s_sym] = all_fb[s_sym]
    unhandled = [u for u in hid_undefs if u not in func_bindings and u != "__ZTV11IOHIDDevice"]
    assert not unhandled, f"Unhandled IOHIDDevice imports: {unhandled}"

    stubs_asm, abs_asm = s4.emit_bti_stubs_asm(func_bindings, [("__ZTV11IOHIDDevice", t_pvt)] if need_pvt else None)
    (tdir / "touch-24A446-bindings.S").write_text(stubs_asm)
    (tdir / "touch-24A446-abs.S").write_text(abs_asm)
    bind_o = s4.assemble_bindings(tdir / "touch-24A446-bindings.S", tdir / "touch-24A446-bindings.o")
    abs_o = s4.assemble_bindings(tdir / "touch-24A446-abs.S", tdir / "touch-24A446-abs.o")
    hid_late, _ = s4.make_late_object(rep_h, "Tb375fcTouchHid.cpp")
    sty_late, _ = s4.make_late_object(rep_s, "Tb375fcStylusHid.cpp")
    btn_late, _ = s4.make_late_object(rep_b, "Tb375fcButtonsHid.cpp")

    objs = [spi_o, nvt_o, hid_late, sty_late, prb_o, btn_late, btn_prb_o, bind_o, abs_o]
    arc = tdir / "libTb375fcTouch.boe.a"
    s4.make_archive(arc, objs)
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[8/12] Built {arc.name} ({arc.stat().st_size:,} B, {len(func_bindings)} BTI stubs)", flush=True)
    return arc


def build_mali_archive(
    s4, framework: Path, device: Path, tmp: Path, placeholder_dir: Path, kc, deferred_hdr: Path, objdump_bin: str
) -> Path:
    mdir = tmp / "mali"
    mdir.mkdir(parents=True, exist_ok=True)
    nm_kdrv = device / "nativemali/drivers/ipados27-nativemali/kdriver"
    vdec_dir = device / "nativemali/drivers/ipados27-nativemali/vdec"
    gpu_dir = device / "nativemali/drivers/gpu"
    m5_py = device / "nativemali/drivers/ipados27-nativemali/m2d-scripts/build_m5_mali.py"
    m5_mod = load_mod("_m5_srcs", m5_py)

    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    flags = ["-I", str(placeholder_dir), "-I", str(gpu_dir), "-I", str(vdec_dir), "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations", "-Wno-error"]
    drv_o = compile_from_rec(s4, cpp_rec, nm_kdrv / "Tb375fcMaliDriver.cpp", mdir / "Tb375fcMaliDriver.o", extra_flags=[*flags, "-include", str(deferred_hdr)])
    drv_late, _ = s4.make_late_object(drv_o, "Tb375fcMaliDriver.cpp")

    vdec_o = compile_from_rec(s4, cpp_rec, vdec_dir / "Tb375fcVdec.cpp", mdir / "Tb375fcVdec.o", extra_flags=flags)
    assert_zero_mod_init(objdump_bin, vdec_o)

    agx_src = mdir / "Tb375fcAgxAccel.cpp"
    agx_src.write_text(m5_mod.AGX_ACCEL_CPP)
    agx_o = compile_from_rec(s4, cpp_rec, agx_src, mdir / "Tb375fcAgxAccel.o", extra_flags=[*flags, "-include", str(deferred_hdr)])

    abi = json.loads((framework / "scripts/data/ioaccelerator-base-abi-24A446.json").read_text())
    fixups = kc.fixups()
    k_lo, k_hi = s4.kext_text_bounds(kc, "com.apple.iokit.IOGPUFamily")
    target_slots = [fixups[AGX_VT_VA + 16 + i * 8] for i in range(168)]
    ab = bytearray(agx_o.read_bytes())
    _s16, compiled = repair_slot16_dispatch(ab, "__ZTV14AGXAccelerator", s4)
    assert len(compiled) == 168
    vt_va, sec_va, sec_fo, _ = find_vtable_fileoff(bytes(ab), "__ZTV14AGXAccelerator")
    pac_fixed = 0
    for idx, ((sym_name, raw_qword, _), (tgt_va, auth, key, div, addr_div)) in enumerate(zip(compiled, target_slots)):
        exact_qword = (auth << 63) | (key << 49) | (addr_div << 48) | (div << 32)
        if raw_qword != exact_qword:
            struct.pack_into("<Q", ab, sec_fo + (vt_va + 16 + idx * 8 - sec_va), exact_qword)
            pac_fixed += 1
        if idx not in (0, 1, 7):
            assert not (k_lo <= tgt_va < k_hi), f"Unexpected IOGPUFamily override at slot {idx} ({sym_name})"
    agx_pac = mdir / "Tb375fcAgxAccel.pac.o"
    agx_pac.write_bytes(bytes(ab))
    s4.KERNEL_TARGET.check_object(agx_pac.read_bytes(), agx_pac.name)
    agx_late, _ = s4.make_late_object(agx_pac, "Tb375fcAgxAccel.cpp")

    undefs = s4.nm_undefined(agx_pac)
    acc_undefs = sorted(u for u in undefs if "IOAcceleratorES" in u)
    func_bindings = {
        "__ZN15IOAcceleratorESC2EPK11OSMetaClass": int(abi["protected_compatible_constructor_aliases"][0], 16),
        "__ZN15IOAcceleratorESD2Ev": int(abi["nondeleting_destructor"], 16),
    }
    extra = [u for u in acc_undefs if u not in func_bindings]
    assert not extra, f"Unexpected IOAcceleratorES imports: {extra}"
    stubs_asm, abs_asm = s4.emit_bti_stubs_asm(func_bindings, None)
    (mdir / "agx-24A446-bindings.S").write_text(stubs_asm)
    (mdir / "agx-24A446-abs.S").write_text(abs_asm)
    bind_o = s4.assemble_bindings(mdir / "agx-24A446-bindings.S", mdir / "agx-24A446-bindings.o")
    abs_o = s4.assemble_bindings(mdir / "agx-24A446-abs.S", mdir / "agx-24A446-abs.o")

    glue_src = mdir / "Tb375fcMaliProbeGlue.cpp"
    glue_src.write_text(m5_mod.PROBE_GLUE_CPP)
    glue_o = compile_from_rec(s4, cpp_rec, glue_src, mdir / "Tb375fcMaliProbeGlue.o", extra_flags=flags)

    arc = mdir / "libTb375fcMali.boe.a"
    s4.make_archive(arc, [drv_late, vdec_o, agx_late, bind_o, abs_o, glue_o])
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[9/12] Built {arc.name} ({arc.stat().st_size:,} B, pac_fixed={pac_fixed})", flush=True)
    return arc


def build_wifi_archive(s4, device: Path, tmp: Path, objdump_bin: str) -> Path:
    wdir = tmp / "wifi"
    src_dir = wdir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    nm_kdrv = device / "nativemali/drivers/ipados27-nativemali/kdriver"
    wifi_m6 = device / "nativemali/drivers/ipados27-nativemali/mt6897-drivers/wifi-m6"

    # Stage an editable copy of wifi-m6/* so patched headers are isolated and picked up by -I src_dir.
    for item in wifi_m6.iterdir():
        if item.is_file():
            shutil.copy2(item, src_dir / item.name)

    # Hard regression gate: io_copy_to() must never take a WC memcpy shortcut
    # (XNU _wimg_to_pte downgrades pa < gPhysBase to Device, causing ESR 0x96000061).
    cs_orig = (src_dir / "Tb375fcConnSys.cpp").read_text()
    if "memcpy(reinterpret_cast<void *>(dst_va)" in cs_orig:
        raise RuntimeError("Tb375fcConnSys.cpp io_copy_to() still contains WC memcpy shortcut!")

    # Port verified v20aj/v20ak/v20as Wi-Fi fixes from build_nativemali_kernel.py.
    wb_txt = replace_exact(
        (src_dir / "Tb375fcWifiBridge.h").read_text(),
        "int  tb375fc_wifi_bss_count(void);",
        "int  tb375fc_wifi_bss_count(void);\n"
        "void tb375fc_wifi_clear_scan_cache(void);",
        "Tb375fcWifiBridge declare tb375fc_wifi_clear_scan_cache",
    )
    (src_dir / "Tb375fcWifiBridge.h").write_text(wb_txt)

    we_txt = (src_dir / "Tb375fcWifiEngine.h").read_text()
    we_txt = replace_exact(
        we_txt,
        "extern \"C\" {\n"
        "extern void read_random(void *buffer, unsigned int numBytes);\n"
        "extern uint64_t mach_continuous_time(void);\n"
        "extern kern_return_t thread_policy_set(thread_t thread, uint32_t flavor, int32_t *policy_info, uint32_t count);\n"
        "}",
        "extern \"C\" {\n"
        "extern void read_random(void *buffer, unsigned int numBytes);\n"
        "extern uint64_t mach_continuous_time(void);\n"
        "extern kern_return_t thread_policy_set(thread_t thread, uint32_t flavor, int32_t *policy_info, uint32_t count);\n"
        "extern void delay_for_interval(uint32_t interval, uint32_t scale_factor);\n"
        "extern int sysctl_thread_bind_cpuid(int cpuid);\n"
        "extern int cpu_number(void);\n"
        "extern volatile uint32_t gTb375fcDisplayOff __attribute__((weak));\n"
        "}",
        "Tb375fcWifiEngine declare delay_for_interval + sysctl_thread_bind_cpuid + cpu_number + weak gTb375fcDisplayOff",
    )
    we_txt = replace_exact(
        we_txt,
        "    bool      rx_thread_running;\n",
        "    bool      rx_thread_running;\n"
        "    volatile uint64_t last_activity_ms;\n"
        "    uint32_t rx_wake_flag;\n",
        "Tb375fcWifiEngine v20as add last_activity_ms and rx_wake_flag to WifiState",
    )
    we_txt = replace_exact(
        we_txt,
        "static bool wf_tx15_submit(const void *pkt, uint32_t len) {\n"
        "    if (!g_wf.initialized || !pkt || len == 0 || len > WF_TX15_BUF_STRIDE) return false;\n"
        "    IOLockLock(g_wf.tx_lock);\n"
        "    uint32_t idx = g_wf.tx15_cidx;\n"
        "    uint32_t buf_off = DMA_OFF_TX15_BUFS + idx * WF_TX15_BUF_STRIDE;\n"
        "    io_copy_to(wf_dma_va(buf_off), pkt, len, g_cs.dma_pool.is_wc);\n"
        "    wf_write_desc(DMA_OFF_TX15_RING, idx, wf_dma_pa(buf_off), len, true);\n"
        "    g_wf.tx15_cidx = (idx + 1U) % WF_TX15_SZ;\n"
        "    cs_w32(g_cs.connsys.va, OFF_WFDMA0_TX15 + 0x8U, g_wf.tx15_cidx);\n"
        "    IOLockUnlock(g_wf.tx_lock);\n"
        "    return true;\n"
        "}",
        "static inline void wf_wake_poller(void) {\n"
        "    __atomic_store_n(&g_wf.last_activity_ms, wf_continuous_ms(), __ATOMIC_RELEASE);\n"
        "    __atomic_store_n(&g_wf.rx_wake_flag, 1U, __ATOMIC_RELEASE);\n"
        "    thread_wakeup(reinterpret_cast<event_t>(&g_wf.rx_wake_flag));\n"
        "}\n\n"
        "static void wf_wait_poller_ms(uint32_t ms) {\n"
        "    if (__atomic_exchange_n(&g_wf.rx_wake_flag, 0U, __ATOMIC_ACQ_REL) != 0U) return;\n"
        "    uint64_t deadline = 0ULL;\n"
        "    clock_interval_to_deadline(ms, kMillisecondScale, &deadline);\n"
        "    assert_wait_deadline(reinterpret_cast<event_t>(&g_wf.rx_wake_flag), THREAD_UNINT, deadline);\n"
        "    if (__atomic_exchange_n(&g_wf.rx_wake_flag, 0U, __ATOMIC_ACQ_REL) != 0U) {\n"
        "        clear_wait(current_thread(), THREAD_AWAKENED);\n"
        "    } else {\n"
        "        thread_block(THREAD_CONTINUE_NULL);\n"
        "    }\n"
        "}\n\n"
        "static bool wf_tx15_submit(const void *pkt, uint32_t len) {\n"
        "    if (!g_wf.initialized || !pkt || len == 0 || len > WF_TX15_BUF_STRIDE) return false;\n"
        "    IOLockLock(g_wf.tx_lock);\n"
        "    uint32_t idx = g_wf.tx15_cidx;\n"
        "    uint32_t buf_off = DMA_OFF_TX15_BUFS + idx * WF_TX15_BUF_STRIDE;\n"
        "    io_copy_to(wf_dma_va(buf_off), pkt, len, g_cs.dma_pool.is_wc);\n"
        "    wf_write_desc(DMA_OFF_TX15_RING, idx, wf_dma_pa(buf_off), len, true);\n"
        "    g_wf.tx15_cidx = (idx + 1U) % WF_TX15_SZ;\n"
        "    cs_w32(g_cs.connsys.va, OFF_WFDMA0_TX15 + 0x8U, g_wf.tx15_cidx);\n"
        "    IOLockUnlock(g_wf.tx_lock);\n"
        "    wf_wake_poller();\n"
        "    return true;\n"
        "}",
        "Tb375fcWifiEngine v20as add wf_wake_poller/wf_wait_poller_ms and wake on TX15",
    )
    we_txt = replace_exact(
        we_txt,
        "    IOLockUnlock(g_wf.tx_lock);\n"
        "    return 0;\n"
        "}\n"
        "\n"
        "static int wf_eth_tx_bridge_cb(",
        "    IOLockUnlock(g_wf.tx_lock);\n"
        "    wf_wake_poller();\n"
        "    return 0;\n"
        "}\n"
        "\n"
        "static int wf_eth_tx_bridge_cb(",
        "Tb375fcWifiEngine v20as wake RX poller immediately on TX0",
    )
    we_txt = replace_exact(
        we_txt,
        "static void wf_free_tx0_token(uint32_t tok) {\n"
        "    if (tok >= WF_TX0_SZ) return;\n"
        "    IOLockLock(g_wf.tx_lock);\n"
        "    uint32_t w = tok >> 6;\n"
        "    uint64_t bit = 1ULL << (tok & 63U);\n"
        "    if ((g_wf.tok_free[w] & bit) == 0ULL) {\n"
        "        g_wf.tok_free[w] |= bit;\n"
        "        g_wf.free_token_count++;\n"
        "        g_wf.tx_freed++;\n"
        "    }\n"
        "    IOLockUnlock(g_wf.tx_lock);\n"
        "}",
        "static void wf_free_tx0_token_locked(uint32_t tok) {\n"
        "    if (tok >= WF_TX0_SZ) return;\n"
        "    uint32_t w = tok >> 6;\n"
        "    uint64_t bit = 1ULL << (tok & 63U);\n"
        "    if ((g_wf.tok_free[w] & bit) == 0ULL) {\n"
        "        g_wf.tok_free[w] |= bit;\n"
        "        g_wf.free_token_count++;\n"
        "        g_wf.tx_freed++;\n"
        "    }\n"
        "}",
        "Tb375fcWifiEngine v20ak wf_free_tx0_token_locked for batched RX3 unlock",
    )
    we_txt = replace_exact(
        we_txt,
        "            IOLockUnlock(g_wf.tx_lock);\n"
        "            (void)wf_drain_rx3_safe();\n"
        "            if (retry > 0) IODelay(25);\n"
        "            IOLockLock(g_wf.tx_lock);",
        "            IOLockUnlock(g_wf.tx_lock);\n"
        "            (void)wf_drain_rx3_safe();\n"
        "            if (retry > 0) delay_for_interval(50u, 1000u);\n"
        "            IOLockLock(g_wf.tx_lock);",
        "Tb375fcWifiEngine v20ak replace IODelay(25) busy-spin in wf_tx0_send_eth with sleeping wait",
    )
    we_txt = replace_exact(
        we_txt,
        "    uint32_t max_words = (len - 8U) / 4U;\n"
        "    uint32_t idx = 0, got = 0;\n"
        "    uint32_t last_p1 = 0U;\n"
        "    while (got < total_cnt) {",
        "    if (total_cnt == 0U || !g_wf.tx_lock) return;\n"
        "    uint32_t max_words = (len - 8U) / 4U;\n"
        "    uint32_t idx = 0, got = 0;\n"
        "    uint32_t last_p1 = 0U;\n"
        "    IOLockLock(g_wf.tx_lock);\n"
        "    while (got < total_cnt) {",
        "Tb375fcWifiEngine v20ak batch tx_lock acquire around wf_handle_msdu_report loop",
    )
    we_txt = replace_exact(
        we_txt,
        "        idx++;\n"
        "        got++;\n"
        "        if (tok < WF_TX0_SZ) wf_free_tx0_token(tok);\n"
        "    }\n"
        "}",
        "        idx++;\n"
        "        got++;\n"
        "        if (tok < WF_TX0_SZ) wf_free_tx0_token_locked(tok);\n"
        "    }\n"
        "    IOLockUnlock(g_wf.tx_lock);\n"
        "}",
        "Tb375fcWifiEngine v20ak batch tx_lock release in wf_handle_msdu_report",
    )
    we_txt = replace_exact(
        we_txt,
        "static void wf_rx_poller_thread(void *, wait_result_t) {\n"
        "    kprintf(\"[tb375fc-wifi] RX poller thread started (cached=%d tx0=%u rx0=%u rx3=%u)\\n\",\n"
        "            g_cs.dma_pool_cached.va ? 1 : 0, WF_TX0_SZ, WF_RX0_SZ, WF_RX3_SZ);\n"
        "    int32_t imp = 55; /* High priority P-core steering during Wi-Fi bursts */\n"
        "    (void)thread_policy_set(current_thread(), 3u, &imp, 1u);\n"
        "    uint32_t burstTail = 0;\n"
        "    while (g_wf.rx_thread_running) {\n"
        "        uint32_t work = 0;\n"
        "        work += wf_drain_rx_ring(OFF_WFDMA0_RX2, DMA_OFF_RX2_RING, DMA_OFF_RX2_BUFS, WF_RX2_SZ, &g_wf.rx2_idx, 2U, g_wf.rx_tmp_buf);\n"
        "        work += wf_drain_rx3_safe();\n"
        "        uint32_t rx0 = wf_drain_rx_ring(OFF_WFDMA0_RX0, DMA_OFF_RX0_RING, DMA_OFF_RX0_BUFS, WF_RX0_SZ, &g_wf.rx0_idx, 0U, g_wf.rx_tmp_buf);\n"
        "        work += rx0;\n"
        "        if (rx0 > 0U) work += wf_drain_rx3_safe();\n"
        "        work += wf_drain_rx_ring(OFF_WFDMA0_RX1, DMA_OFF_RX1_RING, DMA_OFF_RX1_BUFS, WF_RX1_SZ, &g_wf.rx1_idx, 1U, g_wf.rx_tmp_buf);\n"
        "        if (work > 0U) {\n"
        "            burstTail = 16U;\n"
        "        } else if (burstTail > 0U) {\n"
        "            burstTail--;\n"
        "            IODelay(50);\n"
        "        } else {\n"
        "            IOSleep(1);\n"
        "        }\n"
        "    }\n"
        "    (void)thread_terminate(current_thread());\n"
        "}",
        "static void wf_rx_poller_thread(void *, wait_result_t) {\n"
        "    /* v20ak (Issue #3b): Pin Wi-Fi RX poller to E-core cpu 1 (no imp=55 P-core preemption)\n"
        "     * and replace IODelay(50) busy-spin with true sleeping wait + idle backoff! */\n"
        "    const int c0 = cpu_number();\n"
        "    const int brc = sysctl_thread_bind_cpuid(1);\n"
        "    kprintf(\"[tb375fc-wifi] RX poller thread started (cached=%d tx0=%u rx0=%u rx3=%u ecore cpu %d->1(now=%d) rc=%d)\\n\",\n"
        "            g_cs.dma_pool_cached.va ? 1 : 0, WF_TX0_SZ, WF_RX0_SZ, WF_RX3_SZ, c0, cpu_number(), brc);\n"
        "    uint32_t burstTail = 0U;\n"
        "    uint32_t idleTicks = 0U;\n"
        "    __atomic_store_n(&g_wf.last_activity_ms, wf_continuous_ms(), __ATOMIC_RELEASE);\n"
        "    while (g_wf.rx_thread_running) {\n"
        "        uint32_t work = 0;\n"
        "        work += wf_drain_rx_ring(OFF_WFDMA0_RX2, DMA_OFF_RX2_RING, DMA_OFF_RX2_BUFS, WF_RX2_SZ, &g_wf.rx2_idx, 2U, g_wf.rx_tmp_buf);\n"
        "        work += wf_drain_rx3_safe();\n"
        "        uint32_t rx0 = wf_drain_rx_ring(OFF_WFDMA0_RX0, DMA_OFF_RX0_RING, DMA_OFF_RX0_BUFS, WF_RX0_SZ, &g_wf.rx0_idx, 0U, g_wf.rx_tmp_buf);\n"
        "        work += rx0;\n"
        "        if (rx0 > 0U) work += wf_drain_rx3_safe();\n"
        "        work += wf_drain_rx_ring(OFF_WFDMA0_RX1, DMA_OFF_RX1_RING, DMA_OFF_RX1_BUFS, WF_RX1_SZ, &g_wf.rx1_idx, 1U, g_wf.rx_tmp_buf);\n"
        "        if (work > 0U) {\n"
        "            burstTail = 4U;\n"
        "            idleTicks = 0U;\n"
        "            __atomic_store_n(&g_wf.last_activity_ms, wf_continuous_ms(), __ATOMIC_RELEASE);\n"
        "        } else if (burstTail > 0U) {\n"
        "            burstTail--;\n"
        "            delay_for_interval(150u, 1000u);\n"
        "        } else {\n"
        "            const uint64_t now_ms = wf_continuous_ms();\n"
        "            const uint64_t last_ms = __atomic_load_n(&g_wf.last_activity_ms, __ATOMIC_ACQUIRE);\n"
        "            const bool dispOff = (&gTb375fcDisplayOff != nullptr &&\n"
        "                                  __atomic_load_n(&gTb375fcDisplayOff, __ATOMIC_ACQUIRE) != 0u);\n"
        "            if (last_ms != 0ULL && now_ms <= last_ms + 1000ULL) {\n"
        "                if (idleTicks <= 20U) idleTicks++;\n"
        "                wf_wait_poller_ms((idleTicks > 20U) ? 3U : 1U);\n"
        "            } else {\n"
        "                idleTicks = 21U;\n"
        "                wf_wait_poller_ms(dispOff ? 60U : 15U);\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    (void)thread_terminate(current_thread());\n"
        "}",
        "Tb375fcWifiEngine v20as adaptive idle backoff (1-3ms active, 15ms screen-ON quiet, 60ms screen-OFF) + instant TX wake",
    )
    we_txt = replace_exact(
        we_txt,
        "    uint8_t   cmd_seq;\n"
        "    uint16_t  mgmt_seq;\n"
        "    uint8_t   ch_token;",
        "    uint8_t   cmd_seq;\n"
        "    uint16_t  mgmt_seq;\n"
        "    uint8_t   ch_token;\n"
        "    uint8_t   mgmt_tx_mode; /* 0=FR1+SPE1, 1=FR0+SPE1, 2=FR1+SPE0 */",
        "Tb375fcWifiEngine add mgmt_tx_mode field",
    )
    we_txt = replace_exact(
        we_txt,
        "static bool wf_send_mgmt_frame(const uint8_t *frame, uint32_t flen, uint8_t wlan_idx, uint8_t band) {\n"
        "    if (!frame || flen < 24U || 32U + flen > WF_TX15_BUF_STRIDE) return false;\n"
        "    uint8_t buf[WF_TX15_BUF_STRIDE];\n"
        "    uint16_t fc = wf_le16(frame);\n"
        "    uint32_t ftype = (fc >> 2) & 0x3U;\n"
        "    uint32_t fsub  = (fc >> 4) & 0xFU;\n"
        "    uint32_t total = 32U + flen;\n"
        "    uint32_t eth_off_w = (8U + 24U) >> 1; /* (pse_hdr=8 + mac_hdr=24)/2 = 16 */\n"
        "    uint32_t rate_code = (band == 2U) ? 0x004BU : 0x0000U; /* OFDM 6M (5G) or CCK 1M (2.4G) */\n"
        "    uint8_t pid = static_cast<uint8_t>(32U + ((++g_wf.mgmt_seq) & 0x3FU));\n"
        "\n"
        "    Connac2xTxd txd = {};\n"
        "    txd.dw[0] = (total & 0xFFFFU) | (eth_off_w << 16) | (2U << 23) | (0U << 25);\n"
        "    txd.dw[1] = (wlan_idx & 0x3FFU) | (1U << 10) | (12U << 11) | (2U << 16) | (0U << 24) | (1U << 31);\n"
        "    txd.dw[2] = fsub | (ftype << 4) | (31U << 16) | (1U << 31); /* FR=1 desc, life=31 */\n"
        "    txd.dw[3] = (15U << 11) | (1U << 28); /* retry=15, BA_DISABLE=1 */\n"
        "    txd.dw[5] = pid | (1U << 9); /* TXS_TO_MCU=1 */\n"
        "    txd.dw[6] = (rate_code << 16);\n"
        "    txd.dw[7] = (fsub << 16) | (ftype << 20);\n"
        "\n"
        "    memcpy(buf, &txd, 32U);\n"
        "    memcpy(buf + 32U, frame, flen);\n"
        "    return wf_tx15_submit(buf, total);\n"
        "}",
        "static bool wf_send_mgmt_frame_mode(const uint8_t *frame, uint32_t flen, uint8_t wlan_idx, uint8_t band, uint8_t tx_mode) {\n"
        "    if (!frame || flen < 24U || 32U + flen > WF_TX15_BUF_STRIDE) return false;\n"
        "    uint8_t buf[WF_TX15_BUF_STRIDE];\n"
        "    uint16_t fc = wf_le16(frame);\n"
        "    uint32_t ftype = (fc >> 2) & 0x3U;\n"
        "    uint32_t fsub  = (fc >> 4) & 0xFU;\n"
        "    uint32_t total = 32U + flen;\n"
        "    uint32_t eth_off_w = (8U + 24U) >> 1; /* (pse_hdr=8 + mac_hdr=24)/2 = 16 */\n"
        "    uint32_t rate_code = (band == 2U) ? 0x004BU : 0x0000U; /* OFDM 6M (5G) or CCK 1M (2.4G) */\n"
        "    uint8_t pid = static_cast<uint8_t>(32U + ((++g_wf.mgmt_seq) & 0x3FU));\n"
        "    const bool use_fr  = (tx_mode != 1U);\n"
        "    const bool use_spe = (tx_mode != 2U);\n"
        "\n"
        "    Connac2xTxd txd = {};\n"
        "    txd.dw[0] = (total & 0xFFFFU) | (eth_off_w << 16) | (2U << 23) | (0U << 25);\n"
        "    txd.dw[1] = (wlan_idx & 0x3FFU) | (1U << 10) | (12U << 11) | (2U << 16) | (0U << 24) | (1U << 31);\n"
        "    txd.dw[2] = fsub | (ftype << 4) | (31U << 16) | (use_fr ? (1U << 31) : 0U);\n"
        "    txd.dw[3] = (15U << 11) | (1U << 28); /* retry=15, BA_DISABLE=1 */\n"
        "    txd.dw[5] = pid | (1U << 9); /* TXS_TO_MCU=1 */\n"
        "    txd.dw[6] = (use_fr ? (rate_code << 16) : 0U) | (use_spe ? (1U << 10) : 0U);\n"
        "    txd.dw[7] = (fsub << 16) | (ftype << 20);\n"
        "\n"
        "    memcpy(buf, &txd, 32U);\n"
        "    memcpy(buf + 32U, frame, flen);\n"
        "    return wf_tx15_submit(buf, total);\n"
        "}\n\n"
        "static bool wf_send_mgmt_frame(const uint8_t *frame, uint32_t flen, uint8_t wlan_idx, uint8_t band) {\n"
        "    return wf_send_mgmt_frame_mode(frame, flen, wlan_idx, band, g_wf.mgmt_tx_mode);\n"
        "}",
        "Tb375fcWifiEngine fix wf_send_mgmt_frame SPE_IDX_SEL=1 + mode fallback",
    )
    we_txt = replace_exact(
        we_txt,
        "        } else if (eid == EID_CH_PRIVILEGE && plen >= 4U) {\n"
        "            g_wf.evt_ch_grant_tok = pl[1];\n"
        "            g_wf.evt_ch_grant_status = pl[2];\n"
        "            g_wf.evt_ch_grant_cnt++;",
        "        } else if (eid == EID_CH_PRIVILEGE && plen >= 4U) {\n"
        "            g_wf.evt_ch_grant_tok = pl[1];\n"
        "            g_wf.evt_ch_grant_status = pl[2];\n"
        "            g_wf.evt_ch_grant_cnt++;\n"
        "            kprintf(\"[tb375fc-wifi] CH_PRIV grant bss=%u tok=%u st=%u dbdc=%u plen=%u\\n\",\n"
        "                    pl[0], pl[1], pl[2], (plen > 3U) ? pl[3] : 0xFFU, plen);",
        "Tb375fcWifiEngine log EID_CH_PRIVILEGE grant details",
    )
    we_txt = replace_exact(
        we_txt,
        "                if (age <= 90000ULL) {",
        "                if (age <= 25000ULL) {",
        "Tb375fcWifiEngine tighten stale scan eviction 90s -> 25s",
    )
    we_txt = replace_exact(
        we_txt,
        "static void wf_disconnect_internal(bool send_deauth) {",
        "static void wifi_clear_scan_cache(void) {\n"
        "    if (!g_wf.state_lock) return;\n"
        "    IOLockLock(g_wf.state_lock);\n"
        "    g_wf.scan_count = 0U;\n"
        "    IOLockUnlock(g_wf.state_lock);\n"
        "}\n\n"
        "static void wf_disconnect_internal(bool send_deauth) {",
        "Tb375fcWifiEngine add wifi_clear_scan_cache",
    )
    we_txt = replace_exact(
        we_txt,
        "    /* Step 1: Locate target AP in scan cache (auto-scan if not found) */\n"
        "    auto find_ap = [&](Tb375fcWifiScanEntry *found) -> bool {\n"
        "        IOLockLock(g_wf.state_lock);\n"
        "        int best = -1;\n"
        "        for (uint32_t i = 0; i < g_wf.scan_count; ++i) {\n"
        "            const Tb375fcWifiScanEntry &e = g_wf.scan_list[i];\n"
        "            if (bssid_given && memcmp(e.bssid, in.bssid, 6U) != 0) continue;\n"
        "            if (!bssid_given) {\n"
        "                if (e.ssid_len != target_ssid_len || memcmp(e.ssid, in.ssid, target_ssid_len) != 0) continue;\n"
        "            }\n"
        "            if (in.channel != 0 && e.channel != in.channel) continue;\n"
        "            if (in.band != 0 && e.band != in.band) continue;\n"
        "            if (best < 0 || e.rssi > g_wf.scan_list[best].rssi) best = static_cast<int>(i);\n"
        "        }\n"
        "        bool ok = (best >= 0);\n"
        "        if (ok) *found = g_wf.scan_list[best];\n"
        "        IOLockUnlock(g_wf.state_lock);\n"
        "        return ok;\n"
        "    };\n"
        "\n"
        "    Tb375fcWifiScanEntry ap = {};\n"
        "    if (!find_ap(&ap) && (in.flags & 1U) == 0U) {\n"
        "        Tb375fcWifiScanIn sin = { 0U, 60U };\n"
        "        Tb375fcWifiScanOut *sout = static_cast<Tb375fcWifiScanOut *>(IOMallocData(sizeof(Tb375fcWifiScanOut)));\n"
        "        if (sout) {\n"
        "            wifi_cmd_scan(sin, sout);\n"
        "            IOFreeData(sout, sizeof(Tb375fcWifiScanOut));\n"
        "        }\n"
        "        find_ap(&ap);\n"
        "    }",
        "    /* Step 1: Locate freshest matching AP in scan cache (auto-scan if not found or stale) */\n"
        "    auto find_ap = [&](Tb375fcWifiScanEntry *found, uint64_t *found_age_ms,\n"
        "                       bool use_bssid, const uint8_t *excl_bssid, uint8_t excl_ch,\n"
        "                       bool prefer_2g) -> bool {\n"
        "        uint64_t now_ms = wf_continuous_ms();\n"
        "        IOLockLock(g_wf.state_lock);\n"
        "        int best = -1;\n"
        "        uint64_t best_age = ~0ULL;\n"
        "        for (uint32_t i = 0; i < g_wf.scan_count; ++i) {\n"
        "            const Tb375fcWifiScanEntry &e = g_wf.scan_list[i];\n"
        "            if (use_bssid && memcmp(e.bssid, in.bssid, 6U) != 0) continue;\n"
        "            if (!use_bssid) {\n"
        "                if (e.ssid_len != target_ssid_len || memcmp(e.ssid, in.ssid, target_ssid_len) != 0) continue;\n"
        "            }\n"
        "            if (excl_bssid && memcmp(e.bssid, excl_bssid, 6U) == 0 && (excl_ch == 0U || e.channel == excl_ch)) continue;\n"
        "            if (in.channel != 0 && e.channel != in.channel) continue;\n"
        "            if (in.band != 0 && e.band != in.band) continue;\n"
        "            uint64_t age = (now_ms >= g_wf.scan_seen_ms[i]) ? (now_ms - g_wf.scan_seen_ms[i]) : 0ULL;\n"
        "            if (best < 0) {\n"
        "                best = static_cast<int>(i); best_age = age;\n"
        "                continue;\n"
        "            }\n"
        "            const Tb375fcWifiScanEntry &b = g_wf.scan_list[best];\n"
        "            const bool e_fresh = (age <= 20000ULL);\n"
        "            const bool b_fresh = (best_age <= 20000ULL);\n"
        "            bool take = false;\n"
        "            if (e_fresh != b_fresh) {\n"
        "                take = e_fresh;\n"
        "            } else if (prefer_2g && e.band != b.band) {\n"
        "                take = (e.band == 1U);\n"
        "            } else if (static_cast<int>(e.rssi) >= static_cast<int>(b.rssi) + 6) {\n"
        "                take = true;\n"
        "            } else if (static_cast<int>(b.rssi) >= static_cast<int>(e.rssi) + 6) {\n"
        "                take = false;\n"
        "            } else if (age + 5000ULL < best_age) {\n"
        "                take = true;\n"
        "            }\n"
        "            if (take) { best = static_cast<int>(i); best_age = age; }\n"
        "        }\n"
        "        bool ok = (best >= 0);\n"
        "        if (ok) {\n"
        "            *found = g_wf.scan_list[best];\n"
        "            if (found_age_ms) *found_age_ms = best_age;\n"
        "        }\n"
        "        IOLockUnlock(g_wf.state_lock);\n"
        "        return ok;\n"
        "    };\n\n"
        "    Tb375fcWifiScanEntry ap = {};\n"
        "    uint64_t ap_age_ms = 0ULL;\n"
        "    bool have_ap = find_ap(&ap, &ap_age_ms, bssid_given, nullptr, 0U, false);\n"
        "    if (!have_ap && bssid_given && target_ssid_len > 0U) {\n"
        "        have_ap = find_ap(&ap, &ap_age_ms, false, nullptr, 0U, false);\n"
        "    }\n"
        "    if ((!have_ap || ap_age_ms > 20000ULL) && (in.flags & 1U) == 0U) {\n"
        "        Tb375fcWifiScanIn sin = { 0U, 55U };\n"
        "        Tb375fcWifiScanOut *sout = static_cast<Tb375fcWifiScanOut *>(IOMallocData(sizeof(Tb375fcWifiScanOut)));\n"
        "        if (sout) {\n"
        "            wifi_cmd_scan(sin, sout);\n"
        "            IOFreeData(sout, sizeof(Tb375fcWifiScanOut));\n"
        "        }\n"
        "        have_ap = find_ap(&ap, &ap_age_ms, bssid_given, nullptr, 0U, false);\n"
        "        if ((!have_ap || ap_age_ms > 15000ULL) && target_ssid_len > 0U) {\n"
        "            Tb375fcWifiScanEntry fresh_ap = {};\n"
        "            uint64_t fresh_age = ~0ULL;\n"
        "            if (find_ap(&fresh_ap, &fresh_age, false, nullptr, 0U, false) && (!have_ap || fresh_age + 5000ULL < ap_age_ms)) {\n"
        "                ap = fresh_ap; ap_age_ms = fresh_age; have_ap = true;\n"
        "            }\n"
        "        }\n"
        "    }",
        "Tb375fcWifiEngine freshness-aware find_ap + stale BSSID bypass",
    )
    we_txt = replace_exact(
        we_txt,
        "    memcpy(out->bssid, ap.bssid, 6U);\n"
        "    out->channel = ap.channel;\n"
        "    out->band = ap.band;\n"
        "    out->rssi = ap.rssi;\n"
        "    out->security = ap.security;\n"
        "\n"
        "    /* Step 3: Request Channel Privilege */\n"
        "    uint8_t tok = ++g_wf.ch_token;\n"
        "    if (tok == 0) tok = ++g_wf.ch_token;\n"
        "    uint32_t prev_grant = g_wf.evt_ch_grant_cnt;\n"
        "    wf_cmd_ch_priv(0U, tok, ap.channel, ap.band, 5000U);\n"
        "    bool granted = false;\n"
        "    for (int i = 0; i < 200; ++i) {\n"
        "        if (g_wf.evt_ch_grant_cnt != prev_grant) { granted = true; break; }\n"
        "        IOSleep(10);\n"
        "    }\n"
        "    if (!granted) {\n"
        "        out->rc = -5; out->failed_step = 5;\n"
        "        return out->rc;\n"
        "    }\n"
        "\n"
        "    /* Step 4: Create STA Record at state 1 */\n"
        "    bool use_qos = (ap.flags & 1U) != 0U;\n"
        "    bool use_ht  = (ap.flags & 2U) != 0U;\n"
        "    wf_cmd_update_sta_record(ap.bssid, 1U, 0U, ap.band, false, false);\n"
        "    IOSleep(20);\n"
        "\n"
        "    /* Step 5: 802.11 Open Authentication */\n"
        "    g_wf.state = WIFI_STATE_AUTH;\n"
        "    bool auth_ok = false;\n"
        "    for (int attempt = 0; attempt < 4 && !auth_ok; ++attempt) {\n"
        "        uint8_t auth[30];\n"
        "        wf_put_le16(auth + 0, 0x00B0U);\n"
        "        wf_put_le16(auth + 2, 0U);\n"
        "        memcpy(auth + 4, ap.bssid, 6U);\n"
        "        memcpy(auth + 10, WF_OWN_MAC, 6U);\n"
        "        memcpy(auth + 16, ap.bssid, 6U);\n"
        "        wf_put_le16(auth + 22, static_cast<uint16_t>((++g_wf.mgmt_seq) << 4));\n"
        "        wf_put_le16(auth + 24, 0U); /* Open System */\n"
        "        wf_put_le16(auth + 26, 1U); /* Seq 1 */\n"
        "        wf_put_le16(auth + 28, 0U); /* Status 0 */\n"
        "        uint32_t prev_a = g_wf.auth_rx_cnt;\n"
        "        wf_send_mgmt_frame(auth, sizeof(auth), WF_AP_WLAN_IDX, ap.band);\n"
        "        for (int i = 0; i < 40; ++i) {\n"
        "            if (g_wf.auth_rx_cnt != prev_a) {\n"
        "                out->status_code = g_wf.auth_rx_status;\n"
        "                if (g_wf.auth_rx_status == 0U) auth_ok = true;\n"
        "                break;\n"
        "            }\n"
        "            IOSleep(10);\n"
        "        }\n"
        "        if (g_wf.auth_rx_cnt != prev_a && g_wf.auth_rx_status != 0U) break;\n"
        "    }\n"
        "    if (!auth_ok) {\n"
        "        wf_cmd_ch_priv(1U, tok, ap.channel, ap.band, 0U);\n"
        "        wf_cmd_remove_sta_record();\n"
        "        g_wf.state = WIFI_STATE_READY;\n"
        "        out->rc = -6; out->failed_step = 6;\n"
        "        return out->rc;\n"
        "    }",
        "    uint8_t tok = 0;\n"
        "    bool use_qos = (ap.flags & 1U) != 0U;\n"
        "    bool use_ht  = (ap.flags & 2U) != 0U;\n"
        "    bool auth_ok = false;\n"
        "    for (int join_try = 0; join_try < 2 && !auth_ok; ++join_try) {\n"
        "        memcpy(g_wf.bssid, ap.bssid, 6U);\n"
        "        g_wf.channel = ap.channel;\n"
        "        g_wf.band = ap.band;\n"
        "        g_wf.rssi = ap.rssi;\n"
        "        g_wf.security = ap.security;\n"
        "        g_wf.group_cipher = ap.group_cipher ? ap.group_cipher : 4U;\n"
        "        g_wf.ap_flags = ap.flags;\n"
        "        g_wf.beacon_interval = ap.beacon_interval ? ap.beacon_interval : 100U;\n"
        "        g_wf.mgmt_tx_mode = 0U;\n"
        "        use_qos = (ap.flags & 1U) != 0U;\n"
        "        use_ht  = (ap.flags & 2U) != 0U;\n"
        "        memcpy(out->bssid, ap.bssid, 6U);\n"
        "        out->channel = ap.channel;\n"
        "        out->band = ap.band;\n"
        "        out->rssi = ap.rssi;\n"
        "        out->security = ap.security;\n"
        "        kprintf(\"[tb375fc-wifi] JOIN TRY#%d ssid=\\\"%s\\\" bssid=%02x:%02x:%02x:%02x:%02x:%02x ch=%u(%uG) sec=%u age=%llums bssid_given=%u\\n\",\n"
        "                join_try, g_wf.ssid, ap.bssid[0], ap.bssid[1], ap.bssid[2], ap.bssid[3], ap.bssid[4], ap.bssid[5],\n"
        "                ap.channel, (ap.band == 2U) ? 5U : 2U, ap.security,\n"
        "                (unsigned long long)ap_age_ms, bssid_given ? 1U : 0U);\n\n"
        "        /* Step 3: Request Channel Privilege */\n"
        "        tok = ++g_wf.ch_token;\n"
        "        if (tok == 0) tok = ++g_wf.ch_token;\n"
        "        uint32_t prev_grant = g_wf.evt_ch_grant_cnt;\n"
        "        wf_cmd_ch_priv(0U, tok, ap.channel, ap.band, 5000U);\n"
        "        bool granted = false;\n"
        "        for (int i = 0; i < 200; ++i) {\n"
        "            if (g_wf.evt_ch_grant_cnt != prev_grant) { granted = true; break; }\n"
        "            IOSleep(10);\n"
        "        }\n"
        "        if (!granted) {\n"
        "            out->rc = -5; out->failed_step = 5;\n"
        "            return out->rc;\n"
        "        }\n\n"
        "        /* Step 4: Create STA Record at state 1 */\n"
        "        wf_cmd_update_sta_record(ap.bssid, 1U, 0U, ap.band, false, false);\n"
        "        IOSleep(20);\n\n"
        "        /* Step 5: 802.11 Open Authentication (try FR1+SPE1, then FR0+SPE1, then FR1+SPE0) */\n"
        "        g_wf.state = WIFI_STATE_AUTH;\n"
        "        for (int attempt = 0; attempt < 4 && !auth_ok; ++attempt) {\n"
        "            uint8_t tx_mode = (attempt <= 1) ? 0U : ((attempt == 2) ? 1U : 2U);\n"
        "            uint8_t auth[30];\n"
        "            wf_put_le16(auth + 0, 0x00B0U);\n"
        "            wf_put_le16(auth + 2, 0U);\n"
        "            memcpy(auth + 4, ap.bssid, 6U);\n"
        "            memcpy(auth + 10, WF_OWN_MAC, 6U);\n"
        "            memcpy(auth + 16, ap.bssid, 6U);\n"
        "            wf_put_le16(auth + 22, static_cast<uint16_t>((++g_wf.mgmt_seq) << 4));\n"
        "            wf_put_le16(auth + 24, 0U); /* Open System */\n"
        "            wf_put_le16(auth + 26, 1U); /* Seq 1 */\n"
        "            wf_put_le16(auth + 28, 0U); /* Status 0 */\n"
        "            uint32_t prev_a = g_wf.auth_rx_cnt;\n"
        "            wf_send_mgmt_frame_mode(auth, sizeof(auth), WF_AP_WLAN_IDX, ap.band, tx_mode);\n"
        "            for (int i = 0; i < 40; ++i) {\n"
        "                if (g_wf.auth_rx_cnt != prev_a) {\n"
        "                    out->status_code = g_wf.auth_rx_status;\n"
        "                    if (g_wf.auth_rx_status == 0U) {\n"
        "                        g_wf.mgmt_tx_mode = tx_mode;\n"
        "                        auth_ok = true;\n"
        "                    }\n"
        "                    break;\n"
        "                }\n"
        "                IOSleep(10);\n"
        "            }\n"
        "            if (g_wf.auth_rx_cnt != prev_a && g_wf.auth_rx_status != 0U) break;\n"
        "        }\n"
        "        if (!auth_ok) {\n"
        "            wf_cmd_ch_priv(1U, tok, ap.channel, ap.band, 0U);\n"
        "            wf_cmd_remove_sta_record();\n"
        "            g_wf.state = WIFI_STATE_READY;\n"
        "            if (join_try == 0 && target_ssid_len > 0U && (in.flags & 1U) == 0U) {\n"
        "                kprintf(\"[tb375fc-wifi] Auth timeout on ch=%u(%uG) -> rescanning & retrying SSID without stale BSSID\\n\",\n"
        "                        ap.channel, (ap.band == 2U) ? 5U : 2U);\n"
        "                Tb375fcWifiScanIn sin = { 0U, 50U };\n"
        "                Tb375fcWifiScanOut *sout = static_cast<Tb375fcWifiScanOut *>(IOMallocData(sizeof(Tb375fcWifiScanOut)));\n"
        "                if (sout) {\n"
        "                    wifi_cmd_scan(sin, sout);\n"
        "                    IOFreeData(sout, sizeof(Tb375fcWifiScanOut));\n"
        "                }\n"
        "                Tb375fcWifiScanEntry alt_ap = {};\n"
        "                uint64_t alt_age = ~0ULL;\n"
        "                bssid_given = false;\n"
        "                if (find_ap(&alt_ap, &alt_age, false, ap.bssid, ap.channel, ap.band == 2U)) {\n"
        "                    ap = alt_ap; ap_age_ms = alt_age;\n"
        "                    continue;\n"
        "                }\n"
        "            }\n"
        "            out->rc = -6; out->failed_step = 6;\n"
        "            return out->rc;\n"
        "        }\n"
        "    }",
        "Tb375fcWifiEngine Auth TX mode fallback + stale-BSSID rescan retry",
    )
    (src_dir / "Tb375fcWifiEngine.h").write_text(we_txt)

    cs_txt = replace_exact(
        cs_orig,
        "extern \"C\" int tb375fc_wifi_bss_count(void) {\n"
        "    if (!g_wf.state_lock) return 0;\n"
        "    IOLockLock(g_wf.state_lock);\n"
        "    int n = static_cast<int>(g_wf.scan_count);\n"
        "    IOLockUnlock(g_wf.state_lock);\n"
        "    return n;\n"
        "}",
        "extern \"C\" int tb375fc_wifi_bss_count(void) {\n"
        "    if (!g_wf.state_lock) return 0;\n"
        "    IOLockLock(g_wf.state_lock);\n"
        "    int n = static_cast<int>(g_wf.scan_count);\n"
        "    IOLockUnlock(g_wf.state_lock);\n"
        "    return n;\n"
        "}\n\n"
        "extern \"C\" void tb375fc_wifi_clear_scan_cache(void) {\n"
        "    wifi_clear_scan_cache();\n"
        "}",
        "Tb375fcConnSys export tb375fc_wifi_clear_scan_cache",
    )
    (src_dir / "Tb375fcConnSys.cpp").write_text(cs_txt)

    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    flags = ["-I", str(src_dir), "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations", "-Wno-sign-conversion", "-Wno-error"]
    cs_o = compile_from_rec(s4, cpp_rec, src_dir / "Tb375fcConnSys.cpp", wdir / "Tb375fcConnSys.o", extra_flags=flags)
    wn_o = compile_from_rec(s4, cpp_rec, nm_kdrv / "Tb375fcWifiNet.cpp", wdir / "Tb375fcWifiNet.o", extra_flags=flags)
    gl_o = compile_from_rec(s4, cpp_rec, src_dir / "Tb375fcWifiProbeGlue.cpp", wdir / "Tb375fcWifiProbeGlue.o", extra_flags=flags)
    cs_late, _ = s4.make_late_object(cs_o, "Tb375fcConnSys.cpp")
    wn_late, _ = s4.make_late_object(wn_o, "Tb375fcWifiNet.cpp")
    arc = wdir / "libTb375fcWifi.boe.a"
    s4.make_archive(arc, [cs_late, wn_late, gl_o])
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[10/12] Built {arc.name} ({arc.stat().st_size:,} B, aligned io_copy_to + v20as Wi-Fi fixes)", flush=True)
    return arc


def build_backlight_archive(s4, device: Path, tmp: Path, objdump_bin: str) -> Path:
    bdir = tmp / "backlight"
    bdir.mkdir(parents=True, exist_ok=True)
    bl_src = device / "nativemali/drivers/ipados27-nativemali/kdriver/Tb375fcBacklight.cpp"
    bl_txt = bl_src.read_text()
    # Hard safety gate: MT6897 disp_pwm0 + 0x08 (0x14008008) must remain guarded behind gCon1Off == 0x14u
    for m in re.finditer(r"pwmWr\s*\(\s*0x0?8u?\s*,", bl_txt):
        ctx = bl_txt[max(0, m.start() - 160) : m.start()]
        if "gCon1Off == 0x14u" not in ctx:
            raise RuntimeError(f"SAFETY VIOLATION: unguarded pwmWr(0x08u) in Tb375fcBacklight.cpp:\n{ctx}")
    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    bl_m7 = device / "nativemali/drivers/ipados27-nativemali/mt6897-drivers/backlight-m7"
    flags = ["-I", str(bl_m7), "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations", "-Wno-error"]
    bl_o = compile_from_rec(s4, cpp_rec, bl_src, bdir / "Tb375fcBacklight.o", extra_flags=flags)
    gl_o = compile_from_rec(s4, cpp_rec, bl_m7 / "Tb375fcBacklightProbe.cpp", bdir / "Tb375fcBacklightProbe.o", extra_flags=flags)
    bl_late, _ = s4.make_late_object(bl_o, "Tb375fcBacklight.cpp")
    arc = bdir / "libTb375fcBacklight.boe.a"
    s4.make_archive(arc, [bl_late, gl_o])
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[11/12] Built {arc.name} ({arc.stat().st_size:,} B, PWM +0x08 guard verified)", flush=True)
    return arc


def build_audio_archive(s4, device: Path, tmp: Path, objdump_bin: str) -> Path:
    adir = tmp / "audio"
    adir.mkdir(parents=True, exist_ok=True)
    aud_m9 = device / "nativemali/drivers/ipados27-nativemali/mt6897-drivers/audio-m9"
    aud_iso = device / "nativemali/drivers/ipados27-nativemali/kdriver/audio-iso/Tb375fcAudio.cpp"
    cpp_rec = s4.load_compile_record("iokit/DEVELOPMENT/IOPlatformExpert.cpo.json")
    flags = ["-I", str(aud_m9), "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-deprecated-declarations", "-Wno-sign-conversion", "-Wno-error"]
    svc_o = compile_from_rec(s4, cpp_rec, aud_m9 / "ShengAudioService.cpp", adir / "ShengAudioService.o", extra_flags=flags)
    aud_o = compile_from_rec(s4, cpp_rec, aud_iso, adir / "Tb375fcAudio.o", extra_flags=flags)
    gl_o = compile_from_rec(s4, cpp_rec, aud_m9 / "Tb375fcAudioProbeGlue.cpp", adir / "Tb375fcAudioProbeGlue.o", extra_flags=flags)
    svc_late, _ = s4.make_late_object(svc_o, "ShengAudioService.cpp")
    arc = adir / "libTb375fcAudio.boe.a"
    s4.make_archive(arc, [svc_late, aud_o, gl_o])
    assert_zero_mod_init(objdump_bin, arc)
    print(f"[12/12] Built {arc.name} ({arc.stat().st_size:,} B)", flush=True)
    return arc


def build_xnu_overrides(
    s4, xnu_work: Path, tmp: Path, os_uuid: str, sysos_uuid: str, data_uuid: str, objdump_bin: str
) -> dict[str, Path]:
    xdir = tmp / "xnu-overrides"
    xdir.mkdir(parents=True, exist_ok=True)
    objs: dict[str, Path] = {}

    def save_and_compile(rel_src: str, rel_rec: str, txt: str, extra_flags=(), drop_prefixes=()) -> Path:
        dst = xdir / rel_src
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(txt)
        out_name = Path(rel_rec).name.removesuffix(".json")
        out_p = xdir / "objs" / out_name
        rec = s4.load_compile_record(rel_rec)
        # Preserve sibling quoted #include "..." lookup (e.g. locore.s -> "dwarf_unwind.h")
        # without intercepting angle-bracket <...> includes from EXPORT_HDRS / osfmk / bsd.
        sibling_inc = ("-iquote", str((xnu_work / rel_src).parent))
        compile_from_rec(s4, rec, dst, out_p, extra_flags=(*extra_flags, *sibling_inc), drop_prefixes=drop_prefixes)
        objs[out_name] = out_p
        return out_p

    # 1. start.s (MT6897 Aff1:Aff0 extraction + 0x1C000000 memory clamp if present)
    start_txt = (xnu_work / "osfmk/arm64/start.s").read_text()
    if "and\t\tx0, x15, #0xFF" in start_txt or "and\t\tx0, x15, #0xff" in start_txt:
        start_txt = start_txt.replace("and\t\tx0, x15, #0xFF", "and\t\tx0, x15, #0xFFFF")
        start_txt = start_txt.replace("and\t\tx0, x15, #0xff", "and\t\tx0, x15, #0xffff")
        save_and_compile("osfmk/arm64/start.s", "osfmk/DEVELOPMENT/start.o.json", start_txt)
        print("      [xnu] patched start.s MPIDR Aff1:Aff0", flush=True)

    # 2. machine_routines_apple.c (ml_default_jop_pid -> 1 under HAS_NATIVE_PAC)
    mra_txt = (xnu_work / "osfmk/arm/machine_routines_apple.c").read_text()
    mra_txt = replace_exact(
        mra_txt,
        "uint64_t\nml_default_jop_pid(void)\n{\n#if HAS_PARAVIRTUALIZED_PAC\n"
        "\tvmapple_pac_get_default_keys();\n\treturn vmapple_default_jop_pid;\n#else\n"
        "\treturn 0;\n#endif /* HAS_PARAVIRTUALIZED_PAC */\n}",
        "uint64_t\nml_default_jop_pid(void)\n{\n#if HAS_PARAVIRTUALIZED_PAC\n"
        "\tvmapple_pac_get_default_keys();\n\treturn vmapple_default_jop_pid;\n"
        "#elif HAS_NATIVE_PAC\n\treturn 1;\n#else\n\treturn 0;\n#endif /* HAS_PARAVIRTUALIZED_PAC */\n}",
        "machine_routines_apple.c ml_default_jop_pid=1",
    )
    save_and_compile("osfmk/arm/machine_routines_apple.c", "osfmk/DEVELOPMENT/machine_routines_apple.o.json", mra_txt)

    # 3. locore.s (EL0 arm64 PAC key toggle)
    loc_txt = (xnu_work / "osfmk/arm64/locore.s").read_text()
    loc_txt, c1 = replace_if_present(
        loc_txt,
        ".macro EL0_64_VECTOR guest_label\n\tstp\t\tx0, x1, [sp, #-16]!\t\t\t\t\t// Save x0 and x1 to the exception stack\n",
        ".macro EL0_64_VECTOR guest_label\n\tstp\t\tx0, x1, [sp, #-16]!\t\t\t\t\t// Save x0 and x1 to the exception stack\n"
        "#if HAS_NATIVE_PAC\n\tmrs\t\tx0, SCTLR_EL1\n\ttbnz\tx0, #SCTLR_PACIA_ENABLED_SHIFT, Lel0_jop_keys_on_\\@\n"
        "\tMOV64\tx1, SCTLR_PAC_KEYS_ENABLED\n\torr\t\tx0, x0, x1\n\tmsr\t\tSCTLR_EL1, x0\n\tisb\t\tsy\n"
        "Lel0_jop_keys_on_\\@:\n#endif /* HAS_NATIVE_PAC */\n",
        "locore.s EL0_64_VECTOR PAC keys on",
    )
    loc_txt, c2 = replace_if_present(
        loc_txt,
        "\tstrb\twzr, [x1, CPU_SYNC_ON_CSWITCH]\n\n\n#if ERET_NEEDS_ISB\n",
        "\tstrb\twzr, [x1, CPU_SYNC_ON_CSWITCH]\n\n#if HAS_NATIVE_PAC\n"
        "\tmrs\t\tx2, SPSR_EL1\n\ttst\t\tw2, PSR64_MODE_EL_MASK\n\tb.ne\tLskip_user_jop_keys_off\n"
        "\tmrs\t\tx2, TPIDR_EL1\n\tldr\t\tw2, [x2, TH_ARM_MACHINE_FLAGS]\n"
        "\ttbz\t\tw2, #ARM_MACHINE_THREAD_DISABLE_USER_JOP_SHIFT, Lskip_user_jop_keys_off\n"
        "\tmrs\t\tx2, SCTLR_EL1\n\tMOV64\tx3, SCTLR_PAC_KEYS_ENABLED\n\tbic\t\tx2, x2, x3\n"
        "\tmsr\t\tSCTLR_EL1, x2\n#if ERET_NEEDS_ISB\n\torr\t\tx5, x5, #(1 << BIT_ISB_PENDING)\n"
        "#endif /* ERET_NEEDS_ISB */\nLskip_user_jop_keys_off:\n#endif /* HAS_NATIVE_PAC */\n\n#if ERET_NEEDS_ISB\n",
        "locore.s return to EL0 arm64 PAC keys off",
    )
    if c1 or c2:
        save_and_compile("osfmk/arm64/locore.s", "osfmk/DEVELOPMENT/locore.o.json", loc_txt)

    # 4. machine_routines_asm.s (ISB after AT S1E1W before MRS PAR_EL1)
    mra_s = (xnu_work / "osfmk/arm64/machine_routines_asm.s").read_text()
    mra_s, c_s = replace_if_present(
        mra_s,
        "\tat\t\ts1e1w, x0\t\t\t\t\t\t\t\t\t// Translation Stage 1 EL1\n\tmrs\t\tx1, PAR_EL1\t\t\t\t\t\t\t\t\t// Read result\n",
        "\tat\t\ts1e1w, x0\t\t\t\t\t\t\t\t\t// Translation Stage 1 EL1\n"
        "\tisb\t\tsy\t\t\t\t\t\t\t\t\t\t\t// Context sync before PAR_EL1\n"
        "\tmrs\t\tx1, PAR_EL1\t\t\t\t\t\t\t\t\t// Read result\n",
        "machine_routines_asm.s ISB",
    )
    if c_s:
        save_and_compile("osfmk/arm64/machine_routines_asm.s", "osfmk/DEVELOPMENT/machine_routines_asm.o.json", mra_s)

    # 5. vm_kern.c (kmem_io 1G -> 512M)
    vmk_txt = (xnu_work / "osfmk/vm/vm_kern.c").read_text()
    vmk_txt = replace_exact(
        vmk_txt,
        '.kc_name  = "kmem_io",\n\t\t.kc_range = kmem_range(KMEM_RANGE_ID_IO),\n\t\t.kc_size  = (1u << 30),',
        '.kc_name  = "kmem_io",\n\t\t.kc_range = kmem_range(KMEM_RANGE_ID_IO),\n\t\t.kc_size  = (512u << 20),',
        "vm_kern.c kmem_io 512M",
    )
    save_and_compile("osfmk/vm/vm_kern.c", "osfmk/DEVELOPMENT/vm_kern.o.json", vmk_txt)

    # 6. IOUserClient.cpp (NativeSandboxGrantAll + allow Mali/Vdec/Audio user clients)
    iouc_txt = (xnu_work / "iokit/Kernel/IOUserClient.cpp").read_text()
    iouc_txt = replace_exact(
        iouc_txt,
        "native_sandbox_grant(IOService * service)\n{",
        "native_sandbox_grant(IOService * service)\n{\n"
        '\tif (service->getProperty("NativeSandboxGrantAll") == kOSBooleanTrue) {\n\t\treturn true;\n\t}',
        "IOUserClient.cpp NativeSandboxGrantAll",
    )
    iouc_txt = replace_exact(
        iouc_txt,
        'return client && 0 == strcmp(client->getMetaClass()->getClassName(), "AGXDeviceUserClient");',
        "if (!client) return false;\n"
        "\tconst char *cn = client->getMetaClass()->getClassName();\n"
        '\treturn !strcmp(cn, "AGXDeviceUserClient") || !strcmp(cn, "Tb375fcMaliUserClient") ||\n'
        '\t       !strcmp(cn, "Tb375fcVdecUserClient") || !strcmp(cn, "ShengAudioUserClient");',
        "IOUserClient.cpp native_adreno_connect_granted",
    )
    save_and_compile("iokit/Kernel/IOUserClient.cpp", "iokit/DEVELOPMENT/IOUserClient.cpo.json", iouc_txt)

    # 7. ipc_kobject.c (GPU/VDEC MIG allow incl. WebKit.GPU mach_vm_protect 4806/idx=310)
    ipck_txt = (xnu_work / "osfmk/kern/ipc_kobject.c").read_text()
    ipck_txt = replace_exact(
        ipck_txt,
        "\tif (filter_mask != NULL &&\n"
        "\t    (idx == KOBJ_IDX_NOT_SET || !bitstr_test(filter_mask, idx)) &&\n"
        "\t    mac_task_kobj_msg_evaluate != NULL &&\n"
        "\t    !native_kobj_map_grant(port, request_msgh_id)) {\n"
        "\t\t/* No index registered by Sandbox, or not in filter mask: evaluate policy. */\n"
        "\t\tkern_return_t kr = mac_task_kobj_msg_evaluate(curproc,\n"
        "\t\t    request_msgh_id, idx);\n"
        "\t\tif (kr != KERN_SUCCESS) {\n"
        "\t\t\tipc_kobject_set_reply_error_status(reply, kr);\n"
        "\t\t\tgoto skip_kobjcall;\n"
        "\t\t}\n"
        "\t}",
        "\tif (filter_mask != NULL &&\n"
        "\t    (idx == KOBJ_IDX_NOT_SET || !bitstr_test(filter_mask, idx)) &&\n"
        "\t    mac_task_kobj_msg_evaluate != NULL &&\n"
        "\t    !native_kobj_map_grant(port, request_msgh_id)) {\n"
        "\t\tbool m5_gpu_mig_allow =\n"
        "\t\t    (request_msgh_id >= 2800 && request_msgh_id <= 2890) ||\n"
        "\t\t    request_msgh_id == 3612 || request_msgh_id == 4808 || request_msgh_id == 3809 ||\n"
        "\t\t    request_msgh_id == 4815 || request_msgh_id == 4816 ||\n"
        "\t\t    idx == 115 || idx == 254 || idx == 312 || idx == 319 ||\n"
        "\t\t    ((request_msgh_id == 4806 || idx == 310) && curproc != NULL &&\n"
        '\t\t     strnstr(proc_name_address(curproc), "WebKit", 16) != NULL);\n'
        "\t\tif (!m5_gpu_mig_allow) {\n"
        "\t\t\tkern_return_t kr = mac_task_kobj_msg_evaluate(curproc, request_msgh_id, idx);\n"
        "\t\t\tif (kr != KERN_SUCCESS) {\n"
        "\t\t\t\tipc_kobject_set_reply_error_status(reply, kr);\n"
        "\t\t\t\tgoto skip_kobjcall;\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}",
        "ipc_kobject.c GPU/VDEC MIG allow",
    )
    save_and_compile("osfmk/kern/ipc_kobject.c", "osfmk/DEVELOPMENT/ipc_kobject.o.json", ipck_txt)

    # 8. IOPMrootDomain.cpp (safe display-off standby; no CDC references)
    iopm_txt = (xnu_work / "iokit/Kernel/IOPMrootDomain.cpp").read_text()
    iopm_txt = replace_exact(
        iopm_txt,
        "static uint32_t         gSleepDisabledFlag = 0;\nstatic uint32_t         gSwdPanic = 1;",
        "static uint32_t         gSleepDisabledFlag = 1;\nstatic uint32_t         gSwdPanic = 0;",
        "IOPMrootDomain defaults",
    )
    iopm_txt = replace_exact(
        iopm_txt,
        '\tif (PE_get_default("sleep-disabled", &gSleepDisabledFlag, sizeof(gSleepDisabledFlag))) {\n'
        '\t\t\t\tDLOG("Setting gSleepDisabledFlag to %u from device tree\\n", gSleepDisabledFlag);\n'
        "\t\t\t\tif (test_sleep_in_vm && gSleepDisabledFlag) {\n"
        '\t\t\t\t\tDLOG("Clearing gSleepDisabledFlag due to test_sleep_in_vm boot-arg\\n");\n'
        "\t\t\t\t\tgSleepDisabledFlag = 0;\n\t\t\t\t}\n\t\t\t}",
        "\tuint32_t allowSysSleep = 0;\n"
        '\t\t\tPE_parse_boot_argn("tb_allow_sys_sleep", &allowSysSleep, sizeof(allowSysSleep));\n'
        "\t\t\tgSleepDisabledFlag = allowSysSleep ? 0 : 1;",
        "IOPMrootDomain keep sleep disabled",
    )
    iopm_txt = replace_exact(
        iopm_txt,
        "\treturn super::changePowerStateWithOverrideTo(ordinal, tag);\n}\n\n"
        "IOReturn\nIOPMrootDomain::changePowerStateWithTagTo(\n"
        "\tIOPMPowerStateIndex ordinal, IOPMRequestTag reason )\n{\n"
        "\tuint32_t tag = nextRequestTag(reason);\n"
        '\tDLOG("%s(%s, %x)\\n", __FUNCTION__, getPowerStateString((uint32_t) ordinal), tag);\n\n'
        "\tif ((ordinal != ON_STATE) && (ordinal != AOT_STATE) && (ordinal != SLEEP_STATE)) {\n"
        "\t\treturn kIOReturnUnsupported;\n\t}\n\n"
        "\treturn super::changePowerStateWithTagTo(ordinal, tag);\n}\n\n"
        "IOReturn\nIOPMrootDomain::changePowerStateWithTagToPriv(\n"
        "\tIOPMPowerStateIndex ordinal, IOPMRequestTag reason )\n{\n"
        "\tuint32_t tag = nextRequestTag(reason);\n"
        '\tDLOG("%s(%s, %x)\\n", __FUNCTION__, getPowerStateString((uint32_t) ordinal), tag);\n\n'
        "\tif ((ordinal != ON_STATE) && (ordinal != AOT_STATE) && (ordinal != SLEEP_STATE)) {\n"
        "\t\treturn kIOReturnUnsupported;\n\t}\n\n"
        "\treturn super::changePowerStateWithTagToPriv(ordinal, tag);\n}",
        "\tif (gSleepDisabledFlag && ordinal == SLEEP_STATE) return kIOReturnNotPermitted;\n"
        "\treturn super::changePowerStateWithOverrideTo(ordinal, tag);\n}\n\n"
        "IOReturn\nIOPMrootDomain::changePowerStateWithTagTo(\n"
        "\tIOPMPowerStateIndex ordinal, IOPMRequestTag reason )\n{\n"
        "\tuint32_t tag = nextRequestTag(reason);\n"
        '\tDLOG("%s(%s, %x)\\n", __FUNCTION__, getPowerStateString((uint32_t) ordinal), tag);\n\n'
        "\tif ((ordinal != ON_STATE) && (ordinal != AOT_STATE) && (ordinal != SLEEP_STATE)) {\n"
        "\t\treturn kIOReturnUnsupported;\n\t}\n"
        "\tif (gSleepDisabledFlag && ordinal == SLEEP_STATE) return kIOReturnNotPermitted;\n"
        "\treturn super::changePowerStateWithTagTo(ordinal, tag);\n}\n\n"
        "IOReturn\nIOPMrootDomain::changePowerStateWithTagToPriv(\n"
        "\tIOPMPowerStateIndex ordinal, IOPMRequestTag reason )\n{\n"
        "\tuint32_t tag = nextRequestTag(reason);\n"
        '\tDLOG("%s(%s, %x)\\n", __FUNCTION__, getPowerStateString((uint32_t) ordinal), tag);\n\n'
        "\tif ((ordinal != ON_STATE) && (ordinal != AOT_STATE) && (ordinal != SLEEP_STATE)) {\n"
        "\t\treturn kIOReturnUnsupported;\n\t}\n"
        "\tif (gSleepDisabledFlag && ordinal == SLEEP_STATE) return kIOReturnNotPermitted;\n"
        "\treturn super::changePowerStateWithTagToPriv(ordinal, tag);\n}",
        "IOPMrootDomain seal SLEEP_STATE",
    )
    iopm_txt = replace_exact(
        iopm_txt,
        "\t\tgetPlatform()->sleepKernel();",
        '\t\tif (gSleepDisabledFlag) { kprintf("[TB375FC-PM] blocked sleepKernel()\\n"); } else { getPlatform()->sleepKernel(); }',
        "IOPMrootDomain guard sleepKernel",
    )
    save_and_compile("iokit/Kernel/IOPMrootDomain.cpp", "iokit/DEVELOPMENT/IOPMrootDomain.cpo.json", iopm_txt)

    # 9. IOPlatformExpert.cpp (block sleepKernel with IOLog; NO tb375fc_cdc_flush_now)
    iope_txt = (xnu_work / "iokit/Kernel/IOPlatformExpert.cpp").read_text()
    iope_txt = replace_exact(
        iope_txt,
        "void\nIOPlatformExpert::sleepKernel(void)\n{\n#if 0\n"
        "\tlong cnt;\n\tboolean_t intState;\n\n\tintState = ml_set_interrupts_enabled(false);\n\n"
        "\tfor (cnt = 0; cnt < 10000; cnt++) {\n\t\tIODelay(1000);\n\t}\n\n"
        "\tml_set_interrupts_enabled(intState);\n#else\n"
        "//  PE_initialize_console(0, kPEDisableScreen);\n\n\tIOCPUSleepKernel();\n\n"
        "//  PE_initialize_console(0, kPEEnableScreen);\n#endif\n}\n",
        'void\nIOPlatformExpert::sleepKernel(void)\n{\n'
        '\tIOLog("[SLEEP-AUDIT] IOPlatformExpert::sleepKernel() BLOCKED on TB375FC\\n");\n'
        "\treturn;\n}\n",
        "IOPlatformExpert block sleepKernel",
    )
    save_and_compile("iokit/Kernel/IOPlatformExpert.cpp", "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json", iope_txt)

    # 10. sched_prim.c + sched_rt.c (v20ar 3-tier E/Big/Prime placement steering)
    sp_txt = (xnu_work / "osfmk/kern/sched_prim.c").read_text()
    sp_txt = replace_exact(
        sp_txt,
        "\t\t\tcase PROCESSOR_IDLE:\n"
        "\t\t\t\t/*\n"
        "\t\t\t\t * Hint is for an idle processor. Assume it is no worse than any other\n"
        "\t\t\t\t * idle processor. The platform layer had an opportunity to provide\n"
        "\t\t\t\t * the \"least cost idle\" processor above.\n"
        "\t\t\t\t */\n"
        "\t\t\t\tif ((thread->sched_pri < BASEPRI_RTQUEUES) || processor_is_fast_track_candidate_for_realtime_thread(pset, processor)) {\n"
        "\t\t\t\t\tuint64_t idle_map = (pset->cpu_state_map[PROCESSOR_IDLE] & pset->recommended_bitmask);\n"
        "\t\t\t\t\tuint64_t non_avoided_idle_map = idle_map & ~pset->perfcontrol_cpu_migration_bitmask;\n"
        "\t\t\t\t\t/*\n"
        "\t\t\t\t\t * If the rotation bitmask to force a migration is set for this core and there's an idle core that\n"
        "\t\t\t\t\t * that needn't be avoided, don't continue running on the same core.\n"
        "\t\t\t\t\t */\n"
        "\t\t\t\t\tif (!(bit_test(processor->processor_set->perfcontrol_cpu_migration_bitmask, processor->cpu_id) && non_avoided_idle_map != 0)) {\n"
        "\t\t\t\t\t\treturn processor;\n\t\t\t\t\t}\n\t\t\t\t}\n"
        "\t\t\t\tprocessor = PROCESSOR_NULL;\n\t\t\t\tbreak;\n"
        "\t\t\tcase PROCESSOR_RUNNING:\n"
        "\t\t\tcase PROCESSOR_DISPATCHING:\n"
        "\t\t\t\t/*\n"
        "\t\t\t\t * Hint is for an active CPU. This fast-path allows\n"
        "\t\t\t\t * realtime threads to preempt non-realtime threads\n"
        "\t\t\t\t * to regain their previous executing processor.\n"
        "\t\t\t\t */\n"
        "\t\t\t\tif (thread->sched_pri >= BASEPRI_RTQUEUES) {\n"
        "\t\t\t\t\tif (processor_is_fast_track_candidate_for_realtime_thread(pset, processor)) {\n"
        "\t\t\t\t\t\treturn processor;\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t\tprocessor = PROCESSOR_NULL;\n"
        "\t\t\t\t}\n"
        "\n"
        "\t\t\t\t/* Otherwise, use hint as part of search below */\n"
        "\t\t\t\tbreak;",
        "\t\t\tcase PROCESSOR_IDLE:\n"
        "\t\t\t\tif ((thread->sched_pri < BASEPRI_RTQUEUES) || processor_is_fast_track_candidate_for_realtime_thread(pset, processor)) {\n"
        "\t\t\t\t\tuint64_t idle_map = (pset->cpu_state_map[PROCESSOR_IDLE] & pset->recommended_bitmask);\n"
        "\t\t\t\t\tuint64_t non_avoided_idle_map = idle_map & ~pset->perfcontrol_cpu_migration_bitmask;\n"
        "\t\t\t\t\tbool tb_want_p = (thread->sched_pri >= BASEPRI_USER_INITIATED) || (thread->base_pri >= BASEPRI_USER_INITIATED);\n"
        "\t\t\t\t\tbool tb_hint_mismatch = (tb_want_p && processor->cpu_id < 4 && (idle_map & 0xF0ULL) != 0ULL) ||\n"
        "\t\t\t\t\t                        (!tb_want_p && processor->cpu_id >= 4 && (idle_map & 0x0FULL) != 0ULL);\n"
        "\t\t\t\t\tif (!tb_hint_mismatch && !(bit_test(processor->processor_set->perfcontrol_cpu_migration_bitmask, processor->cpu_id) && non_avoided_idle_map != 0)) {\n"
        "\t\t\t\t\t\treturn processor;\n\t\t\t\t\t}\n\t\t\t\t}\n"
        "\t\t\t\tprocessor = PROCESSOR_NULL;\n\t\t\t\tbreak;\n"
        "\t\t\tcase PROCESSOR_RUNNING:\n"
        "\t\t\tcase PROCESSOR_DISPATCHING:\n"
        "\t\t\t\t/*\n"
        "\t\t\t\t * Hint is for an active CPU. This fast-path allows\n"
        "\t\t\t\t * realtime threads to preempt non-realtime threads\n"
        "\t\t\t\t * to regain their previous executing processor.\n"
        "\t\t\t\t */\n"
        "\t\t\t\tif (thread->sched_pri >= BASEPRI_RTQUEUES) {\n"
        "\t\t\t\t\tif (processor_is_fast_track_candidate_for_realtime_thread(pset, processor)) {\n"
        "\t\t\t\t\t\treturn processor;\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t\tprocessor = PROCESSOR_NULL;\n"
        "\t\t\t\t}\n"
        "\n"
        "\t\t\t\tif (processor != PROCESSOR_NULL && processor->cpu_id < 4 &&\n"
        "\t\t\t\t    (thread->sched_pri >= BASEPRI_USER_INITIATED || thread->base_pri >= BASEPRI_USER_INITIATED)) {\n"
        "\t\t\t\t\tprocessor = PROCESSOR_NULL;\n"
        "\t\t\t\t}\n"
        "\t\t\t\t/* Otherwise, use hint as part of search below */\n"
        "\t\t\t\tbreak;",
        "sched_prim.c idle + active E-core hint",
    )
    sp_txt = replace_exact(
        sp_txt,
        "\t\t/*\n\t\t * Fall back to any remaining idle cores if none of the preferred ones and non-avoided ones are available.\n\t\t */\n"
        "\t\tcpuid = lsb_first(idle_map);\n\t\tif (cpuid >= 0) {\n\t\t\tprocessor = processor_array[cpuid];\n\t\t\treturn processor;\n\t\t}",
        "\t\tif (idle_map != 0ULL) {\n"
        "\t\t\tbool tb_want_p     = (thread->sched_pri > BASEPRI_UTILITY)    || (thread->base_pri > BASEPRI_UTILITY);\n"
        "\t\t\tbool tb_want_prime = (thread->sched_pri >= BASEPRI_FOREGROUND) || (thread->base_pri >= BASEPRI_FOREGROUND);\n"
        "\t\t\tuint64_t p_idle    = idle_map & 0xF0ULL;\n"
        "\t\t\tuint64_t big_idle  = idle_map & 0x70ULL;\n"
        "\t\t\tuint64_t e_idle    = idle_map & 0x0FULL;\n"
        "\t\t\tif (tb_want_prime && p_idle != 0ULL) cpuid = 63 - __builtin_clzll(p_idle);\n"
        "\t\t\telse if (tb_want_p && big_idle != 0ULL) cpuid = 63 - __builtin_clzll(big_idle);\n"
        "\t\t\telse if (tb_want_p && p_idle != 0ULL) cpuid = 63 - __builtin_clzll(p_idle);\n"
        "\t\t\telse if (!tb_want_p && e_idle != 0ULL) cpuid = lsb_first(e_idle);\n"
        "\t\t\telse if (!tb_want_p && big_idle != 0ULL) cpuid = lsb_first(big_idle);\n"
        "\t\t\telse if (p_idle != 0ULL) cpuid = 63 - __builtin_clzll(p_idle);\n"
        "\t\t\telse cpuid = lsb_first(idle_map);\n"
        "\t\t\tif (cpuid >= 0) { processor = processor_array[cpuid]; return processor; }\n"
        "\t\t}",
        "sched_prim.c 3-tier E/Big/Prime idle",
    )
    save_and_compile("osfmk/kern/sched_prim.c", "osfmk/DEVELOPMENT/sched_prim.o.json", sp_txt)

    srt_txt = (xnu_work / "osfmk/kern/sched_rt.c").read_text()
    srt_txt = replace_exact(
        srt_txt,
        "\tint rotid = lsb_first(cpu_map);\n\tif (rotid >= 0) {\n\t\treturn processor_array[rotid];\n\t}",
        "\tuint64_t p_rt = cpu_map & 0xF0ULL;\n"
        "\tint rotid = (p_rt != 0ULL) ? (63 - __builtin_clzll(p_rt)) : lsb_first(cpu_map);\n"
        "\tif (rotid >= 0) {\n\t\treturn processor_array[rotid];\n\t}",
        "sched_rt.c P-core first",
    )
    save_and_compile("osfmk/kern/sched_rt.c", "osfmk/DEVELOPMENT/sched_rt.o.json", srt_txt)

    # 11. kern_memorystatus.c (dynamic Jetsam floor: 128 MB on 4 GiB, 256 MB on >=6 GiB)
    km_txt = (xnu_work / "bsd/kern/kern_memorystatus.c").read_text()
    km_txt = replace_exact(
        km_txt,
        "\t/*\n\t * Work around a bug in JetsamProperties whereby processes may mistakenly receive\n"
        "\t * ActiveSoftMemoryLimit := -1 by forcing the default task limit to be fatal.\n\t */\n",
        "\t{\n"
        "\t\textern uint64_t max_mem;\n"
        "\t\tconst int tb_floor = (max_mem >= (6ULL << 30)) ? 256 : 128;\n"
        "\t\tif (active_limit > 0 && active_limit < tb_floor) active_limit = tb_floor;\n"
        "\t\tif (inactive_limit > 0 && inactive_limit < tb_floor) inactive_limit = tb_floor;\n"
        "\t}\n"
        "\t/*\n\t * Work around a bug in JetsamProperties whereby processes may mistakenly receive\n"
        "\t * ActiveSoftMemoryLimit := -1 by forcing the default task limit to be fatal.\n\t */\n",
        "kern_memorystatus.c dynamic Jetsam floor",
    )
    save_and_compile("bsd/kern/kern_memorystatus.c", "bsd/DEVELOPMENT/kern_memorystatus.o.json", km_txt)

    # 11b. kern_shutdown.c ([REBOOT-AUDIT] logging, no CDC symbol)
    kshut_txt = (xnu_work / "bsd/kern/kern_shutdown.c").read_text()
    kshut_txt = replace_exact(
        kshut_txt,
        "int\nreboot_kernel(int howto, char *message)\n{\n"
        "\tint hostboot_option = 0;\n"
        "\tuint64_t startTime;\n",
        "int\nreboot_kernel(int howto, char *message)\n{\n"
        "\tint hostboot_option = 0;\n"
        "\tuint64_t startTime;\n"
        "\t{\n"
        "\t\tproc_t cp = current_proc();\n"
        '\t\tprintf("[REBOOT-AUDIT] reboot_kernel howto=0x%x caller=%s[%d] msg=%s\\n",\n'
        '\t\t    howto, cp ? cp->p_comm : "kernel", cp ? proc_getpid(cp) : 0, message ? message : "(null)");\n'
        "\t}\n",
        "kern_shutdown.c REBOOT-AUDIT log",
    )
    save_and_compile("bsd/kern/kern_shutdown.c", "bsd/DEVELOPMENT/kern_shutdown.o.json", kshut_txt)

    # 12. kern_event.c (KEV_IEEE80211_CLASS MCLBYTES m_getcl)
    kev_txt = (xnu_work / "bsd/kern/kern_event.c").read_text()
    kev_txt = replace_exact(
        kev_txt,
        "\t/* Verify the message is small enough to fit in one mbuf w/o cluster */\n"
        "\ttotal_size = KEV_MSG_HEADER_SIZE;\n\n\tfor (i = 0; i < 5; i++) {\n"
        "\t\tif (event_msg->dv[i].data_length == 0) {\n\t\t\tbreak;\n\t\t}\n"
        "\t\ttotal_size += event_msg->dv[i].data_length;\n\t}\n\n"
        "\tif (total_size > MLEN) {\n\t\tos_atomic_inc(&kevtstat.kes_toobig, relaxed);\n\t\treturn EMSGSIZE;\n\t}\n\n"
        "\tm = m_get(wait, MT_DATA);\n",
        "\tu_int32_t maximum = event_msg->vendor_code == KEV_VENDOR_APPLE &&\n"
        "\t    event_msg->kev_class == KEV_IEEE80211_CLASS ? MCLBYTES : MLEN;\n"
        "\ttotal_size = KEV_MSG_HEADER_SIZE;\n\tfor (i = 0; i < 5; i++) {\n"
        "\t\tif (event_msg->dv[i].data_length == 0) break;\n"
        "\t\tif (event_msg->dv[i].data_length > maximum - total_size) {\n"
        "\t\t\tos_atomic_inc(&kevtstat.kes_toobig, relaxed);\n\t\t\treturn EMSGSIZE;\n\t\t}\n"
        "\t\ttotal_size += event_msg->dv[i].data_length;\n\t}\n"
        "\tm = total_size > MLEN ? m_getcl(wait, MT_DATA, 0) : m_get(wait, MT_DATA);\n",
        "kern_event.c KEV_IEEE80211_CLASS",
    )
    save_and_compile("bsd/kern/kern_event.c", "bsd/DEVELOPMENT/kern_event.o.json", kev_txt)

    # 13. vfs_syscalls.c (union statfs fsid + readdir EOF if not already present)
    vfs_txt = (xnu_work / "bsd/vfs/vfs_syscalls.c").read_text()
    vfs_txt, v1 = replace_if_present(
        vfs_txt,
        "\tsfs->f_fsid = vsfs->f_fsid;\n\tsfs->f_owner = vsfs->f_owner;\n",
        "\tsfs->f_fsid = vsfs->f_fsid;\n#if !XNU_TARGET_OS_OSX\n"
        "\tif ((mp->mnt_flag & MNT_UNION) && mp->mnt_vnodecovered != NULLVP && (mp->mnt_vnodecovered->v_flag & VROOT) &&\n"
        "\t    (mp->mnt_vnodecovered->v_mount->mnt_flag & MNT_ROOTFS)) {\n"
        "\t\tsfs->f_fsid = mp->mnt_vnodecovered->v_mount->mnt_vfsstat.f_fsid;\n\t}\n#endif\n"
        "\tsfs->f_owner = vsfs->f_owner;\n",
        "vfs_syscalls.c union statfs fsid",
    )
    vfs_txt, v2 = replace_if_present(
        vfs_txt,
        "\t\t\t} else {\n\t\t\t\t/* can't replace in fd */\n\t\t\t\tvnode_put(uvp);\n\t\t\t}\n\t\t}\n\t}\n#endif /* CONFIG_UNION_MOUNTS */\n",
        "\t\t\t} else {\n\t\t\t\t/* can't replace in fd */\n\t\t\t\tvnode_put(uvp);\n\t\t\t}\n\t\t}\n\t}\n"
        "\tif (*eofflag && (vp->v_mount->mnt_flag & MNT_UNION) && (user_ssize_t)bufsize != uio_resid(auio)) {\n"
        "\t\t*eofflag = 0;\n\t}\n#endif /* CONFIG_UNION_MOUNTS */\n",
        "vfs_syscalls.c union readdir eof",
    )
    if v1 or v2:
        save_and_compile("bsd/vfs/vfs_syscalls.c", "bsd/DEVELOPMENT/vfs_syscalls.o.json", vfs_txt)

    # 13b. OSKext.cpp + OSMetaClass.cpp (native-modload-lock-order.patch: prevent sKextLock/sStalledClassesLock ABBA)
    osk_txt = (xnu_work / "libkern/c++/OSKext.cpp").read_text()
    osk_txt, osk_changed = replace_if_present(
        osk_txt,
        "OSSharedPtr<OSKext>\n"
        "OSKext::lookupKextWithIdentifier(const char * kextIdentifier)\n",
        "volatile uint32_t native_modload_kext_waits = 0;\n"
        "extern \"C\" bool\n"
        "OSKextLockForModLoad(void)\n"
        "{\n"
        "\tif (!sKextLock) {\n"
        "\t\treturn false;\n"
        "\t}\n"
        "\tif (!IORecursiveLockTryLock(sKextLock)) {\n"
        "\t\tnative_modload_kext_waits = native_modload_kext_waits + 1;\n"
        "\t\tIORecursiveLockLock(sKextLock);\n"
        "\t\tprintf(\"OSKext: class registration waited for a kext load (%u)\\n\", native_modload_kext_waits);\n"
        "\t}\n"
        "\treturn true;\n"
        "}\n"
        "extern \"C\" void\n"
        "OSKextUnlockForModLoad(void)\n"
        "{\n"
        "\tIORecursiveLockUnlock(sKextLock);\n"
        "}\n"
        "\n"
        "OSSharedPtr<OSKext>\n"
        "OSKext::lookupKextWithIdentifier(const char * kextIdentifier)\n",
        "OSKext.cpp OSKextLockForModLoad",
    )
    if osk_changed and "OSKextLockForModLoad" in osk_txt:
        save_and_compile("libkern/c++/OSKext.cpp", "libkern/DEVELOPMENT/OSKext.cpo.json", osk_txt)

    osm_txt = (xnu_work / "libkern/c++/OSMetaClass.cpp").read_text()
    osm_txt, osm1 = replace_if_present(
        osm_txt,
        "IOLock * sStalledClassesLock = NULL;\n",
        "IOLock * sStalledClassesLock = NULL;\n"
        "static bool sStalledKextLocked;\n"
        "extern \"C\" bool OSKextLockForModLoad(void);\n"
        "extern \"C\" void OSKextUnlockForModLoad(void);\n",
        "OSMetaClass.cpp decls",
    )
    osm_txt, osm2 = replace_if_present(
        osm_txt,
        "void *\n"
        "OSMetaClass::preModLoad(const char * kextIdentifier)\n"
        "{\n"
        "\tIOLockLock(sStalledClassesLock);\n"
        "\n"
        "\tassert(sStalled == NULL);\n"
        "\tsStalled = kalloc_type(StalledData, Z_WAITOK_ZERO_NOFAIL);\n"
        "\n"
        "\tsStalled->classes = kalloc_type_tag(OSMetaClass *,\n"
        "\t    kKModCapacityIncrement, Z_WAITOK_ZERO, VM_KERN_MEMORY_OSKEXT);\n"
        "\tif (!sStalled->classes) {\n"
        "\t\tkfree_type(StalledData, sStalled);\n"
        "\t\treturn NULL;\n"
        "\t}\n",
        "void *\n"
        "OSMetaClass::preModLoad(const char * kextIdentifier)\n"
        "{\n"
        "\tconst bool kextLocked = OSKextLockForModLoad();\n"
        "\tIOLockLock(sStalledClassesLock);\n"
        "\tsStalledKextLocked = kextLocked;\n"
        "\n"
        "\tassert(sStalled == NULL);\n"
        "\tsStalled = kalloc_type(StalledData, Z_WAITOK_ZERO_NOFAIL);\n"
        "\n"
        "\tsStalled->classes = kalloc_type_tag(OSMetaClass *,\n"
        "\t    kKModCapacityIncrement, Z_WAITOK_ZERO, VM_KERN_MEMORY_OSKEXT);\n"
        "\tif (!sStalled->classes) {\n"
        "\t\tkfree_type(StalledData, sStalled);\n"
        "\t\tsStalled = NULL;\n"
        "\t\tsStalledKextLocked = false;\n"
        "\t\tIOLockUnlock(sStalledClassesLock);\n"
        "\t\tif (kextLocked) {\n"
        "\t\t\tOSKextUnlockForModLoad();\n"
        "\t\t}\n"
        "\t\treturn NULL;\n"
        "\t}\n",
        "OSMetaClass.cpp preModLoad",
    )
    osm_txt, osm3 = replace_if_present(
        osm_txt,
        "\tIOLockUnlock(sStalledClassesLock);\n"
        "\n"
        "\treturn result;\n",
        "\tconst bool kextLocked = sStalledKextLocked;\n"
        "\tsStalledKextLocked = false;\n"
        "\tIOLockUnlock(sStalledClassesLock);\n"
        "\tif (kextLocked) {\n"
        "\t\tOSKextUnlockForModLoad();\n"
        "\t}\n"
        "\n"
        "\treturn result;\n",
        "OSMetaClass.cpp postModLoad",
    )
    if osm1 or osm2 or osm3:
        save_and_compile("libkern/c++/OSMetaClass.cpp", "libkern/DEVELOPMENT/OSMetaClass.cpo.json", osm_txt)

    # 13c. vm_shared_region_pager.c (speculative queue reclaim + release src_page/top_page before slide_part)
    srp_txt = (xnu_work / "osfmk/vm/vm_shared_region_pager.c").read_text()
    srp_txt = replace_exact(
        srp_txt,
        "\tconst bool tainted = page->vmp_cs_tainted;\n"
        "\tif (!tainted) {\n"
        "\t\tbcopy(source, buffer, PAGE_SIZE);\n"
        "\t}\n",
        "\tconst bool tainted = page->vmp_cs_tainted;\n"
        "\tif (page->vmp_q_state != VM_PAGE_ON_SPECULATIVE_Q) {\n"
        "\t\tvm_page_lockspin_queues();\n"
        "\t\tif (page->vmp_q_state != VM_PAGE_ON_SPECULATIVE_Q) {\n"
        "\t\t\tvm_page_speculate(page, FALSE);\n"
        "\t\t}\n"
        "\t\tvm_page_unlock_queues();\n"
        "\t}\n"
        "\tif (!tainted) {\n"
        "\t\tbcopy(source, buffer, PAGE_SIZE);\n"
        "\t}\n",
        "vm_shared_region_pager.c speculative queue",
    )
    srp_txt = replace_exact(
        srp_txt,
        "\t\t\t} else {\n"
        "\t\t\t\tkr = shared_region_pager_slide_part(pager, dst_vaddr, offset_in_backing_object, slide_start_address, &fault_info);\n"
        "\t\t\t\tif (kr != KERN_SUCCESS) {\n"
        "\t\t\t\t\tif (panic_on_dyld_issue) {\n"
        "\t\t\t\t\t\tpanic(\"%s(): shared region 4 KiB part slide error %d\", __func__, kr);\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t\tshared_region_pager_slid_error++;\n"
        "\t\t\t\t\tretval = KERN_MEMORY_ERROR;\n"
        "\t\t\t\t} else {\n"
        "\t\t\t\t\tshared_region_pager_slid++;\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\tgoto part_done;\n",
        "\t\t\t} else {\n"
        "\t\t\t\tvm_object_lock(src_page_object);\n"
        "\t\t\t\tvm_page_wakeup_done(src_page_object, src_page);\n"
        "\t\t\t\tsrc_page = VM_PAGE_NULL;\n"
        "\t\t\t\tvm_object_paging_end(src_page_object);\n"
        "\t\t\t\tvm_object_unlock(src_page_object);\n"
        "\t\t\t\tif (top_page != VM_PAGE_NULL) {\n"
        "\t\t\t\t\tvm_object_lock(src_top_object);\n"
        "\t\t\t\t\tVM_PAGE_FREE(top_page);\n"
        "\t\t\t\t\tvm_object_paging_end(src_top_object);\n"
        "\t\t\t\t\tvm_object_unlock(src_top_object);\n"
        "\t\t\t\t\ttop_page = VM_PAGE_NULL;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tkr = shared_region_pager_slide_part(pager, dst_vaddr, offset_in_backing_object, slide_start_address, &fault_info);\n"
        "\t\t\t\tif (kr != KERN_SUCCESS) {\n"
        "\t\t\t\t\tif (panic_on_dyld_issue) {\n"
        "\t\t\t\t\t\tpanic(\"%s(): shared region 4 KiB part slide error %d\", __func__, kr);\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t\tshared_region_pager_slid_error++;\n"
        "\t\t\t\t\tretval = KERN_MEMORY_ERROR;\n"
        "\t\t\t\t} else {\n"
        "\t\t\t\t\tshared_region_pager_slid++;\n"
        "\t\t\t\t}\n"
        "\t\t\t\tcontinue;\n"
        "\t\t\t}\n"
        "\t\t\tgoto part_done;\n",
        "vm_shared_region_pager.c release src_page before slide_part",
    )
    save_and_compile("osfmk/vm/vm_shared_region_pager.c", "osfmk/DEVELOPMENT/vm_shared_region_pager.o.json", srp_txt)

    # 13d. ubc_subr.c (8-core parallel cs_native4k_prepare for >32 MiB files; NO appsync or 13mhz fixups)
    ubc_txt = (xnu_work / "bsd/kern/ubc_subr.c").read_text()
    ubc_txt = replace_exact(
        ubc_txt,
        "#include <kern/thread.h>\n"
        "#include <vm/pmap.h>\n",
        "#include <kern/thread.h>\n"
        "#include <mach/thread_act.h>\n"
        "#include <machine/machine_routines.h>\n"
        "#include <vm/pmap.h>\n",
        "ubc_subr.c parallel includes",
    )
    old_cs_prep = ubc_txt[
        ubc_txt.index("__attribute__((noinline))\nstatic int\ncs_native4k_prepare(vnode_t vp, struct cs_blob *blob)") :
        ubc_txt.index("#endif\nstatic boolean_t\ncs_validate_hash(")
    ]
    new_cs_prep = """struct cs_native4k_pass {
\tvnode_t                 vp;
\tstruct cs_blob          *blob;
\tconst CS_CodeDirectory  *cd;
\tconst struct cs_hash    *md;
\tvm_offset_t             storage;
\tuint64_t                limit;
\tint                     ioflags;
\tkauth_cred_t            cred;
\t_Atomic uint64_t        next;
\t_Atomic int             error;
\tlck_mtx_t               lock;
\tunsigned int            helpers;
};
static LCK_GRP_DECLARE(cs_native4k_pass_grp, "cs_native4k_pass");

static void
cs_native4k_pass_run(struct cs_native4k_pass *pass)
{
\tconst CS_CodeDirectory *cd = pass->cd;
\tconst struct cs_hash *md = pass->md;
\tconst struct cs_blob *blob = pass->blob;
\tuint8_t *buffer = kalloc_data(CS_NATIVE4K_CHUNK, Z_WAITOK);
\tint error = 0;

\tif (buffer == NULL) {
\t\terror = ENOMEM;
\t}
\twhile (error == 0 && os_atomic_load(&pass->error, relaxed) == 0) {
\t\tconst uint64_t chunk = os_atomic_add_orig(&pass->next, (uint64_t)CS_NATIVE4K_CHUNK, relaxed);
\t\tif (chunk >= pass->limit) {
\t\t\tbreak;
\t\t}
\t\tsize_t chunk_length = MIN((uint64_t)CS_NATIVE4K_CHUNK, pass->limit - chunk);
\t\tint resid = 0;
\t\toff_t position;
\t\tif (os_add_overflow(blob->csb_base_offset, (off_t)chunk, &position)) {
\t\t\terror = EOVERFLOW;
\t\t\tbreak;
\t\t}
\t\tconst uint64_t read_start = mach_absolute_time();
\t\terror = vn_rdwr(UIO_READ, pass->vp, (caddr_t)buffer, (int)chunk_length, position,
\t\t    UIO_SYSSPACE, pass->ioflags, pass->cred, &resid, current_proc());
\t\tconst uint64_t hash_start = mach_absolute_time();
\t\tos_atomic_add(&cs_native4k_read_ticks, hash_start - read_start, relaxed);
\t\tos_atomic_add(&cs_native4k_bytes, (uint64_t)chunk_length, relaxed);
\t\tif (error || resid) {
\t\t\terror = error ? error : EIO;
\t\t\tbreak;
\t\t}
\t\tfor (size_t block = 0; block < chunk_length && error == 0; block += 16384) {
\t\t\tunion cs_hash_union ctx;
\t\t\tuint8_t digest[CS_HASH_MAX_SIZE];
\t\t\tconst uint8_t *expected;
\t\t\tconst uint8_t *data = buffer + block;
\t\t\tconst char *lower = blob->csb_mem_kaddr;
\t\t\tconst char *upper = lower + blob->csb_mem_size;
\t\t\tsize_t length = MIN((size_t)16384, chunk_length - block);
\t\t\tconst uint64_t offset = chunk + block;
\t\t\texpected = hashes(cd, (uint32_t)(offset >> 14), md->cs_size, lower, upper);
\t\t\tif (expected == NULL) {
\t\t\t\terror = EBADEXEC;
\t\t\t\tbreak;
\t\t\t}
\t\t\tmd->cs_init(&ctx);
\t\t\tmd->cs_update(&ctx, data, length);
\t\t\tmd->cs_final(digest, &ctx);
\t\t\tif (bcmp(expected, digest, md->cs_size)) {
\t\t\t\tos_atomic_inc(&cs_validate_page_bad_hash, relaxed);
\t\t\t\terror = EBADEXEC;
\t\t\t\tbreak;
\t\t\t}
\t\t\tos_atomic_inc(&cs_native4k_full_blocks, relaxed);
\t\t\tfor (size_t sub = 0; sub < length; sub += PAGE_SIZE) {
\t\t\t\tsize_t bytes = MIN((size_t)PAGE_SIZE, length - sub);
\t\t\t\tvm_size_t index = (offset + sub) >> PAGE_SHIFT;
\t\t\t\tmd->cs_init(&ctx);
\t\t\t\tmd->cs_update(&ctx, data + sub, bytes);
\t\t\t\tmd->cs_final(digest, &ctx);
\t\t\t\tmemcpy((void *)(pass->storage + index * md->cs_size), digest, md->cs_size);
\t\t\t}
\t\t}
\t\tos_atomic_add(&cs_native4k_hash_ticks, mach_absolute_time() - hash_start, relaxed);
\t}
\tif (error != 0) {
\t\tint none = 0;
\t\t(void)os_atomic_cmpxchgv(&pass->error, 0, error, &none, relaxed);
\t}
\tif (buffer != NULL) {
\t\tkfree_data(buffer, CS_NATIVE4K_CHUNK);
\t}
}

static void
cs_native4k_pass_helper(void *parameter, __unused wait_result_t result)
{
\tstruct cs_native4k_pass *pass = parameter;

\tcs_native4k_pass_run(pass);
\tlck_mtx_lock(&pass->lock);
\tif (--pass->helpers == 0) {
\t\twakeup(&pass->helpers);
\t}
\tlck_mtx_unlock(&pass->lock);
\tthread_terminate(current_thread());
}

__attribute__((noinline))
static int
cs_native4k_prepare(vnode_t vp, struct cs_blob *blob)
{
\tconst CS_CodeDirectory *cd = blob->csb_cd;
\tconst struct cs_hash *md = blob->csb_hashtype;
\tvm_offset_t storage = 0;
\tvm_size_t allocation = 0, count = 0;
\tuint64_t limit;
\tint error = EBADEXEC;
\tkern_return_t kr;

\tif (blob->csb_hash_pageshift <= PAGE_SHIFT) {
\t\treturn 0;
\t}
\tif (PAGE_SHIFT != 12 || blob->csb_hash_pageshift != 14 || cd == NULL || md == NULL ||
\t    md->cs_size == 0 || md->cs_size > CS_HASH_MAX_SIZE ||
\t    md->cs_digest_size > CS_HASH_MAX_SIZE || blob->csb_base_offset < 0 ||
\t    (blob->csb_base_offset & PAGE_MASK) || blob->csb_hash_firstlevel_pageshift ||
\t    ((ntohl(cd->version) >= CS_SUPPORTSSCATTER) && ntohl(cd->scatterOffset))) {
\t\treturn ENOTSUP;
\t}
\tlimit = ntohl(cd->codeLimit);
\tif (!limit || ((ntohl(cd->version) >= CS_SUPPORTSCODELIMIT64) &&
\t    ntohll(cd->codeLimit64) && ntohll(cd->codeLimit64) != limit) ||
\t    ntohl(cd->nCodeSlots) != ((limit + 16383) >> 14)) {
\t\treturn ENOTSUP;
\t}
\tcount = (limit + PAGE_MASK) >> PAGE_SHIFT;
\tif (os_mul_overflow(count, (vm_size_t)md->cs_size, &allocation) ||
\t    round_page_overflow(allocation, &allocation)) {
\t\treturn EOVERFLOW;
\t}
\tkr = kmem_alloc(kernel_map, &storage, allocation,
\t    KMA_KOBJECT | KMA_DATA | KMA_ZERO, VM_KERN_MEMORY_SECURITY);
\tif (kr != KERN_SUCCESS) {
\t\treturn ENOMEM;
\t}

\tstruct cs_native4k_pass pass = {
\t\t.vp = vp, .blob = blob, .cd = cd, .md = md, .storage = storage, .limit = limit,
\t\t.ioflags = limit > CS_NATIVE4K_UNCACHED ? IO_NOCACHE : 0,
\t\t.cred = vfs_context_ucred(vfs_context_current()),
\t};
\tlck_mtx_init(&pass.lock, &cs_native4k_pass_grp, LCK_ATTR_NULL);
\tif (limit > CS_NATIVE4K_UNCACHED) {
\t\tconst uint64_t chunks = (limit + CS_NATIVE4K_CHUNK - 1) / CS_NATIVE4K_CHUNK;
\t\tfor (uint32_t cpu = 1; cpu < ml_get_cpu_count() && cpu < chunks; cpu++) {
\t\t\tthread_t helper = THREAD_NULL;
\t\t\tlck_mtx_lock(&pass.lock);
\t\t\tpass.helpers++;
\t\t\tlck_mtx_unlock(&pass.lock);
\t\t\tif (kernel_thread_start(cs_native4k_pass_helper, &pass, &helper) != KERN_SUCCESS) {
\t\t\t\tlck_mtx_lock(&pass.lock);
\t\t\t\tpass.helpers--;
\t\t\t\tlck_mtx_unlock(&pass.lock);
\t\t\t\tbreak;
\t\t\t}
\t\t\tthread_deallocate(helper);
\t\t}
\t}
\tcs_native4k_pass_run(&pass);
\tlck_mtx_lock(&pass.lock);
\twhile (pass.helpers != 0) {
\t\t(void)msleep(&pass.helpers, &pass.lock, PVFS, "cs_native4k", NULL);
\t}
\tlck_mtx_unlock(&pass.lock);
\tlck_mtx_destroy(&pass.lock, &cs_native4k_pass_grp);
\terror = os_atomic_load(&pass.error, relaxed);
\tif (error != 0) {
\t\tgoto out;
\t}

\tkr = mach_vm_protect(kernel_map, storage, allocation, FALSE, VM_PROT_READ);
\tif (kr != KERN_SUCCESS) {
\t\terror = EPERM;
\t\tgoto out;
\t}
\tblob->csb_native4k_hashes = (const uint8_t *)storage;
\tblob->csb_native4k_hashes_size = allocation;
\tblob->csb_native4k_hash_count = count;
\tstorage = 0;
\tos_atomic_inc(&cs_native4k_ready_blobs, relaxed);
\terror = 0;
out:
\tif (storage) {
\t\tkmem_free(kernel_map, storage, allocation);
\t}
\treturn error;
}
"""
    ubc_txt = replace_exact(ubc_txt, old_cs_prep, new_cs_prep, "ubc_subr.c cshash-native4k-parallel")
    save_and_compile("bsd/kern/ubc_subr.c", "bsd/DEVELOPMENT/ubc_subr.o.json", ubc_txt)

    # 13e. cpu_common.c (permanent fix for _assert_ml_cpu_signal_is_enabled SMP race)
    cc_txt = (xnu_work / "osfmk/arm/cpu_common.c").read_text()
    cc_txt, cc_cnt = re.subn(
        r"assert3u\s*\(\s*getCpuDatap\(\)->cpu_signal\s*,\s*==\s*,\s*SIGPdisabled\s*\)\s*;",
        "/* sheng_sigp_recover() may clear SIGPdisabled asynchronously on SMP cores */ (void)0;",
        cc_txt,
    )
    if cc_cnt != 1:
        raise RuntimeError(f"Expected 1 assert3u(getCpuDatap()->cpu_signal, ==, SIGPdisabled) in cpu_common.c, found {cc_cnt}")
    save_and_compile("osfmk/arm/cpu_common.c", "osfmk/DEVELOPMENT/cpu_common.o.json", cc_txt)

    # 14. bsd_init.c (AES + KeyStore after IOKitBSDInit; BOE probes after existing native_legacy_display_late_probe)
    bsd_txt = (xnu_work / "bsd/kern/bsd_init.c").read_text()
    bsd_txt = replace_exact(
        bsd_txt,
        "\tkern_return_t result = IOKitBSDInit();\n",
        "\tkern_return_t result = IOKitBSDInit();\n"
        "\t{\n"
        "\t\textern void tb375fc_software_aes_late_start(void);\n"
        "\t\textern void tb375fc_keystore_late_start(void);\n"
        "\t\ttb375fc_software_aes_late_start();\n"
        "\t\ttb375fc_keystore_late_start();\n"
        "\t}\n",
        "bsd_init.c aes/keystore",
    )
    bsd_txt = replace_exact(
        bsd_txt,
        "\tnative_legacy_display_late_probe();\n",
        "\tnative_legacy_display_late_probe();\n"
        "\t{\n"
        "\t\textern void tb375fc_touch_probe(void);\n"
        "\t\textern void tb375fc_buttons_probe(void);\n"
        "\t\textern void tb375fc_backlight_probe(void);\n"
        "\t\textern void tb375fc_mali_probe(void);\n"
        "\t\textern void tb375fc_wifi_probe(void);\n"
        "\t\textern void tb375fc_bluetooth_probe(void);\n"
        "\t\textern void tb375fc_audio_probe(void);\n"
        "\t\ttb375fc_touch_probe();\n"
        "\t\ttb375fc_buttons_probe();\n"
        "\t\ttb375fc_backlight_probe();\n"
        "\t\ttb375fc_mali_probe();\n"
        "\t\ttb375fc_wifi_probe();\n"
        "\t\ttb375fc_bluetooth_probe();\n"
        "\t\ttb375fc_audio_probe();\n"
        "\t}\n",
        "bsd_init.c boe probes after native_legacy_display_late_probe",
    )
    save_and_compile(
        "bsd/kern/bsd_init.c", "bsd/DEVELOPMENT/bsd_init.o.json", bsd_txt,
        extra_flags=[
            "-DXNU_NATIVE_LEGACY_DISPLAY=1",
            "-DXNU_OWNER_ROOT_AUDIT=1",
            "-DXNU_OWNER_ROOT_TRUST=1",
            f'-DXNU_OWNER_ROOT_VOLUME_UUID="{os_uuid}"',
            f'-DXNU_OWNER_CACHE_VOLUME_UUID="{sysos_uuid}"',
            f'-DXNU_OWNER_DATA_VOLUME_UUID="{data_uuid}"',
        ],
        drop_prefixes=(
            "-DXNU_NATIVE_LEGACY_DISPLAY=", "-DXNU_OWNER_ROOT_AUDIT=", "-DXNU_OWNER_ROOT_TRUST=",
            "-DXNU_OWNER_ROOT_VOLUME_UUID=", "-DXNU_OWNER_CACHE_VOLUME_UUID=", "-DXNU_OWNER_DATA_VOLUME_UUID=",
        ),
    )

    # 14b. IOKitBSDInit.cpp (XNU_OWNER_BOOT_MANIFEST=1 guard)
    iokit_txt = (xnu_work / "iokit/bsddev/IOKitBSDInit.cpp").read_text()
    iokit_txt = replace_exact(
        iokit_txt,
        'if (chosen->getProperty("boot-manifest-hash") || chosen->getProperty("owner-boot-manifest-domain")) {',
        'if (chosen->getProperty("owner-boot-manifest-domain")) {',
        "IOKitBSDInit.cpp owner-boot-manifest guard",
    )
    save_and_compile(
        "iokit/bsddev/IOKitBSDInit.cpp", "iokit/DEVELOPMENT/IOKitBSDInit.cpo.json", iokit_txt,
        extra_flags=["-DXNU_OWNER_BOOT_MANIFEST=1"],
        drop_prefixes=("-DXNU_OWNER_BOOT_MANIFEST=",),
    )

    # 15. kern_exec.c (UUID override + locationd OS_ACTIVITY_MODE=off + DockFolderViewService block + dirs + ls-drop=1 default)
    kexec_txt = (xnu_work / "bsd/kern/kern_exec.c").read_text()
    # Guard against -include owner-data-volume.h overriding -DXNU_OWNER_*_VOLUME_UUID from the CLI.
    kexec_txt = (
        f'#undef XNU_OWNER_ROOT_VOLUME_UUID\n#define XNU_OWNER_ROOT_VOLUME_UUID "{os_uuid}"\n'
        f'#undef XNU_OWNER_CACHE_VOLUME_UUID\n#define XNU_OWNER_CACHE_VOLUME_UUID "{sysos_uuid}"\n'
        f'#undef XNU_OWNER_DATA_VOLUME_UUID\n#define XNU_OWNER_DATA_VOLUME_UUID "{data_uuid}"\n'
        + kexec_txt
    )
    kexec_txt, _ = replace_if_present(
        kexec_txt,
        "\t/* Use excpath, which contains the copyin-ed exec path */\n\tDTRACE_PROC1(exec, uintptr_t, excpath);",
        '\tif (excpath && strcmp(excpath, "/Applications/DockFolderViewService.app/DockFolderViewService") == 0) {\n'
        "\t\terror = EPERM;\n\t\tgoto bad_notrans;\n\t}\n"
        "\t/* Use excpath, which contains the copyin-ed exec path */\n\tDTRACE_PROC1(exec, uintptr_t, excpath);",
        "kern_exec.c DockFolderViewService block",
    )
    kexec_txt, _ = replace_if_present(
        kexec_txt,
        "\t\timgp->ip_argspace -= new_ptr_size; /* to hold envv[] entry */\n\t\timgp->ip_envc++;\n\t}\n\n"
        "\t/* Save space for envv[] NULL terminator */",
        "\t\timgp->ip_argspace -= new_ptr_size; /* to hold envv[] entry */\n\t\timgp->ip_envc++;\n\t}\n\n"
        "\t{\n"
        '\t\tstatic const char kLocdPath[] __attribute__((section("__DATA_CONST,__const"))) = "/usr/libexec/locationd";\n'
        '\t\tstatic const char kLocdEnv[] __attribute__((section("__DATA_CONST,__const"))) = "OS_ACTIVITY_MODE=off";\n'
        "\t\tconst char *exec_path = imgp->ip_strings ? (imgp->ip_strings + strlen(EXECUTABLE_KEY)) : NULL;\n"
        "\t\tif (exec_path != NULL && strcmp(exec_path, kLocdPath) == 0) {\n"
        "\t\t\tint enabled = 1;\n"
        '\t\t\tPE_parse_boot_argn("locationd-state-fix", &enabled, sizeof(enabled));\n'
        "\t\t\tif (enabled != 0) {\n"
        "\t\t\t\tbool has_env = false;\n"
        "\t\t\t\tfor (const char *cur = imgp->ip_endargv; cur < imgp->ip_strendp; cur += strlen(cur) + 1) {\n"
        '\t\t\t\t\tif (strncmp(cur, "OS_ACTIVITY_MODE=", 17) == 0) { has_env = true; break; }\n'
        "\t\t\t\t}\n"
        "\t\t\t\tif (!has_env) {\n"
        "\t\t\t\t\terror = exec_add_user_string(imgp, CAST_USER_ADDR_T(kLocdEnv), UIO_SYSSPACE, TRUE);\n"
        "\t\t\t\t\tif (error) goto bad;\n"
        "\t\t\t\t\tif (imgp->ip_argspace < new_ptr_size) { error = E2BIG; goto bad; }\n"
        "\t\t\t\t\timgp->ip_argspace -= new_ptr_size;\n\t\t\t\t\timgp->ip_envc++;\n"
        "\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\n"
        "\t/* Save space for envv[] NULL terminator */",
        "kern_exec.c locationd OS_ACTIVITY_MODE=off",
    )
    kexec_txt = replace_exact(
        kexec_txt,
        "static int\nnative_owner_data_prepare(proc_t p, user_addr_t scratch)",
        "static int\n"
        "m5_write_root_file_posix(proc_t p, user_addr_t scratch, const char *path, const char *data, size_t len, int mode, int unlink_first, int *out_sz)\n"
        "{\n"
        "\tif (out_sz) *out_sz = -1;\n"
        "\tint32_t res = 0;\n"
        "\tint err = copyout(path, scratch, strlen(path) + 1);\n"
        "\tif (err) return err;\n"
        "\tif (unlink_first) {\n"
        "\t\tstruct unlink_args rm = {.path = scratch};\n"
        "\t\tint uerr = unlink(p, &rm, &res);\n"
        "\t\tif (uerr && uerr != ENOENT) return uerr;\n"
        "\t}\n"
        "\tstruct open_args op = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, .mode = mode};\n"
        "\terr = open(p, &op, &res);\n"
        "\tif (err) return err;\n"
        "\tint fd = res;\n"
        "\tfor (size_t sent = 0; sent < len;) {\n"
        "\t\tsize_t piece = (len - sent < 0x1f0u) ? (len - sent) : 0x1f0u;\n"
        "\t\terr = copyout(data + sent, scratch + 0x200, piece);\n"
        "\t\tif (err) break;\n"
        "\t\tstruct write_args wr = {.fd = fd, .cbuf = scratch + 0x200, .nbyte = piece};\n"
        "\t\tuser_ssize_t written = 0;\n"
        "\t\terr = write(p, &wr, &written);\n"
        "\t\tif (err) break;\n"
        "\t\tif (written != (user_ssize_t)piece) { err = EIO; break; }\n"
        "\t\tsent += piece;\n"
        "\t}\n"
        "\tif (!err) {\n"
        "\t\tstruct fchown_args ow = {.fd = fd, .uid = 0, .gid = 0};\n"
        "\t\terr = fchown(p, &ow, &res);\n"
        "\t}\n"
        "\tif (!err) {\n"
        "\t\tstruct fchmod_args cm = {.fd = fd, .mode = mode};\n"
        "\t\terr = fchmod(p, &cm, &res);\n"
        "\t}\n"
        "\tif (!err) {\n"
        "\t\tstruct fsync_args sy = {.fd = fd};\n"
        "\t\terr = fsync(p, &sy, &res);\n"
        "\t}\n"
        "\tif (!err) {\n"
        "\t\tstruct fstat64_args sa = {.fd = fd, .ub = scratch + 0x800};\n"
        "\t\tstruct stat64 st = {0};\n"
        "\t\terr = sys_fstat64(p, &sa, &res);\n"
        "\t\tif (!err) err = copyin(sa.ub, &st, sizeof(st));\n"
        "\t\tif (!err) {\n"
        "\t\t\tif (out_sz) *out_sz = (int)st.st_size;\n"
        "\t\t\tif (st.st_uid != 0 || st.st_gid != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0777) != mode || st.st_size != (off_t)len) err = EINVAL;\n"
        "\t\t}\n"
        "\t}\n"
        "\tstruct close_args cl = {.fd = fd};\n"
        "\tint cerr = sys_close(p, &cl, &res);\n"
        "\treturn err ? err : cerr;\n"
        "}\n\n"
        "static void\n"
        "tb375fc_write_disabled_plist(proc_t p, user_addr_t scratch)\n"
        "{\n"
        "\t(void)native_gpu_addon_parents(p, scratch, \"/private/var/mobile/Documents/.keep\");\n"
        "\t(void)native_gpu_addon_parents(p, scratch, \"/private/var/tmp/NativeAdrenoMetal.cache/air-v3/.keep\");\n"
        "\t(void)native_gpu_addon_parents(p, scratch, \"/private/var/db/com.apple.xpc.launchd/disabled.plist\");\n"
        "\tstatic const char kDisabledPlist[] =\n"
        "\t    \"<?xml version=\\\"1.0\\\" encoding=\\\"UTF-8\\\"?>\\n\"\n"
        "\t    \"<!DOCTYPE plist PUBLIC \\\"-//Apple//DTD PLIST 1.0//EN\\\" \\\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\\\">\\n\"\n"
        "\t    \"<plist version=\\\"1.0\\\"><dict>\\n\"\n"
        "\t    \"<key>com.apple.CommCenter</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.DocumentManager.DockFolderViewService</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.PerfPowerServices</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.PerfPowerServicesExtended</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.adid</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.amsengagementd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.aonsensed</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.biomesyncd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.cameracaptured</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.coreduetd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.duetexpertd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.email.maild</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.eyereliefd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.fairplayd.A2</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.familycircled</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.filesystems.fskitd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.financed</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.findmy.findmybeaconingd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.fskit.fskitd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.icloud.searchpartyd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.identityservicesd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.locationd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.mediaanalysisd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.mediastream.mstreamd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.mobile.obliteration</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.modelcatalogd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.ndoagent</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.passd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.peakpowermanagerd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.perfpowermetricd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.pfd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.photoanalysisd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.prngseedd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.siriactionsd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.siriinferenced</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.siriknowledged</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.softwareupdateservicesd</key><true/>\\n\"\n"
        "\t    \"<key>com.apple.watchdogd</key><true/>\\n\"\n"
        "\t    \"</dict></plist>\\n\";\n"
        "\tint dis_sz = -1, mig_sz = -1;\n"
        "\tint dis_err = m5_write_root_file_posix(p, scratch, \"/private/var/db/com.apple.xpc.launchd/disabled.plist\", kDisabledPlist, sizeof(kDisabledPlist) - 1, 0644, 1, &dis_sz);\n"
        "\tint mig_err = m5_write_root_file_posix(p, scratch, \"/private/var/db/com.apple.xpc.launchd/disabled.migrated\", \"\", 0, 0644, 0, &mig_sz);\n"
        "\tprintf(\"TB375FC-POLICY: disabled.plist err=%d sz=%d migrated err=%d sz=%d\\n\", dis_err, dis_sz, mig_err, mig_sz);\n"
        "}\n\n"
        "static int\nnative_owner_data_prepare(proc_t p, user_addr_t scratch)",
        "kern_exec.c m5_write_root_file_posix + 38-daemon tb375fc_write_disabled_plist",
    )
    kexec_txt = replace_exact(
        kexec_txt,
        "\tif (!error) native_staged_apps_prepare(p, scratch, data_mount);",
        "\tif (!error) native_staged_apps_prepare(p, scratch, data_mount);\n"
        "\tif (!error) tb375fc_write_disabled_plist(p, scratch);",
        "kern_exec.c invoke tb375fc_write_disabled_plist",
    )
    save_and_compile(
        "bsd/kern/kern_exec.c", "bsd/DEVELOPMENT/kern_exec.o.json", kexec_txt,
        extra_flags=[
            f'-DXNU_OWNER_ROOT_VOLUME_UUID="{os_uuid}"',
            f'-DXNU_OWNER_CACHE_VOLUME_UUID="{sysos_uuid}"',
            f'-DXNU_OWNER_DATA_VOLUME_UUID="{data_uuid}"',
        ],
        drop_prefixes=("-DXNU_OWNER_ROOT_VOLUME_UUID=", "-DXNU_OWNER_CACHE_VOLUME_UUID=", "-DXNU_OWNER_DATA_VOLUME_UUID="),
    )

    # 16. IOBufferMemoryDescriptor.cpp (mtk-zerocopy pool, 8 slots, ZERO bzero/dc-zva in free())
    iobmd_txt = (xnu_work / "iokit/Kernel/IOBufferMemoryDescriptor.cpp").read_text()
    iobmd_txt = replace_exact(
        iobmd_txt,
        "void ipc_port_release_send(ipc_port_t port);\n#include <vm/pmap.h>\n",
        "void ipc_port_release_send(ipc_port_t port);\n"
        "extern int proc_selfpid(void);\n"
        "extern void proc_name(int pid, char *buf, int size);\n"
        "extern void flush_dcache64(addr64_t addr, unsigned count, int phys);\n"
        "extern uint64_t kvtophys(vm_offset_t va);\n"
        "extern void pmap_set_cache_attributes(ppnum_t pn, unsigned int cacheattr);\n"
        "extern unsigned int pmap_cache_attributes(ppnum_t pn);\n"
        "#include <vm/pmap.h>\n",
        "IOBMD extern decls",
    )
    iobmd_txt = replace_exact(
        iobmd_txt,
        "\tkInternalFlagAsIfUnmapped  = 0x00000040,\n};",
        "\tkInternalFlagAsIfUnmapped  = 0x00000040,\n"
        "\tkInternalFlagZcContig      = 0x00000080,\n"
        "\tkInternalFlagZcPool        = 0x00000100,\n};\n"
        "struct TbZcPoolSlot { void *va; uint64_t pa; mach_vm_size_t size; volatile uint32_t inUse; volatile uint32_t clean; };\n"
        "static constexpr uint32_t kTbZcPoolCount = 8u;\n"
        "static constexpr mach_vm_size_t kTbZcPoolCap = 21667840ULL;\n"
        "static TbZcPoolSlot gTbZcPool[kTbZcPoolCount] = {};\n"
        "static volatile uint32_t gTbZcPoolInitDone = 0;\n"
        "static volatile uint32_t gTbZcContigActive = 0;\n"
        "static void tb375fc_zc_pool_prealloc_once(kalloc_heap_t kheap) {\n"
        "\tif (__atomic_exchange_n(&gTbZcPoolInitDone, 1u, __ATOMIC_ACQ_REL) != 0u) return;\n"
        "\tfor (uint32_t i = 0; i < kTbZcPoolCount; ++i) {\n"
        "\t\tvoid *va = (void *)IOKernelAllocateWithPhysicalRestrict(kheap, kTbZcPoolCap, 0xFFFFFFFFULL, page_size, true, true);\n"
        "\t\tif (!va) break;\n"
        "\t\tuint64_t pa = kvtophys((vm_offset_t)va);\n"
        "\t\tif (pa < 0x40000000ULL || (pa + kTbZcPoolCap) > 0x100000000ULL) { IOKernelFreePhysical(kheap, (mach_vm_address_t)va, kTbZcPoolCap); continue; }\n"
        "\t\tflush_dcache64((addr64_t)va, (unsigned)kTbZcPoolCap, false);\n"
        "\t\t__asm__ volatile(\"dsb sy\" ::: \"memory\");\n"
        "\t\tgTbZcPool[i].va = va; gTbZcPool[i].pa = pa; gTbZcPool[i].size = kTbZcPoolCap;\n"
        "\t\t__atomic_store_n(&gTbZcPool[i].clean, 1u, __ATOMIC_RELEASE);\n"
        "\t\t__atomic_store_n(&gTbZcPool[i].inUse, 0u, __ATOMIC_RELEASE);\n\t}\n}\n",
        "IOBMD pool struct",
    )
    iobmd_txt = replace_exact(
        iobmd_txt,
        "\t// set memory entry cache mode, pageable, purgeable\n"
        "\tiomdOptions |= ((options & kIOMapCacheMask) >> kIOMapCacheShift) << kIOMemoryBufferCacheShift;\n"
        "\tif (options & kIOMemoryPageable) {",
        "\tbool zcAllocated = false;\n"
        "\t{\n"
        "\t\tstatic int zcEn = -1;\n"
        '\t\tif (zcEn < 0) { unsigned v = 0; PE_parse_boot_argn("mtk-zerocopy", &v, sizeof(v)); zcEn = (v == 1) ? 1 : 0; }\n'
        "\t\tif (zcEn == 1 && !withCopy && !inTask && capacity >= 21667840ULL && capacity <= 22020096ULL &&\n"
        "\t\t    !(_internalFlags & kInternalFlagGuardPages) && __atomic_load_n(&gTbZcContigActive, __ATOMIC_RELAXED) < 8u) {\n"
        "\t\t\tchar pname[32] = {0}; proc_name(proc_selfpid(), pname, sizeof(pname));\n"
        '\t\t\tif (!strcmp(pname, "backboardd") || !strcmp(pname, "kernel_task")) {\n'
        "\t\t\t\ttb375fc_zc_pool_prealloc_once(kheap);\n"
        "\t\t\t\tmach_vm_size_t rc = 0;\n"
        "\t\t\t\tif (!round_page_overflow(capacity, &rc) && rc <= kTbZcPoolCap) {\n"
        "\t\t\t\t\tfor (uint32_t pi = 0; pi < kTbZcPoolCount; ++pi) {\n"
        "\t\t\t\t\t\tif (gTbZcPool[pi].va && gTbZcPool[pi].size >= rc && __atomic_exchange_n(&gTbZcPool[pi].inUse, 1u, __ATOMIC_ACQ_REL) == 0u) {\n"
        "\t\t\t\t\t\t\tif (__atomic_exchange_n(&gTbZcPool[pi].clean, 0u, __ATOMIC_ACQ_REL) == 0u) flush_dcache64((addr64_t)gTbZcPool[pi].va, (unsigned)rc, false);\n"
        "\t\t\t\t\t\t\t__asm__ volatile(\"dsb sy\" ::: \"memory\");\n"
        "\t\t\t\t\t\t\toptions = (options & ~(kIOMemoryPageable | kIOMemoryPurgeable)) | kIOMemoryHostPhysicallyContiguous | kIOMemoryMapperNone;\n"
        "\t\t\t\t\t\t\t_options = options; _alignment = page_size; alignment = page_size; capacity = rc; _buffer = gTbZcPool[pi].va;\n"
        "\t\t\t\t\t\t\t_internalFlags |= (kInternalFlagPhysical | kInternalFlagPageSized | kInternalFlagZcContig | kInternalFlagZcPool);\n"
        "\t\t\t\t\t\t\tiomdOptions = (iomdOptions & ~kIOBufferDescriptorMemoryFlags) | (options & kIOBufferDescriptorMemoryFlags) | kIOMemoryAutoPrepare | kIOMemoryPersistent;\n"
        "\t\t\t\t\t\t\tzcAllocated = true;\n"
        "\t\t\t\t\t\t\t__atomic_add_fetch(&gTbZcContigActive, 1u, __ATOMIC_RELAXED);\n"
        "\t\t\t\t\t\t\tbreak;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n"
        "\t// set memory entry cache mode, pageable, purgeable\n"
        "\tiomdOptions |= ((options & kIOMapCacheMask) >> kIOMapCacheShift) << kIOMemoryBufferCacheShift;\n"
        "\tif (zcAllocated) { /* pooled */ } else if (options & kIOMemoryPageable) {",
        "IOBMD pool alloc",
    )
    iobmd_txt = replace_exact(
        iobmd_txt,
        "\t\t} else if (options & kIOMapCacheMask) {\n"
        "\t\t\t// Prefetch each page to put entries into the pmap\n",
        "\t\t} else if ((options & kIOMapCacheMask) && !zcAllocated) {\n"
        "\t\t\t// Prefetch each page to put entries into the pmap\n",
        "IOBMD skip prefault on pooled slot",
    )
    iobmd_txt = replace_exact(
        iobmd_txt,
        "\t\tif (kInternalFlagPhysical & internalFlags) {\n\t\t\tIOKernelFreePhysical(kheap, (mach_vm_address_t) buffer, size);\n",
        "\t\tif (kInternalFlagZcContig & internalFlags) __atomic_sub_fetch(&gTbZcContigActive, 1u, __ATOMIC_RELAXED);\n"
        "\t\tif (kInternalFlagZcPool & internalFlags) {\n"
        "\t\t\tuint64_t poolBasePa = 0; int freePoolIdx = -1;\n"
        "\t\t\tfor (uint32_t pi = 0; pi < kTbZcPoolCount; ++pi) {\n"
        "\t\t\t\tif (gTbZcPool[pi].va == buffer) { poolBasePa = gTbZcPool[pi].pa; freePoolIdx = (int)pi; break; }\n\t\t\t}\n"
        "\t\t\tbool isNC = (poolBasePa != 0ULL) && (pmap_cache_attributes((ppnum_t)atop(poolBasePa)) != VM_WIMG_DEFAULT);\n"
        "\t\t\tvolatile uint64_t *zp = (volatile uint64_t *)buffer;\n"
        "\t\t\tsize_t nq = (size_t)size >> 3, qi = 0;\n"
        "\t\t\tfor (; qi + 8u <= nq; qi += 8u) { zp[qi]=0; zp[qi+1]=0; zp[qi+2]=0; zp[qi+3]=0; zp[qi+4]=0; zp[qi+5]=0; zp[qi+6]=0; zp[qi+7]=0; }\n"
        "\t\t\tfor (; qi < nq; ++qi) zp[qi] = 0;\n"
        "\t\t\tif (!isNC) flush_dcache64((addr64_t)buffer, (unsigned)size, false);\n"
        "\t\t\t__asm__ volatile(\"dsb sy\" ::: \"memory\");\n"
        "\t\t\tif (freePoolIdx >= 0) {\n"
        "\t\t\t\tif (isNC || (options & kIOMapCacheMask)) {\n"
        "\t\t\t\t\tsize_t npg = (size_t)gTbZcPool[freePoolIdx].size / page_size;\n"
        "\t\t\t\t\tfor (size_t pg = 0; pg < npg; ++pg) pmap_set_cache_attributes((ppnum_t)atop(poolBasePa + (uint64_t)pg * page_size), VM_WIMG_DEFAULT);\n"
        "\t\t\t\t\t__asm__ volatile(\"dsb sy\" ::: \"memory\");\n\t\t\t\t}\n"
        "\t\t\t\t__atomic_store_n(&gTbZcPool[freePoolIdx].clean, 1u, __ATOMIC_RELEASE);\n"
        "\t\t\t\t__atomic_store_n(&gTbZcPool[freePoolIdx].inUse, 0u, __ATOMIC_RELEASE);\n\t\t\t}\n"
        "\t\t} else if (kInternalFlagPhysical & internalFlags) {\n\t\t\tIOKernelFreePhysical(kheap, (mach_vm_address_t) buffer, size);\n",
        "IOBMD non-DC-ZVA free",
    )
    iobmd_obj = save_and_compile("iokit/Kernel/IOBufferMemoryDescriptor.cpp", "iokit/DEVELOPMENT/IOBufferMemoryDescriptor.cpo.json", iobmd_txt)
    dis_free = subprocess.check_output(
        [objdump_bin, "-d", "--disassemble-symbols=__ZN24IOBufferMemoryDescriptor4freeEv", str(iobmd_obj)],
        text=True,
    )
    if "bzero" in dis_free or "dc\tzva" in dis_free:
        raise RuntimeError(f"DC ZVA / bzero found in IOBufferMemoryDescriptor::free()!\n{dis_free}")

    # 17. IOMemoryDescriptor.cpp (non-pageable _memRef setPurgeable compatibility)
    iomd_txt = (xnu_work / "iokit/Kernel/IOMemoryDescriptor.cpp").read_text()
    iomd_txt = replace_exact(
        iomd_txt,
        "\tif (_memRef) {\n\t\terr = super::setPurgeable(newState, oldState);\n\t} else {\n",
        "\tif (_memRef) {\n\t\terr = super::setPurgeable(newState, oldState);\n"
        "\t\tif (err != kIOReturnSuccess && !(kIOMemoryBufferPageable & _flags)) {\n"
        "\t\t\tif (oldState) *oldState = kIOMemoryPurgeableNonVolatile;\n\t\t\terr = kIOReturnSuccess;\n\t\t}\n\t} else {\n",
        "IOMemoryDescriptor setPurgeable",
    )
    save_and_compile("iokit/Kernel/IOMemoryDescriptor.cpp", "iokit/DEVELOPMENT/IOMemoryDescriptor.cpo.json", iomd_txt)

    # 18. osfmk/arm64/cpu.c (tb375fc_psci_audit_and_clean + armcpu_psci_try_idle hook; no CDC)
    cpu_txt = (xnu_work / "osfmk/arm64/cpu.c").read_text()
    cpu_txt = replace_exact(
        cpu_txt,
        "void\ncpu_sleep(void)\n{\n"
        "\tcpu_data_t     *cpu_data_ptr = getCpuDatap();\n",
        "extern int  armcpu_psci_try_idle(uint32_t cpu_num, uint64_t delta_us, void *active_thread_ptr);\n"
        "extern boot_args const_boot_args;\n"
        "extern uint32_t tb375fc_psci_audit_and_clean(uint64_t *low_reset_pa_out, uint64_t *resume_pa_out, uint32_t *sigp_mask_out);\n"
        "uint32_t\ntb375fc_psci_audit_and_clean(uint64_t *low_reset_pa_out, uint64_t *resume_pa_out, uint32_t *sigp_mask_out)\n{\n"
        "\tuint64_t low_pa = (uint64_t)ml_static_vtop((vm_offset_t)&LowResetVectorBase);\n"
        "\tuint64_t res_pa = (uint64_t)ml_static_vtop((vm_offset_t)&resume_idle_cpu);\n"
        "\tif (low_reset_pa_out) *low_reset_pa_out = low_pa;\n"
        "\tif (resume_pa_out) *resume_pa_out = res_pa;\n"
        "\tclean_dcache((vm_offset_t)&LowResetVectorBase, 0x10000, FALSE);\n"
        "\tclean_dcache((vm_offset_t)&ResetHandlerData, sizeof(ResetHandlerData), FALSE);\n"
        "\tclean_dcache((vm_offset_t)&const_boot_args, 0x1000, FALSE);\n"
        "\tclean_dcache((vm_offset_t)CpuDataEntries, sizeof(CpuDataEntries), FALSE);\n"
        "\tuint32_t valid_mask = 0u, sigp_mask = 0u;\n"
        "\tfor (uint32_t i = 0; i < MAX_CPUS && i < 8u; ++i) {\n"
        "\t\tcpu_data_t *cdp = CpuDataEntries[i].cpu_data_vaddr;\n"
        "\t\tif (cdp != NULL && CpuDataEntries[i].cpu_data_paddr != NULL &&\n"
        "\t\t    cdp->cpu_reset_handler == res_pa &&\n"
        "\t\t    cdp->intstack_top != 0 && cdp->excepstack_top != 0) {\n"
        "\t\t\tclean_dcache((vm_offset_t)cdp, sizeof(cpu_data_t), FALSE);\n"
        "\t\t\tvalid_mask |= (1u << i);\n"
        "\t\t\tif (((os_atomic_load(&cdp->cpu_flags, relaxed) & (InitState | StartedState)) == (InitState | StartedState)) &&\n"
        "\t\t\t    ((os_atomic_load(&cdp->cpu_signal, relaxed) & SIGPdisabled) != 0u)) {\n"
        "\t\t\t\tsigp_mask |= (1u << i);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n"
        "\tif (sigp_mask_out) *sigp_mask_out = sigp_mask;\n"
        "\t__builtin_arm_dsb(DSB_SY);\n"
        "\treturn valid_mask;\n"
        "}\n"
        "void\ncpu_sleep(void)\n{\n"
        "\tcpu_data_t     *cpu_data_ptr = getCpuDatap();\n",
        "cpu.c tb375fc_psci_audit_and_clean",
    )
    cpu_txt = replace_exact(
        cpu_txt,
        "\t\t__builtin_arm_dsb(DSB_SY);\n"
        "#if HAS_RETENTION_STATE\n"
        "\t\tarm64_retention_wfi();\n"
        "#else\n"
        "\t\t__builtin_arm_wfi();\n"
        "#endif\n",
        "\t\t__builtin_arm_dsb(DSB_SY);\n"
        "\t\t{\n"
        "\t\t\tuint64_t psci_delta_us = ~0ULL;\n"
        "\t\t\tif (cpu_data_ptr->rtcPop != EndOfAllTime) {\n"
        "\t\t\t\tuint64_t now_abs = mach_absolute_time();\n"
        "\t\t\t\tif (cpu_data_ptr->rtcPop <= now_abs) {\n"
        "\t\t\t\t\tpsci_delta_us = 0ULL;\n"
        "\t\t\t\t} else {\n"
        "\t\t\t\t\tuint64_t delta_ns = 0ULL;\n"
        "\t\t\t\t\tabsolutetime_to_nanoseconds(cpu_data_ptr->rtcPop - now_abs, &delta_ns);\n"
        "\t\t\t\t\tpsci_delta_us = delta_ns / 1000ULL;\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\tif (armcpu_psci_try_idle((uint32_t)cpu_data_ptr->cpu_number, psci_delta_us,\n"
        "\t\t\t    (void *)&cpu_data_ptr->cpu_active_thread) == 0) {\n"
        "#if HAS_RETENTION_STATE\n"
        "\t\t\t\tarm64_retention_wfi();\n"
        "#else\n"
        "\t\t\t\t__builtin_arm_wfi();\n"
        "#endif\n"
        "\t\t\t}\n"
        "\t\t}\n",
        "cpu.c cpu_idle PSCI CPU_SUSPEND hook",
    )
    save_and_compile("osfmk/arm64/cpu.c", "osfmk/DEVELOPMENT/cpu.o.json", cpu_txt)

    print(f"[xnu] Compiled {len(objs)} surgical XNU override objects (0 bzero/dc-zva in IOBMD::free)", flush=True)
    return objs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--framework", type=Path, required=True)
    ap.add_argument("--device", type=Path, required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--data-uuid", required=True)
    ap.add_argument("--os-uuid", required=True)
    ap.add_argument("--systemos-uuid", required=True)
    ap.add_argument("--panel", default="boe", choices=("boe",))
    args = ap.parse_args()

    os.environ["UNIXNU_XNU_ARCH"] = "arm64e"
    os.environ["UNIXNU_IOS_VERSION"] = "27.0"

    framework = args.framework.resolve()
    device = args.device.resolve()
    work = args.work.resolve()
    out_dir = args.out.resolve()
    out_kernel_dir = out_dir / "kernel"
    out_kernel_dir.mkdir(parents=True, exist_ok=True)
    tmp = out_dir / "tmp-v20at-boe"
    tmp.mkdir(parents=True, exist_ok=True)

    tree = work / "tree" if (work / "tree/build/xnu").is_dir() else framework
    obj_dir = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    xnu_work = tree / ".cache/xnu-work"
    fileset_ref = tree / "build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf"
    kc_path = framework / "out/ipsw/24A446/kernelcache.decompressed"
    orig_classes_path = framework / "profiles/os/ipados-27.0.1-24A446/abi/original-classes.json"
    base_macho = obj_dir / "mach.development.bcm2837.unstripped.noctf"

    for p in (obj_dir, xnu_work, fileset_ref, kc_path, orig_classes_path, base_macho):
        if not p.exists():
            raise RuntimeError(f"Required input missing: {p}")

    os.environ["TB375FC_UNIXNU_DIR"] = str(framework)
    os.environ["TB375FC_OBJ_DIR"] = str(obj_dir)
    os.environ["TB375FC_ORIG_CLASSES"] = str(orig_classes_path)
    os.environ["TB375FC_TMP_DIR"] = str(tmp / "stage4-tmp")

    s4 = load_mod("_v20at_stage4", SCRIPT_DIR / "stage4_builder.py")
    assert s4.PRELINK_SLIDE == 0x000001F000000000, f"Unexpected PRELINK_SLIDE: {s4.PRELINK_SLIDE:#x}"
    objdump_bin = s4.llvm_tool("llvm-objdump")
    nm_bin = s4.llvm_tool("llvm-nm")
    deferred_hdr = s4.write_deferred_metaclass_header(tmp / "stage4-tmp")

    # 1. Generate DMCA-clean non-zero firmware placeholders
    ph_dir = tmp / "placeholders"
    ph_dir.mkdir(parents=True, exist_ok=True)
    mali_hdr = ph_dir / "mali_csffw_embedded.h"
    nvt_hdr = ph_dir / "nvt_fw_tm_embedded.h"
    subprocess.run(
        [
            sys.executable, str(SCRIPT_DIR / "patch_fw_const.py"),
            "emit-placeholders", "--panel", args.panel,
            "--mali-header", str(mali_hdr), "--nvt-header", str(nvt_hdr),
        ],
        check=True,
    )
    fw_mod = load_mod("_v20at_patch_fw", SCRIPT_DIR / "patch_fw_const.py")
    orig_classes = json.loads(orig_classes_path.read_text())
    kc = s4.Image(kc_path.read_bytes())

    # 2. Build all 12 driver artifacts
    armcpu_a = build_armcpu_archive(s4, device, tmp, s4.llvm_tool("llvm-ar"), objdump_bin)
    power_o = build_power_obj(s4, device, tmp)
    stubs_a = build_stubs_archive(s4, device, tmp, objdump_bin)
    stor_a = build_storage_archive(s4, framework, device, work, tmp, kc, args.data_uuid, deferred_hdr, objdump_bin)
    aks_a = build_keystore_archive(s4, framework, tmp, deferred_hdr, objdump_bin)
    aes_a = build_software_aes_archive(s4, framework, tmp, kc, deferred_hdr, objdump_bin)
    gop_a = build_gop_archive(s4, framework, device, tmp, kc, orig_classes, deferred_hdr, objdump_bin)
    touch_a = build_touch_archive(s4, device, tmp, ph_dir, kc, orig_classes, deferred_hdr, objdump_bin)
    mali_a = build_mali_archive(s4, framework, device, tmp, ph_dir, kc, deferred_hdr, objdump_bin)
    wifi_a = build_wifi_archive(s4, device, tmp, objdump_bin)
    bl_a = build_backlight_archive(s4, device, tmp, objdump_bin)
    audio_a = build_audio_archive(s4, device, tmp, objdump_bin)

    # 3. Compile surgical XNU overrides
    xnu_objs = build_xnu_overrides(s4, xnu_work, tmp, args.os_uuid, args.systemos_uuid, args.data_uuid, objdump_bin)

    # 4. Link native-ipados27-boe.macho
    link_flags, orig_fl_path, common_objs, orig_archives = extract_link_command(work, obj_dir)
    base_fl = [l for l in orig_fl_path.read_text().splitlines() if l.strip()]
    swapped_objs: set[str] = set()
    new_fl: list[str] = []
    for line in base_fl:
        bn = Path(line).name
        if bn in xnu_objs:
            new_fl.append(str(xnu_objs[bn]))
            swapped_objs.add(bn)
        else:
            new_fl.append(line)
    new_fl.append(str(power_o))
    missing_swaps = set(xnu_objs.keys()) - swapped_objs
    if missing_swaps:
        raise RuntimeError(f"XNU override objects not matched in linkfilelist: {sorted(missing_swaps)}")
    iso_fl = tmp / "link.filelist"
    iso_fl.write_text("\n".join(new_fl) + "\n")

    updated_archives: list[str] = []
    replaced_armcpu = replaced_stubs = replaced_stor = False
    for tok in orig_archives:
        if tok.endswith("/libArmCpu.a") or tok.endswith("libArmCpu.a"):
            updated_archives.append("-Wl,-force_load," + str(armcpu_a))
            replaced_armcpu = True
        elif tok.endswith("/libTb375fcStubs.a") or tok.endswith("libTb375fcStubs.a"):
            updated_archives.append("-Wl,-force_load," + str(stubs_a))
            replaced_stubs = True
        elif tok.endswith("/libTb375fcStorage.a") or tok.endswith("libTb375fcStorage.a"):
            updated_archives.append("-Wl,-force_load," + str(stor_a))
            replaced_stor = True
        else:
            updated_archives.append(tok)
    if not (replaced_armcpu and replaced_stubs and replaced_stor):
        raise RuntimeError(
            f"Archive replacement failed: armcpu={replaced_armcpu} stubs={replaced_stubs} stor={replaced_stor} "
            f"orig_archives={orig_archives}"
        )
    for arc in (aks_a, aes_a, gop_a, touch_a, mali_a, wifi_a, bl_a, audio_a):
        updated_archives.append("-Wl,-force_load," + str(arc))

    out_macho = tmp / "native-ipados27-boe.macho"
    link_cmd = [*link_flags, "-Wl,-filelist," + str(iso_fl), *common_objs, "-o", str(out_macho), *updated_archives]
    link_log = tmp / "link.log"
    with link_log.open("w") as lf:
        r = subprocess.run(link_cmd, cwd=obj_dir, stdout=lf, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError("Kernel link failed:\n" + link_log.read_text()[-6000:])

    ref_mi = mod_init_sizes(objdump_bin, base_macho)
    cur_mi = mod_init_sizes(objdump_bin, out_macho)
    if not (len(cur_mi) == len(ref_mi) and cur_mi[1:] == ref_mi[1:] and cur_mi[0] == ref_mi[0] + 8):
        raise RuntimeError(f"Unexpected __mod_init_func layout: {ref_mi} -> {cur_mi} (expected +8 on [0])")
    print(f"[link] PASS: {out_macho.name} ({out_macho.stat().st_size:,} B, __mod_init_func={ref_mi}->{cur_mi})", flush=True)

    # 5. Seal native kernel before prelink
    seal_py = framework / "scripts/seal-source-crypto-kernel.py"
    seal_env = dict(os.environ, UNIXNU_XNU_ARCH="arm64e")
    subprocess.run([sys.executable, str(seal_py), str(out_macho)], env=seal_env, check=True)

    # 6. Two-pass XnuPrelink emission
    profile = tomllib.loads((framework / "profiles/os/ipados-27.0.1-24A446/profile.toml").read_text())
    spec = profile["kernel"]["prelink"]
    native_img = s4.Image(out_macho.read_bytes())
    dyn_syms = collect_syms(native_img, {"_thread_tid", "_thread_set_allocation_name"})
    if len(dyn_syms) != 2:
        raise RuntimeError(f"Missing _thread_tid / _thread_set_allocation_name: {dyn_syms}")

    out_fileset = tmp / "ipados27-boe-fileset.macho"
    out_report = tmp / "ipados27-boe-fileset.json"
    map_path = tmp / "ipados27-boe-fileset.map.json"
    pcmd = [
        sys.executable, str(framework / "kits/XnuPrelink/emit_prelink.py"),
        "--kernel", str(out_macho),
        "--prelinked", str(kc_path),
        f"--slide={spec['slide']}",
    ]
    for rname in spec["roots"]:
        pcmd.extend(["--root", rname])
    pcmd.extend([
        "--early-security-init", spec["early_security_init"],
        "--fileset-reference", str(fileset_ref),
        "--allow-missing",
        "--output", str(out_fileset),
    ])
    for p in (out_fileset, out_report, map_path):
        p.unlink(missing_ok=True)
    with (tmp / "prelink-pass1.log").open("w") as lf:
        subprocess.run(pcmd, cwd=tmp, stdout=lf, stderr=subprocess.STDOUT, check=True)

    m = json.loads(map_path.read_text())
    m["functions"][THREAD_TID_ORIG_VA] = {
        "native": hex(dyn_syms["_thread_tid"]), "name": "_thread_tid", "addend": 0, "how": "reviewed-thread-tid",
    }
    m["functions"][THREAD_SET_ALLOC_NAME_ORIG_VA] = {
        "native": hex(dyn_syms["_thread_set_allocation_name"]), "name": "_thread_set_allocation_name", "addend": 0,
        "how": "reviewed-thread-set-allocation-name",
    }
    map_path.write_text(json.dumps(m, indent=2) + "\n")
    out_fileset.unlink(missing_ok=True)
    with (tmp / "prelink.log").open("w") as lf:
        subprocess.run(pcmd, cwd=tmp, stdout=lf, stderr=subprocess.STDOUT, check=True)

    # 7. Seal final fileset kernel
    subprocess.run([sys.executable, str(seal_py), str(out_fileset)], env=seal_env, check=True)

    # 8. Verification gates
    report = json.loads(out_report.read_text())
    policy = json.loads((framework / "scripts/policies/ipados-27.0.1-24A446/prelink-regression.json").read_text())
    slide = int(report["collection_slide"], 16)
    exceeded = []
    for kind in ("missing", "stubbed"):
        for owner, targets in report[kind].items():
            for target, count in targets.items():
                orig = hex((int(target, 16) - slide) & ((1 << 64) - 1))
                allowed = policy[kind].get(owner, {}).get(orig, 0)
                if count > allowed:
                    exceeded.append((kind, owner, orig, count, allowed))
    if exceeded:
        raise RuntimeError(f"Prelink regression policy exceeded: {exceeded}")

    required = {
        "_native_source_storage_start", "_native_source_root_policies_load",
        "_native_verified_block_manifest_sha384", "_native_verified_block_root_authorized",
        "_native_verified_block_volume_device", "_native_owner_publish_boot_manifest",
        "_native_owner_cache_checkpoint", "_native_ram_block_volume_seed",
        "_native_ufs_store_open", "_native_ufs_store_write", "_native_ufs_store_write_cached",
        "_native_ufs_store_sync", "_tb375fc_ufs_set_write_window",
        "__ZN10Tb375fcUfs10gMetaClassE", "__ZN14NativeRamBlock10gMetaClassE",
        "__ZN6ArmCpu10gMetaClassE", "__ZN17AppleSmartBattery10gMetaClassE",
        "_tb375fc_software_aes_late_start", "_tb375fc_keystore_late_start",
        "_tb375fc_touch_probe", "__ZTV15Tb375fcTouchHid",
        "_tb375fc_buttons_probe", "__ZTV17Tb375fcButtonsHid",
        "_tb375fc_backlight_probe",
        "_tb375fc_mali_probe", "_tb375fc_mali_ws_submitted_seq", "_tb375fc_mali_wait_ws_seq",
        "__ZTV14AGXAccelerator",
        "_tb375fc_wifi_probe", "_tb375fc_wifinet_start",
        "_tb375fc_bluetooth_probe",
        "_tb375fc_audio_probe", "_sheng_audio_service_start",
        "_native_legacy_display_late_probe",
        "_OSKextLockForModLoad",
    }
    linked = collect_syms(native_img, required)
    if linked.keys() != required:
        raise RuntimeError(f"Missing required symbols: {sorted(required - linked.keys())}")
    forbidden = collect_syms(native_img, {"_tb375fc_cdc_flush_now", "_tb375fc_km_try_cinput", "_mtu3_bulk_out_arm"})
    if forbidden:
        raise RuntimeError(f"Unexpected CDC symbols linked: {sorted(forbidden.keys())}")

    # Static va47 + ml_default_jop_pid=1 machine-code audit
    fs_bytes = out_fileset.read_bytes()
    segs = []
    off = 32
    for _ in range(struct.unpack_from("<I", fs_bytes, 16)[0]):
        cid, sz = struct.unpack_from("<II", fs_bytes, off)
        if cid == 0x19:
            _, va, vs, fo, fz = struct.unpack_from("<16sQQQQ", fs_bytes, off + 8)
            if fz:
                segs.append((va, vs, fo, fz))
        off += sz

    def va_to_fo(va: int) -> int:
        for vm, vs, fo, fz in segs:
            if vm <= va < vm + min(vs, fz):
                return fo + (va - vm)
        raise ValueError(f"VA {va:#x} not mapped")

    dsyms = nm_syms_map(out_fileset, nm_bin)
    u_ins = struct.unpack_from("<III", fs_bytes, va_to_fo(dsyms["_pmap_user_va_bits"]))
    k_ins = struct.unpack_from("<III", fs_bytes, va_to_fo(dsyms["_pmap_kernel_va_bits"]))
    j_ins = struct.unpack_from("<III", fs_bytes, va_to_fo(dsyms["_ml_default_jop_pid"]))
    assert u_ins == (0xD503245F, 0x528005E0, 0xD65F03C0), f"user_va_bits!=47: {[hex(x) for x in u_ins]}"
    assert k_ins == (0xD503245F, 0x528004C0, 0xD65F03C0), f"kernel_va_bits!=38: {[hex(x) for x in k_ins]}"
    assert j_ins in (
        (0xD503245F, 0x52800020, 0xD65F03C0),  # bti c; mov w0, #1; ret
        (0xD503245F, 0xD2800020, 0xD65F03C0),  # bti c; mov x0, #1; ret
    ), f"ml_default_jop_pid!=1: {[hex(x) for x in j_ins]}"
    attr_fo = va_to_fo(dsyms["_pmap_pt_attr_4k_user"])
    assert struct.unpack_from("<III", fs_bytes, attr_fo + 64) == (0, 1, 3)
    assert 0x00007FFFFFFFFFFF in struct.unpack_from("<16Q", fs_bytes, attr_fo)

    # Verify BOTH deterministic firmware placeholders appear EXACTLY once
    mali_ph = fw_mod.generate_placeholder(fw_mod.MALI_SIZE, fw_mod.MALI_MAGIC_PREFIX, fw_mod.MALI_SEED_TAG, fw_mod.MALI_ZERO_REMAP)
    nvt_ph = fw_mod.generate_placeholder(fw_mod.NVT_SIZE, fw_mod.NVT_MAGIC_PREFIX, fw_mod.NVT_SEED_TAG, fw_mod.NVT_ZERO_REMAP)
    m_off = fw_mod._find_unique(fs_bytes, mali_ph, "mali_csffw")
    n_off = fw_mod._find_unique(fs_bytes, nvt_ph, "novatek_ts_fw")

    # Verify all three volume UUIDs (OS, SystemOS, Data) are embedded in the final fileset kernel
    for label, val in (("os_uuid", args.os_uuid), ("systemos_uuid", args.systemos_uuid), ("data_uuid", args.data_uuid)):
        if val.encode("ascii") not in fs_bytes:
            raise RuntimeError(f"Expected {label} {val} missing from final fileset kernel")

    # Verify v20at-boe-r2 stability & audit markers + permanent SIGPdisabled assertion fix
    for marker in (b"com.apple.watchdogd", b"com.apple.siriactionsd", b"[REBOOT-AUDIT]", b"TB375FC-POLICY:"):
        if marker not in fs_bytes:
            raise RuntimeError(f"Expected marker {marker!r} missing from final fileset kernel")
    if "_assert_ml_cpu_signal_is_enabled" not in dsyms:
        raise RuntimeError("_assert_ml_cpu_signal_is_enabled missing from final fileset kernel")
    if "_assert_ml_cpu_signal_is_enabled.__desc_3U" in dsyms:
        raise RuntimeError("_assert_ml_cpu_signal_is_enabled.__desc_3U still present (cpu_common.c SIGPdisabled race assert not removed)")

    subprocess.run(
        [sys.executable, str(framework / "drivers/DarwinBoot/Test/test-kernel-parser.py"), str(out_fileset)],
        check=True,
    )

    shutil.copy2(out_fileset, out_kernel_dir / "kernel.macho")
    shutil.copy2(out_report, out_kernel_dir / "kernel.json")
    shutil.copy2(map_path, out_kernel_dir / "kernel.map.json")
    summary = {
        "kernel_bytes": (out_kernel_dir / "kernel.macho").stat().st_size,
        "kernel_sha256": sha256_file(out_kernel_dir / "kernel.macho"),
        "panel": args.panel,
        "os_volume_uuid": args.os_uuid,
        "systemos_volume_uuid": args.systemos_uuid,
        "data_volume_uuid": args.data_uuid,
        "mali_placeholder_offset": m_off,
        "nvt_placeholder_offset": n_off,
        "owner_key_sha256": EXPECTED_OWNER_KEY_SHA256,
        "prelink_exceeded": 0,
        "missing_count": sum(len(v) for v in report["missing"].values()),
        "stubbed_count": sum(len(v) for v in report["stubbed"].values()),
    }
    (out_kernel_dir / "build-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"PASS: v20at BOE kernel built & verified ({summary['kernel_bytes']:,} B, sha256={summary['kernel_sha256']})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
