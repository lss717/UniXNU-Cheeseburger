#!/usr/bin/env python3
"""Offline R2.40 audit: endian/runtime-hash fixes, final image and artifact checks."""
from __future__ import annotations
import argparse, hashlib, json, lzma, struct, zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
RUN_REL = Path("img/ab-runs/r240-ebs-fix-20261231")
A_FD_REL = Path("img/ab-runs/r231b-uefi-main-ab-20261231/A-main/MSM8998PKG_UEFI.fd")
FALLBACK_REL = Path("img/ab-runs/r232a-boot-main-a7faf4cb-20261231/boot/cheeseburger-r232a-A-main-d5b4390f.img")
TEMPLATE_REL = Path("img/ab-runs/r232a-boot-main-a7faf4cb-20261231/template/cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img")
PROPERTY_CAPTURE = b"unixnu,rpm-ebs-capture-v1"
PROPERTY_STATUS = b"unixnu,rpm-ebs-status-v1"
EXPECTED = {
    "boot_img": "442dfe5854f9dc587519265fd2efaa441bb98f058b1a81c564d402a19cc903d4",
    "payload": "dfe296ade54294fd1dc9dd37b0d7bf25b503eae88db490a67466f1000e9da9f2",
    "payload_kernel": "799ebd9b1297c2e1e4db76b9f95f6dc331d8d30664ef5af4f45e2c4723d68528",
    "adt": "930f4df33922228428f7e6baaad0943f7417793776aa4c13b67091dc5d259673",
    "fd": "451e202819666113842d3abac5b363afc61d0a21ed676af81e665cf8a788753a",
    "dxecore": "b9007543231b1757b7da8601455a61b0220806fbdc2e372e976de8c0c2f99df6",
    "fallback": "d363ff96c6252958572ddbc54b01a66633f7c3792fbec8aaa28f6ab2fd4aab89",
}
DALSYS_SHA = "af43ce1190b8c4520e7f2a6a16f2119d837d1eaefeada1dbbd1c0b066e9c3673"
NPA_SHA = "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5"
GLINK_SHA = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
A_FD_SHA = "d5b4390fcc6c0aadb6f34ff7e21b7ad8a1b2ac57f853dfa13484ef8936847182"


def sha(b): return hashlib.sha256(b).hexdigest()
def u16(b, off): return int.from_bytes(b[off:off+2], "little")
def u32(b, off): return int.from_bytes(b[off:off+4], "little")
def u64(b, off): return int.from_bytes(b[off:off+8], "little")

def parse_sections(payload):
    pos=0; out=[]
    while pos+4 <= len(payload):
        size=int.from_bytes(payload[pos:pos+3],"little"); typ=payload[pos+3]; hdr=4
        if size==0xffffff: size=struct.unpack_from("<I",payload,pos+4)[0]; hdr=8
        if size<hdr or pos+size>len(payload): raise ValueError("bad section")
        out.append((pos,size,typ,payload[pos+hdr:pos+size])); pos+=((size+3)//4)*4
    return out

def extract_inner(fd):
    outer_off=0x8000
    outer_len=u64(fd,outer_off+0x20); outer_hlen=u16(fd,outer_off+0x30)
    q=outer_off+outer_hlen; end=outer_off+outer_len; files=[]
    while q+24<=end:
        h=fd[q:q+24]
        if h in (b"\xff"*24,b"\x00"*24): break
        size=int.from_bytes(h[20:23],"little"); files.append((q,h[18],size)); q+=((size+7)//8)*8
    comp=next(x for x in files if x[1]==0x0b)
    cdata=fd[comp[0]+24:comp[0]+comp[2]]
    secs=parse_sections(cdata); gs=secs[0]
    data_off=u16(cdata,20)
    inner=lzma.decompress(cdata[data_off:gs[1]], format=lzma.FORMAT_ALONE)
    fvh=inner.find(b"_FVH"); off=fvh-0x28
    ln=u64(inner,off+0x20); hlen=u16(inner,off+0x30)
    q=off+hlen; end=off+ln; mods=[]
    while q+24<=end:
        h=inner[q:q+24]
        if h in (b"\xff"*24,b"\x00"*24): break
        size=int.from_bytes(h[20:23],"little")
        if size<24 or q+size>end: break
        mods.append((h[:16].hex(), q, size)); q+=((size+7)//8)*8
    return inner, mods

def module_pe(inner, mods, guid):
    for g,q,size in mods:
        if g!=guid: continue
        payload=inner[q+24:q+size]
        try: secs=parse_sections(payload)
        except Exception: return None
        for _,_,typ,body in secs:
            if typ in (0x10,0x12) and body[:2]==b"MZ": return body
    return None

def pe_text_section(image):
    if len(image)<0x40 or image[:2]!=b"MZ": raise ValueError("not PE")
    pe=u32(image,0x3c)
    if image[pe:pe+4]!=b"PE\x00\x00" or u16(image,pe+4)!=0xaa64 or u16(image,pe+24)!=0x20b:
        raise ValueError("not aarch64 PE32+")
    nsec=u16(image,pe+6); opt=u16(image,pe+20); image_size=u32(image,pe+24+56)
    sec=pe+24+opt
    for i in range(nsec):
        q=sec+i*40
        if image[q:q+5]==b".text":
            vs=u32(image,q+8); va=u32(image,q+12); raw=u32(image,q+16)
            size=vs or raw
            if size==0 or va+size>image_size or va+size>len(image): raise ValueError("bad .text")
            return va,size,image_size
    raise ValueError("no .text")

def adversarial_real_a_model(a_inner, a_mods):
    npa=module_pe(a_inner,a_mods,"d1f429cb377f9246a41693e82e219711")
    glink=module_pe(a_inner,a_mods,"eba74279d5b72e4eb908831e4de55b58")
    dalsys=module_pe(a_inner,a_mods,"60d19b8e84b1df1194e20800200c9a66")
    assert sha(npa)==NPA_SHA and sha(glink)==GLINK_SHA and sha(dalsys)==DALSYS_SHA
    npa_entry_bytes=npa[0x1548:0x154c]
    glink_entry_bytes=glink[0x1464:0x1468]
    npa_word=u32(npa_entry_bytes,0); glink_word=u32(glink_entry_bytes,0)
    runtime=bytearray(npa)
    runtime[0x18c00:0x18c08]=(0x123456789abcdef0).to_bytes(8,"little")
    runtime[0x189c8:0x189d0]=(0x0000000077e00000).to_bytes(8,"little")
    va,size,image_size=pe_text_section(npa)
    raw_whole=sha(npa); runtime_whole=sha(runtime)
    raw_text=sha(npa[va:va+size]); runtime_text=sha(bytes(runtime[va:va+size]))
    tampered=bytearray(runtime); tampered[va]^=1; tampered_text=sha(bytes(tampered[va:va+size]))
    return {
        "npa_entry_bytes":npa_entry_bytes.hex(),
        "npa_entry_word_le":f"0x{npa_word:08x}",
        "old_bug_constant":"0xfd7bbfa9",
        "old_constant_would_match": npa_word==0xfd7bbfa9,
        "glink_entry_bytes":glink_entry_bytes.hex(),
        "glink_entry_word_le":f"0x{glink_word:08x}",
        "text_va":va,"text_size":size,"pe_image_size":image_size,
        "file_whole_sha":raw_whole,"runtime_whole_sha":runtime_whole,
        "runtime_whole_differs_from_file":runtime_whole!=raw_whole,
        "file_text_sha":raw_text,"runtime_text_sha":runtime_text,
        "runtime_text_same":raw_text==runtime_text,
        "tampered_text_sha":tampered_text,"tampered_text_differs":tampered_text!=raw_text,
    }

def audit(workspace, repo):
    run=workspace/RUN_REL
    a_fd=(workspace/A_FD_REL).read_bytes()
    assert sha(a_fd)==A_FD_SHA
    a_inner,a_mods=extract_inner(a_fd)
    model=adversarial_real_a_model(a_inner,a_mods)
    fd=(run/"firmware/MSM8998PKG_UEFI.fd").read_bytes()
    inner,mods=extract_inner(fd)
    dxe=module_pe(inner,mods,"7fcba2d6186a2f4eb43b9920a733700a")
    npa=module_pe(inner,mods,"d1f429cb377f9246a41693e82e219711")
    glink=module_pe(inner,mods,"eba74279d5b72e4eb908831e4de55b58")
    dalsys=module_pe(inner,mods,"60d19b8e84b1df1194e20800200c9a66")
    built=(run/"firmware/DxeCore-r240.efi").read_bytes()
    boot=(run/"cheeseburger-r240-A-rebs.img").read_bytes()
    fields=struct.unpack_from("<8s10I",boot,0)
    kernel_size,_,ramdisk_size,_,_,_,_,page,version,_=fields[1:]
    page=int(page); version=int(version)
    ksec=boot[page:page+kernel_size]
    d=zlib.decompressobj(16+zlib.MAX_WBITS); unpacked_fd=d.decompress(ksec); dtb=d.unused_data
    template=(workspace/TEMPLATE_REL).read_bytes()
    pj=json.loads((run/"payload.json").read_text(encoding="utf-8"))
    args=pj["kernel_args"].split()
    kernel=(run/"r240.kernel").read_bytes(); adt=(run/"r240.adt").read_bytes()
    def placeholder(name, length):
        idx=adt.find(name)
        if idx<0: return None
        n=int.from_bytes(adt[idx+32:idx+36],"little")
        return {"offset":idx,"length":n,"all_zero":not any(adt[idx+36:idx+36+n])}
    li=adt.find(b"unixnu-log")
    unixnu_log={}
    if li>=0:
        seg=adt[li:li+240]
        for key in (b"debug",b"sinks",b"serial"):
            j=seg.find(key)
            unixnu_log[key.decode()]=int.from_bytes(seg[j+36:j+40],"little") if j>=0 else None
    dis=(run/"disassembly-evidence.txt").read_text(encoding="utf-8",errors="replace")
    glue=(repo/"tools/rpm-trace-probe/uefi-r240/rpm_ebs_dxe_glue.h").read_text(encoding="utf-8",errors="replace")
    image_hdr=(repo/"drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsImage.h").read_text(encoding="utf-8",errors="replace")
    fl=(run/"fd-build.log").read_text(encoding="utf-8",errors="replace")
    fvmain_line=next((x for x in fl.splitlines() if "FVMAIN [" in x),None)
    compact_line=next((x for x in fl.splitlines() if "FVMAIN_COMPACT [" in x),None)
    out={
        "scope":"R2.40 offline endian/runtime-hash fix, staged status and final A diagnostic image",
        "expected":EXPECTED,"adversarial_real_a_model":model,
        "source":{
            "glue_uses_a9bf7bfd": "RPM_EBS_NPA_ENTRY_WORD" in glue,
            "glue_has_old_fd7bbfa9": "0xfd7bbfa9" in glue.lower(),
            "image_header_correct_word": "0xa9bf7bfdu" in image_hdr,
            "image_header_glink_word": "0x14000dedu" in image_hdr,
        },
        "fd":{
            "bytes":len(fd),"sha256":sha(fd),"matches":sha(fd)==EXPECTED["fd"],
            "modules":len(mods),"a_modules":len(a_mods),
            "same_guid_order":[m[0] for m in mods]==[m[0] for m in a_mods],
            "dalsys_unchanged":sha(dalsys)==DALSYS_SHA,"npa_unchanged":sha(npa)==NPA_SHA,
            "glink_unchanged":sha(glink)==GLINK_SHA,
            "dxecore_bytes":len(dxe),"dxecore_sha256":sha(dxe),
            "dxecore_matches":sha(dxe)==EXPECTED["dxecore"],
            "dxecore_matches_built":sha(built)==sha(dxe),
            "expected_image_hashes_embedded": all(
                bytes.fromhex(h) in dxe for h in (NPA_SHA[:16], GLINK_SHA[:16], DALSYS_SHA[:16])),
            "protocol_guid": bytes.fromhex("6e5f8b1c2a4d3b4f9e773a22c15b6107") in dxe,
        },
        "boot":{
            "bytes":len(boot),"sha256":sha(boot),"matches":sha(boot)==EXPECTED["boot_img"],
            "template_bytes":len(template),"template_margin":len(template)-len(boot),"fits":len(boot)<=len(template),
            "kernel_section_bytes":kernel_size,"fd_sha256":sha(unpacked_fd),"fd_matches":sha(unpacked_fd)==sha(fd),
            "dtb_bytes":len(dtb),"page_size":page,"header_version":version,
        },
        "payload":{
            "sha256":sha((run/"payload.img").read_bytes()),"matches":sha((run/"payload.img").read_bytes())==EXPECTED["payload"],
            "kernel_sha256":pj["kernel_sha256"],"payload_kernel_sha256":pj["payload_kernel_sha256"],
            "dtb_sha256":pj["adt_sha256"],"args_bytes_with_nul":pj["kernel_args_bytes_with_nul"],
            "args_limit":pj["kernel_args_limit_bytes"],
            "has_cufsroot":"cufsroot=1" in args,"has_offline_scaler":"offline-scaler-cpu=1" in args,
            "has_cb_rebs":"cb-rebs=1" in args,"arg_count":len(args),"unique_arg_count":len(set(args)),
            "debug_log":unixnu_log,
        },
        "kernel":{"sha256":sha(kernel),"matches":sha(kernel)==EXPECTED["payload_kernel"],
                  "has_cb_rebs":b"CB-REBS" in kernel,"has_capture_property":PROPERTY_CAPTURE in kernel,
                  "has_status_property":PROPERTY_STATUS in kernel,"has_config_error":b"config-error" in kernel},
        "adt":{"sha256":sha(adt),"matches":sha(adt)==EXPECTED["adt"],
               "capture_placeholder":placeholder(PROPERTY_CAPTURE,4608),
               "status_placeholder":placeholder(PROPERTY_STATUS,96),"unixnu_log":unixnu_log},
        "disassembly":{
            "npa_correct_compare": "mov\tw10, #0x7bfd" in dis and "movk\tw10, #0xa9bf, lsl #16" in dis,
            "glink_correct_compare": "mov\tw10, #0xded" in dis and "movk\tw10, #0x1400, lsl #16" in dis,
            "old_compare_absent": ("0xfd7b" not in dis and "#0xbfa9" not in dis),
            "begin_finish_calls": "RpmEbsR239BeginEbs" in dis and "RpmEbsR239FinishEbs" in dis,
            "load_unload_hooks": "RpmEbsR239ObserveLoadedImage" in dis and "RpmEbsR239ObserveUnloadedImage" in dis,
            "alloc_hook": "RpmEbsR239AllocHook" in dis,
        },
        "fvmain_line":fvmain_line,"compact_line":compact_line,
        "fallback":{"sha256":sha((workspace/FALLBACK_REL).read_bytes()) if (workspace/FALLBACK_REL).is_file() else None},
    }
    out["all_checks"]=bool(
        model["npa_entry_word_le"]=="0xa9bf7bfd" and model["old_constant_would_match"] is False and
        model["glink_entry_word_le"]=="0x14000ded" and model["runtime_whole_differs_from_file"] and
        model["runtime_text_same"] and model["tampered_text_differs"] and
        out["source"]["glue_uses_a9bf7bfd"] and not out["source"]["glue_has_old_fd7bbfa9"] and
        out["source"]["image_header_correct_word"] and out["source"]["image_header_glink_word"] and
        out["fd"]["matches"] and out["fd"]["modules"]==81 and out["fd"]["same_guid_order"] and
        out["fd"]["dalsys_unchanged"] and out["fd"]["npa_unchanged"] and out["fd"]["glink_unchanged"] and
        out["fd"]["dxecore_matches"] and out["fd"]["dxecore_matches_built"] and
        out["fd"]["expected_image_hashes_embedded"] and out["fd"]["protocol_guid"] and
        out["boot"]["matches"] and out["boot"]["fits"] and out["boot"]["fd_matches"] and out["boot"]["dtb_bytes"]>0 and
        out["payload"]["matches"] and out["payload"]["has_cufsroot"] and out["payload"]["has_offline_scaler"] and
        out["payload"]["has_cb_rebs"] and out["payload"]["args_bytes_with_nul"]<=1024 and
        out["payload"]["arg_count"]==out["payload"]["unique_arg_count"] and
        out["kernel"]["matches"] and out["kernel"]["has_cb_rebs"] and out["kernel"]["has_capture_property"] and
        out["kernel"]["has_status_property"] and not out["kernel"]["has_config_error"] and
        out["adt"]["matches"] and out["adt"]["capture_placeholder"] and out["adt"]["capture_placeholder"]["length"]==4608 and
        out["adt"]["capture_placeholder"]["all_zero"] and out["adt"]["status_placeholder"] and
        out["adt"]["status_placeholder"]["length"]==96 and out["adt"]["status_placeholder"]["all_zero"] and
        out["adt"]["unixnu_log"]=={"debug":1,"sinks":2,"serial":1} and
        all(out["disassembly"].values()) and out["fvmain_line"] is not None and out["compact_line"] is not None and
        out["fallback"]["sha256"]==EXPECTED["fallback"])
    return out

if __name__=="__main__":
    ap=argparse.ArgumentParser(); ap.add_argument("--write",action="store_true"); args=ap.parse_args()
    r=audit(WORKSPACE,ROOT)
    text=json.dumps(r,indent=2)+"\n"
    if args.write:
        p=WORKSPACE/RUN_REL/"r240-preflight.json"; p.write_text(text,encoding="utf-8",newline="\n"); print("wrote",p,sha(p.read_bytes()))
    else: print(text)
    raise SystemExit(0 if r["all_checks"] else 2)
