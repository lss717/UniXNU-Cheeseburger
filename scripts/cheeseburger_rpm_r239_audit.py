#!/usr/bin/env python3
"""Offline R2.39 preflight audit for the A + tracker/EBS capture diagnostic image."""
from __future__ import annotations
import argparse, hashlib, json, lzma, struct, zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
RUN_REL = Path("img/ab-runs/r239-ebs-diagnostic-20261231")
A_FD_REL = Path("img/ab-runs/r231b-uefi-main-ab-20261231/A-main/MSM8998PKG_UEFI.fd")
FALLBACK_REL = Path("img/ab-runs/r232a-boot-main-a7faf4cb-20261231/boot/cheeseburger-r232a-A-main-d5b4390f.img")
TEMPLATE_REL = Path("img/ab-runs/r232a-boot-main-a7faf4cb-20261231/template/cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img")
EXPECTED = {
    "boot_img": "58915470b5c408edccc93d0efcb7a238c75d78212f37a71c6ef6ec0d7cb3e24f",
    "payload": "21c325a16afaedb27f46c12aa37b00274224a7b286001f4705c57272df6abf0c",
    "payload_kernel": "66c097cb3ae0ef87c9de3400e8f9a896391ab406c65e2e2f3fb8ed2a647e88f1",
    "adt": "b57df701ed2458a2d75369b8fa514f22bd08ced66065f9176f9cb91602cd7b97",
    "fd": "97fee6a85f715e65fe8619a182e3a3a9c69e3e5cecac63cb6290b09269f5e68c",
    "dxecore": "729414c98563322cb3aaa73a4a48e1d0ac02c484f50e3dc178a56cc74d80e289",
    "fallback": "d363ff96c6252958572ddbc54b01a66633f7c3792fbec8aaa28f6ab2fd4aab89",
}
NPA_SHA = "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5"
GLINK_SHA = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
A_FD_SHA = "d5b4390fcc6c0aadb6f34ff7e21b7ad8a1b2ac57f853dfa13484ef8936847182"


def sha(b): return hashlib.sha256(b).hexdigest()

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
    outer_len=struct.unpack_from("<Q",fd,outer_off+0x20)[0]
    outer_hlen=struct.unpack_from("<H",fd,outer_off+0x30)[0]
    q=outer_off+outer_hlen; end=outer_off+outer_len; files=[]
    while q+24<=end:
        h=fd[q:q+24]
        if h in (b"\xff"*24,b"\x00"*24): break
        size=int.from_bytes(h[20:23],"little"); files.append((q,h[18],size)); q+=((size+7)//8)*8
    comp=next(x for x in files if x[1]==0x0b)
    cdata=fd[comp[0]+24:comp[0]+comp[2]]
    secs=parse_sections(cdata); gs=secs[0]
    data_off=struct.unpack_from("<H",cdata,20)[0]
    inner=lzma.decompress(cdata[data_off:gs[1]], format=lzma.FORMAT_ALONE)
    fvh=inner.find(b"_FVH"); off=fvh-0x28
    ln=struct.unpack_from("<Q",inner,off+0x20)[0]; hlen=struct.unpack_from("<H",inner,off+0x30)[0]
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

def audit(workspace, repo):
    run=workspace/RUN_REL
    out={"scope":"R2.39 A + DxeCore allocation tracker / EBS capture diagnostic preflight (offline)",
         "checks":{},"expected":EXPECTED}
    boot=(run/"cheeseburger-r239-A-rebs.img").read_bytes()
    out["boot"]={"bytes":len(boot),"sha256":sha(boot),"matches":sha(boot)==EXPECTED["boot_img"]}
    fields=struct.unpack_from("<8s10I",boot,0)
    kernel_size,_,ramdisk_size,_,_,_,_,page,version,_=fields[1:]
    version=int(version); page=int(page)
    ksec=boot[page:page+kernel_size]
    d=zlib.decompressobj(16+zlib.MAX_WBITS)
    fd=d.decompress(ksec)
    dtb=d.unused_data
    out["boot_kernel_section"]={"bytes":kernel_size,"sha256":sha(ksec),"fd_sha256":sha(fd),"dtb_bytes":len(dtb),
                                "fd_matches":sha(fd)==EXPECTED["fd"],"version":version,"page":page}
    out["template_fit"]={"template_bytes":(workspace/TEMPLATE_REL).stat().st_size,"fits":len(boot)<=(workspace/TEMPLATE_REL).stat().st_size}
    inner,mods=extract_inner(fd)
    a_inner,a_mods=extract_inner((workspace/A_FD_REL).read_bytes())
    out["fd"]={"bytes":len(fd),"sha256":sha(fd),"modules":len(mods),"a_modules":len(a_mods),
               "same_guid_order": [m[0] for m in mods]==[m[0] for m in a_mods],
               "npa_unchanged": module_pe(inner,mods,"d1f429cb377f9246a41693e82e219711").hex() and sha(module_pe(inner,mods,"d1f429cb377f9246a41693e82e219711"))==NPA_SHA,
               "glink_unchanged": sha(module_pe(inner,mods,"eba74279d5b72e4eb908831e4de55b58"))==GLINK_SHA}
    dxe=module_pe(inner,mods,"7fcba2d6186a2f4eb43b9920a733700a")
    out["fd"]["dxecore_bytes"]=len(dxe); out["fd"]["dxecore_sha256"]=sha(dxe); out["fd"]["dxecore_matches"]=sha(dxe)==EXPECTED["dxecore"]
    built=(run/"firmware/DxeCore-r239.efi").read_bytes()
    out["dxecore_matches_built"]=sha(built)==sha(dxe)
    out["dxecore_signatures"]={
        "protocol_guid": bytes.fromhex("6e5f8b1c2a4d3b4f9e773a22c15b6107") in dxe,
        "npa_hash": bytes.fromhex("c5b1549fc0430671bece73c5d4f0f2e0") in dxe,
        "glink_hash": bytes.fromhex("7937a8bba87276ff7a14ef2faa4f0ac9") in dxe,
    }
    out["darwinboot_property_in_fd"]= b"unixnu,rpm-ebs-capture-v1" in inner
    pj=json.loads((run/"payload.json").read_text(encoding="utf-8"))
    args=pj["kernel_args"]
    out["payload"]={"sha256":sha((run/"payload.img").read_bytes()),"matches":sha((run/"payload.img").read_bytes())==EXPECTED["payload"],
                    "args_bytes_with_nul":pj["kernel_args_bytes_with_nul"],"args_limit":pj["kernel_args_limit_bytes"],
                    "has_cufsroot":"cufsroot=1" in args.split(),"has_offline_scaler":"offline-scaler-cpu=1" in args.split(),
                    "has_cb_rebs":"cb-rebs=1" in args.split(),
                    "kernel_sha256":pj["kernel_sha256"],"payload_kernel_sha256":pj["payload_kernel_sha256"],
                    "adt_sha256":pj["adt_sha256"],"skip_setup":pj["skip_setup"],
                    "trust_cache_sha256":pj["trust_cache_sha256"],"gpu_addon_sha256":pj["gpu_addon_sha256"],
                    "data_ramdisk_sha256":pj["data_ramdisk_sha256"]}
    kernel=(run/"r239.kernel").read_bytes(); adt=(run/"r239.adt").read_bytes()
    out["payload_kernel"]={"sha256":sha(kernel),"matches":sha(kernel)==EXPECTED["payload_kernel"],
                           "has_cb_rebs":b"CB-REBS" in kernel,"has_property_name":b"unixnu,rpm-ebs-capture-v1" in kernel}
    out["adt"]={"sha256":sha(adt),"matches":sha(adt)==EXPECTED["adt"]}
    idx=adt.find(b"unixnu,rpm-ebs-capture-v1")
    out["adt"]["placeholder"]=None if idx<0 else {"offset":idx,"length":int.from_bytes(adt[idx+32:idx+36],"little"),
                                                   "all_zero":not any(adt[idx+36:idx+36+4608])}
    li=adt.find(b"unixnu-log")
        # parse unixnu-log node values from known property sequence
    if li>=0:
        seg=adt[li:li+200]
        def val(name):
            j=seg.find(name)
            return int.from_bytes(seg[j+36:j+40],"little") if j>=0 else None
        out["adt"]["unixnu_log"]={"debug":val(b"debug"),"sinks":val(b"sinks"),"serial":val(b"serial")}
    out["fallback"]={"path":str(FALLBACK_REL),"exists":(workspace/FALLBACK_REL).is_file(),
                     "sha256":sha((workspace/FALLBACK_REL).read_bytes()) if (workspace/FALLBACK_REL).is_file() else None}
    # FVMAIN utilization from build log
    fl=(run/"fd-build.log").read_text(encoding="utf-8", errors="replace")
    line=next((x for x in fl.splitlines() if "FVMAIN [" in x), None)
    out["fvmain_line"]=line
    out["all_checks"]=bool(
        out["boot"]["matches"] and out["boot_kernel_section"]["fd_matches"] and out["template_fit"]["fits"] and
        out["fd"]["modules"]==81 and out["fd"]["same_guid_order"] and out["fd"]["dxecore_matches"] and
        out["fd"]["dxecore_bytes"]==368640 and out["dxecore_matches_built"] and all(out["dxecore_signatures"].values()) and
        out["darwinboot_property_in_fd"] and out["payload"]["matches"] and
        out["payload"]["has_cufsroot"] and out["payload"]["has_offline_scaler"] and out["payload"]["has_cb_rebs"] and
        out["payload"]["args_bytes_with_nul"]<=1024 and out["payload_kernel"]["matches"] and out["payload_kernel"]["has_cb_rebs"] and
        out["adt"]["matches"] and out["adt"]["placeholder"] and out["adt"]["placeholder"]["length"]==4608 and out["adt"]["placeholder"]["all_zero"] and
        out["adt"]["unixnu_log"]=={"debug":1,"sinks":2,"serial":1} and out["fallback"]["sha256"]==EXPECTED["fallback"])
    return out

if __name__=="__main__":
    ap=argparse.ArgumentParser(); ap.add_argument("--write",action="store_true"); args=ap.parse_args()
    r=audit(WORKSPACE,ROOT)
    text=json.dumps(r,indent=2)+"\n"
    if args.write:
        p=WORKSPACE/RUN_REL/"r239-preflight.json"; p.write_text(text,encoding="utf-8",newline="\n"); print("wrote",p,sha(p.read_bytes()))
    else: print(text)
    raise SystemExit(0 if r["all_checks"] else 2)
