#!/usr/bin/env python3
"""R2.119 offline VERSION-gate decision report; no device or RPM access."""
from __future__ import annotations
import argparse, functools, hashlib, json, sys
from pathlib import Path
from typing import Any
ROOT=Path(__file__).resolve().parents[1]
SCRIPTS=ROOT/"scripts"
if str(SCRIPTS) not in sys.path: sys.path.insert(0,str(SCRIPTS))
import cheeseburger_rpm_r2116_acceptance as acceptance
import cheeseburger_rpm_r2117_local_handoff as local
DEFAULT_RUN=ROOT.parent/"img/ab-runs/r2112-return-w0-ondevice-20270102"
DEFAULT_R2117=ROOT/"tools/rpm-trace-probe/uefi-rpm-r2117-local-handoff-20270102.json"
DEFAULT_R2118=ROOT/"tools/rpm-trace-probe/uefi-rpm-r2118-handoff-evidence-20270102.json"
DEFAULT_TOC=ROOT.parent/"img/ab-runs/r260-ondevice-20261231/r260-toc-parse.json"
R2119_ORIGINAL_FILE_SHA256="79f2f143f58454947d27a8d437ffda65de4f2a394aea8b4e0104a31133705260"
R2119_ORIGINAL_REPORT_SHA256="8b11a1d20db7fc590b03c7b32d0689d568f470abf51f6669ffec2ed310c51b5b"
REFERENCE_R2112_BINDING={
    "boot_id":108378700,
    "boot_nonce":0x4df5836c9681e819,
    "attempt":1,
    "type5_payload_sha256":"dcd7273bd0a18cfd48d87fa433392747348c878e9bd441ce1f9235cc5c5b6d16",
    "type5_payload_bytes":1560,
    "usb_diag_record_sha256":"381d5b335dcbbbf238cb5acd77e1155dfa7d3bd9d421704b6eb940e8a6ad7aa2",
}
class ReferenceSampleMismatch(ValueError):
    """Raised when R2.119's sample-specific META is applied to another capture."""
CONDITIONS=("strict_cold_record_schema","handoff_mode_cold_v3","boot_nonce_matches","record_layout_matches_actual_ap","glink_pe_identity","glink_runtime_instance_bound","toc_unchanged_and_bound","producer_stopped_record_valid","efi_exit_bound","return_w0_valid_zero","local_fence_at_cold_finish","sagit_protocol_handles_observed","sagit_protocol_instance_unique","predecessor_exit_proven","unique_successor_writer_proven","rx_prefix_observed","rx_prefix_well_formed","no_prequeued_version_ack","late_version_after_bind_known_false","post_handoff_rx_version_known","post_handoff_rx_version_not_ack","source_label_valid")
# condition -> stage, kind, current evidence class, observation, R2.118 effect
META={
"strict_cold_record_schema":("before_version","sagit_v3_cold_abi","missing","No 40 B RPMTransportCold record.","none: RHE1 256 B is not RPMTransportCold."),
"handoff_mode_cold_v3":("before_version","sagit_v3_cold_abi","model_only","R2.117 partial candidate hard-codes cold_v3 as a fixture; no cold record observed.","none: CB-HEV cannot establish 40 B cold-v3 mode."),
"boot_nonce_matches":("before_version","evidence_binding","observed","R2.112 type5/EBS/AP/USB all share nonce 0x4df5836c9681e819.","A new boot only corroborates against its own same-boot records; no cross-boot merge."),
"record_layout_matches_actual_ap":("before_version","protocol_layout","partial","R2.112 observes PVT1 layout tx=0x200/0x6f8, rx=0x900/0x6f8; there is no cold record to compare.","none: CB-HEV records no TOC/layout and sets FLAG_TOC_UNAVAILABLE."),
"glink_pe_identity":("before_version","image_identity","partial","Fixed PE SHA known; R2.112 derives base from callback addresses only, no runtime memory SHA.","strengthens pre-EBS identity via loaded-image pins; still not a full runtime memory hash."),
"glink_runtime_instance_bound":("before_version","image_identity","partial","R2.117 glink.status=derived_address_only, runtime_hash_observed=false.","Adds one pre-EBS handle/interface identity snapshot; no post-EBS instance revalidation."),
"toc_unchanged_and_bound":("before_version","protocol_layout","unknown","Only PVT1 layout known; R2.260 full TOC belongs to another boot and is rejected.","none: CB-HEV fixes toc_status=0/toc_read_count=0."),
"producer_stopped_record_valid":("before_version","local_stop_dependency","format_blocked","No local 64 B USB::FirmwareStop producer; R2.112 USB diag HandoffRecordValid=0.","none: CB-HEV keeps ProducerStopped unknown and is not the 64 B ABI."),
"efi_exit_bound":("before_version","ebs_observation","observed","R2.112 type5 EBS success attempt 1, stage 6, matches stage-0x106 W0 attempt 1.","Can corroborate EBS in a new boot via its own marker; cannot replace the R2.112 boot."),
"return_w0_valid_zero":("before_version","fixed_pe_control_flow","observed","R2.112 type6 stage-0x106 W0=0 attempt 1; excludes open early-return only.","none in the current parser: R2.118 candidate has no cb-rpm-bundle/type5 and CB-HEV has no W0."),
"local_fence_at_cold_finish":("before_version","local_queue_fence","unknown","AP postebs/first/prelocal samples are four-zero but occur after EBS, not at cold.finish.","none: CB-HEV sets local_queue_status=0/FLAG_LOCAL_QUEUE_UNOBSERVED."),
"sagit_protocol_handles_observed":("before_version","protocol_instance","missing","R2.117 protocol_handle_instances=[]; no UEFI enumeration.","Can add handle_count>0 in a new boot; no caller identity."),
"sagit_protocol_instance_unique":("before_version","protocol_instance","missing","R2.117 protocol_instance_unique=null.","Can add unique_interface_count==1 in a new boot; not unique writer."),
"predecessor_exit_proven":("before_version","candidate_boolean_only","missing","No parser derives this; only caller dict boolean at r2116_acceptance.py:611-612.","none: CB-HEV carries no predecessor-exit proof."),
"unique_successor_writer_proven":("before_version","candidate_boolean_only","missing","No parser derives this; only caller dict boolean at r2116_acceptance.py:613-614.","none: one protocol interface is not one AP FIFO writer."),
"rx_prefix_observed":("before_version","rx_freshness","missing","No RX prefix bytes or rx_head sample.","none: CB-HEV does not read AP RX queue."),
"rx_prefix_well_formed":("before_version","rx_freshness","missing","No RX prefix is present.","none."),
"no_prequeued_version_ack":("before_version","rx_freshness","missing","Missing prefix cannot exclude a prequeued VERSION_ACK.","none."),
"late_version_after_bind_known_false":("before_version","rx_freshness","unknown","R2.117 late_version_after_bind=null.","none."),
"post_handoff_rx_version_known":("before_version","rx_freshness","unknown","R2.117 post_handoff_rx_version=unknown.","none."),
"post_handoff_rx_version_not_ack":("before_version","rx_freshness","missing","No RX sample; no-ACK conclusion unavailable.","none."),
"source_label_valid":("bookkeeping","provenance_label","bookkeeping_only","R2.117 source=observed_local_only; label alone is not hardware proof.","Strict capture may label a new record; it never proves producer stop or exclusivity."),
}
def sha(data:bytes)->str:return hashlib.sha256(data).hexdigest()
def text(p:Path)->str:return p.read_text(encoding="utf-8",errors="replace") if p.is_file() else ""
def rel(p:Path)->str:
    try:return p.relative_to(ROOT).as_posix()
    except ValueError:return str(p)
def refs(roots:list[Path], token:str)->list[str]:
    out=set()
    for root in roots:
        if not root.exists():continue
        for p in root.rglob("*"):
            if p.is_file() and p.suffix in {".h",".c",".cpp",".py"} and token in text(p):out.add(rel(p))
    return sorted(out)
def projection(rec:dict[str,Any])->dict[str,Any]:
    return {k:v for k,v in rec.items() if k not in {"integrity","r2116_partial_acceptance"}}
def assert_reference_r2112_manifest(manifest:dict[str,Any])->dict[str,Any]:
    """Bind the static R2.119 annotations to the exact reviewed R2.112 sample.

    The condition notes in META describe one captured boot.  They are not
    generic defaults for arbitrary manifests: refusing every other binding is
    safer than silently carrying the old evidence classes into a new capture.
    """
    b=manifest.get("binding") or {}
    observed={k:b.get(k) for k in REFERENCE_R2112_BINDING}
    mismatch={k:{"expected":v,"observed":observed.get(k)} for k,v in REFERENCE_R2112_BINDING.items() if observed.get(k)!=v}
    if b.get("valid") is not True:
        mismatch["binding_valid"]={"expected":True,"observed":b.get("valid")}
    if mismatch:
        raise ReferenceSampleMismatch("R2.119 META is bound to the reviewed R2.112 sample only: "+json.dumps(mismatch,sort_keys=True))
    return {"reference_bound":True,"expected":dict(REFERENCE_R2112_BINDING),"observed":observed}
def _reference_bound_build(fn):
    """Validate the manifest used by build_report before any META row is emitted."""
    @functools.wraps(fn)
    def wrapped(*args,**kwargs):
        original=local.build_manifest
        def checked(*a,**kw):
            manifest=original(*a,**kw)
            assert_reference_r2112_manifest(manifest)
            return manifest
        local.build_manifest=checked
        try:
            return fn(*args,**kwargs)
        finally:
            local.build_manifest=original
    return wrapped
def local_source_audit()->dict[str,Any]:
    fw=ROOT/"drivers/CheeseburgerUsb/native/USBFirmware.h"; diag=ROOT/"drivers/DarwinBoot/DarwinBootPkg/Driver/RpmUsbDiag.h"
    db=ROOT/"drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"; ev=ROOT/"drivers/DarwinBoot/DarwinBootPkg/Driver/RpmHandoffEvidence.h"
    ft,dt,bt,et=text(fw),text(diag),text(db),text(ev)
    props=refs([ROOT/"drivers/DarwinBoot",ROOT/"drivers/CheeseburgerUsb",ROOT/"drivers/CheeseburgerInput"],"FirmwareStopProperty")
    writers=[p for p in props if not p.endswith("USBFirmware.h")]
    return {"firmware_stop_abi_defined_size_64":("struct FirmwareStop" in ft and "sizeof(FirmwareStop)==64" in ft),"firmware_stop_property_ref_files":props,"firmware_stop_production_writer_files":writers,"firmware_stop_production_writer_found":bool(writers),"rpm_usb_diag_not_firmware_stop":("NOT USB::FirmwareStop" in dt),"rpm_usb_diag_size_bytes":640,"darwinboot_forces_usbdiag_handoff_record_zero":("Record->Trailer.HandoffRecordValid = 0u;" in bt and "RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY" in bt),"rpm_handoff_evidence_not_64b":("64-byte USB FirmwareStop record" in et and "not a ninth REBS event" in et),"rpm_handoff_evidence_unknown_all":0x7F,"darwinboot_has_CloseEvent":("CloseEvent" in bt),"darwinboot_has_DisconnectController":("DisconnectController" in bt)}
def assess_rx_prefix(data:bytes|None)->dict[str,Any]:
    if data is None:return {"observed":False,"well_formed":False,"prequeued_version_ack":None,"reason":"prefix_missing_not_observed_empty"}
    s=acceptance._prefix_summary(data)
    structural_issues=[i for i in s["issues"] if i!="prequeued_version_ack"]
    return {"observed":True,"structurally_valid":not structural_issues,"fresh_for_new_handshake":not s["issues"] and s["version_acks"]==0,"prequeued_version_ack":s["version_acks"]>0,"version_requests":s["version_requests"],"version_acks":s["version_acks"],"issues":s["issues"],"bytes":s["bytes"]}
def assess_protocol_instances(h:int|None,u:int|None)->dict[str,Any]:
    handles=isinstance(h,int) and h>0; unique=handles and u==1
    return {"handles_observed":handles,"unique_protocol_interface":unique,"multiple_handles_same_interface":bool(handles and h>1 and unique),"unique_successor_writer_proven":False,"producer_stopped":"unknown","note":"handle/interface identity does not identify callers or AP FIFO writers"}
def assess_cbhev_capture(cap:dict[str,Any]|None,nonce:int|None)->dict[str,Any]:
    if cap is None:return {"present":False,"valid_protocol_instance_evidence":False,"same_boot_as_r2112":False,"merge_allowed":False,"advanced_conditions":[],"reason":"no_cbhev_capture_supplied"}
    p=cap.get("parsed") or {}; a=cap.get("assessment") or {}; valid=bool(cap.get("complete") and a.get("protocol_instance_evidence_ready")); same=bool(nonce is not None and p.get("boot_nonce")==nonce); adv=[]
    if valid and same:
        h,u=p.get("protocol_handle_count"),p.get("unique_interface_count")
        if isinstance(h,int) and h>0:adv.append("sagit_protocol_handles_observed")
        if isinstance(h,int) and h>0 and u==1:adv.append("sagit_protocol_instance_unique")
    return {"present":True,"complete":bool(cap.get("complete")),"valid_protocol_instance_evidence":valid,"boot_nonce":p.get("boot_nonce"),"same_boot_as_r2112":same,"merge_allowed":bool(valid and same),"advanced_conditions":adv if valid and same else [],"protocol_instance_view":assess_protocol_instances(p.get("protocol_handle_count"),p.get("unique_interface_count")) if valid else None,"producer_stopped":"unknown","unique_successor_writer":"unknown","rx_prefix":"unknown","full_toc_digest":"unknown","next_message_id":"unknown","hardware_handoff_ready":False,"version_only_review_ready":False,"reason":("valid_same_boot_interface_evidence_only" if valid and same else "cross_boot_capture_not_mergeable" if valid else "capture_missing_or_invalid")}
def audit_booleans(run_dir:Path,manifest:dict[str,Any])->dict[str,Any]:
    fields=("predecessor_exit_proven","unique_successor_writer_proven"); refs_by={f:refs([ROOT/"scripts"],f) for f in fields}; partial=dict((manifest.get("r2116_partial_acceptance") or {}).get("candidate") or {}); mutated=dict(partial,predecessor_exit_proven=True,unique_successor_writer_proven=True); parsed=acceptance.load_run(run_dir,reparse_raw=False)["parsed"]; row=acceptance.evaluate_candidate(parsed,mutated); full=acceptance.evaluate_evidence(parsed,candidate=mutated)
    return {"fields":{f:{"script_reference_files":refs_by[f],"candidate_input_reader_files":["scripts/cheeseburger_rpm_r2116_acceptance.py"],"raw_parser_deriving_field_files":[],"derived_from_r2112_bytes":False,"source":"caller candidate dictionary only; R2.117 additionally writes explicit false defaults","hardware_evidence_effect":"none"} for f in fields},"actual_r2117_candidate_values":{f:partial.get(f) for f in fields},"manual_true_probe":{"version_only_required_values":{f:(row.get("version_only_required_evidence") or {}).get(f) for f in fields},"version_only_contract_satisfied":row.get("version_only_contract_satisfied"),"hardware_evidence_ready":row.get("hardware_evidence_ready"),"candidate_version_only_negotiation_review_ready":row.get("version_only_negotiation_review_ready"),"report_version_only_negotiation_review_ready":full.get("version_only_negotiation_review_ready"),"producer_stop_caller_boolean_ignored":row.get("producer_stop_caller_boolean_ignored")},"conclusion":"Model-only candidate inputs; setting them true cannot set hardware_evidence_ready or version_only_negotiation_review_ready."}
@_reference_bound_build
def build_report(run_dir:Path=DEFAULT_RUN,r2117_path:Path=DEFAULT_R2117,r2118_path:Path=DEFAULT_R2118,toc_path:Path|None=DEFAULT_TOC,reparse_raw:bool=True,cbhev_capture:dict[str,Any]|None=None)->dict[str,Any]:
    m=local.build_manifest(run_dir,toc_parse_path=toc_path if toc_path and toc_path.is_file() else None,reparse_raw=reparse_raw); saved=json.loads(r2117_path.read_text(encoding="utf-8")) if r2117_path.is_file() else None; r2118=json.loads(r2118_path.read_text(encoding="utf-8")) if r2118_path.is_file() else None
    checks=(m.get("r2116_partial_acceptance") or {}).get("checks") or {}; saved_checks=((saved or {}).get("r2116_partial_acceptance") or {}).get("checks") or {}; rows=[]
    for n in CONDITIONS:
        st,k,ev,obs,eff=META[n]; rows.append({"condition":n,"stage":st,"kind":k,"r2117_saved_model_check":saved_checks.get(n),"current_model_check":bool(checks.get(n)),"current_evidence":ev,"current_observation":obs,"r2118_effect":eff,"r2118_can_fully_resolve_current_check":False})
    b,ct,usb,lq,im,toc,tl=m.get("binding") or {},m.get("contract") or {},m.get("usb_diagnostic") or {},m.get("local_queue") or {},m.get("images") or {},m.get("toc") or {},m.get("timeline") or {}
    facts={"boot_id":b.get("boot_id"),"boot_nonce":b.get("boot_nonce"),"boot_nonce_hex":b.get("boot_nonce_hex"),"attempt":b.get("attempt"),"sagit_v3_cold_record_present":ct.get("sagit_v3_cold_record_present"),"producer_stopped_observed":ct.get("producer_stopped_observed"),"requests_finish_observed":ct.get("requests_finish_observed"),"protocol_handle_instances":ct.get("protocol_handle_instances"),"protocol_instance_unique":ct.get("protocol_instance_unique"),"next_message_id":ct.get("next_message_id"),"next_message_id_source":ct.get("next_message_id_source"),"glink_image":im.get("glink"),"npa_image":im.get("npa"),"usb_diag":{"handoff_record_valid":usb.get("handoff_record_valid"),"handoff_kind":usb.get("handoff_kind"),"flags":usb.get("flags"),"source_mask":usb.get("source_mask"),"callback_returned_once":usb.get("callback_returned_once"),"pre_phase":usb.get("pre_phase"),"post_phase":usb.get("post_phase")},"toc_full_status":(toc.get("full_toc") or {}).get("status"),"toc_layout_matches_pvt1":(toc.get("layout") or {}).get("matches_pvt1"),"local_queue_all_valid":lq.get("all_samples_valid"),"local_queue_all_four_zero":lq.get("all_samples_four_words_zero"),"handoff_fence":lq.get("handoff_fence"),"return_w0":tl.get("return_w0"),"callback_order":(tl.get("order_diagnostics") or {}).get("ordered")}
    src=local_source_audit(); ba=audit_booleans(run_dir,m); cand=(r2118 or {}).get("candidate") or {}; toks=set((cand.get("args") or {}).get("tokens") or [])
    ca={"report_present":r2118 is not None,"image":cand.get("image"),"image_sha256":cand.get("image_sha256"),"tokens":sorted(toks),"enables_cb_rebs":"cb-rebs=1" in toks,"enables_type5_rpm_bundle":"cb-rpm-bundle=1" in toks,"enables_ap_desc_samples":bool({"cb-rpm-desc=1","cb-rpm-bundle=1"}&toks),"enables_usb_diag":"cb-usbdiag=1" in toks,"record_claim":(r2118 or {}).get("record"),"evidence_boundary":(r2118 or {}).get("evidence_boundary")}
    cb=assess_cbhev_capture(cbhev_capture,b.get("boot_nonce")); blocked=bool(ct.get("producer_stopped_observed") is False and usb.get("handoff_record_valid")==0 and not src["firmware_stop_production_writer_found"])
    report={"schema":1,"round":"R2.119","scope":"offline decision analysis only; no device access, no firmware/OS changes, no RPM/SCM/SSR, R3/production closed","inputs":{"run_dir":str(run_dir),"r2117_manifest":str(r2117_path),"r2118_report":str(r2118_path),"r2117_sha256":sha(r2117_path.read_bytes()) if r2117_path.is_file() else None,"r2118_report_sha256":sha(r2118_path.read_bytes()) if r2118_path.is_file() else None,"raw_reparse_enabled":bool(reparse_raw)},"binding":{"boot_id":b.get("boot_id"),"boot_nonce":b.get("boot_nonce"),"boot_nonce_hex":b.get("boot_nonce_hex"),"attempt":b.get("attempt"),"valid":b.get("valid"),"same_boot_only":True},"r2117_vs_current_gate":{"evidence_sections_equal":bool(saved is not None and projection(saved)==projection(m)),"saved_checks_missing_in_current":sorted(set(checks)-set(saved_checks)),"saved_checks_obsolete_in_current":sorted(set(saved_checks)-set(checks)),"note":"R2.117 report embeds the pre-32324f06 partial acceptance; recomputed current 22-condition checks are used, not the stale embedded checks."},"observed_r2112_facts":facts,"version_conditions":rows,"condition_counts":{"total":len(CONDITIONS),"current_model_true":sum(r["current_model_check"] for r in rows),"observed":sum(r["current_evidence"]=="observed" for r in rows),"partial":sum(r["current_evidence"]=="partial" for r in rows),"missing_or_unknown":sum(r["current_evidence"] in {"missing","unknown"} for r in rows),"model_only":sum(r["current_evidence"]=="model_only" for r in rows),"format_blocked":sum(r["current_evidence"]=="format_blocked" for r in rows),"blockers_in_current_gate":sorted((m.get("r2116_partial_acceptance") or {}).get("blockers") or [])},"r2118_single_boot_audit":ca,"r2118_capture_assessment":cb,"producer_stop_audit":{"sagit_only_format":{"property":"qcom,usb-firmware-stop","size_bytes":64,"required_flags":7,"producer_reference":"ios_sagit@f27abb29 boot/bridge/handoff/usb_firmware_stop.h; usb_rpm.cpp:61-76","meaning":"sagit-specific software retirement record (EventsClosed, DriversDetached, EFIExited)"},"local_runtime_producer_exists":src["firmware_stop_production_writer_found"],"local_static_audit":src,"r2112_usb_diag_is_not_stop":{"handoff_record_valid":usb.get("handoff_record_valid"),"handoff_kind":usb.get("handoff_kind"),"size_bytes":640,"meaning":"diagnostic-only; HandoffRecordValid forced 0, HandoffKind=1"},"r2118_cbhev_is_not_stop":{"size_bytes":256,"unknown_mask":0x7F,"producer_stopped":"unknown","unique_successor_writer":"unknown"},"permanent_dependency_if_gate_unchanged":blocked,"current_valid_64b_record":False,"other_possible_writer_classes":["NpaDxe","GlinkDxe","UsbConfigDxe","ClockDxe","PmicDxe"],"writer_class_caveat":"Static possible writer classes, not request observations or proof of a stop.","last_send_and_drain":{"observed_order":(tl.get("order_diagnostics") or {}).get("ordered"),"scope":"callback order only; no final send, peer consume, drain, reset or exclusivity proof","w0_evidence":tl.get("return_w0"),"local_queue_samples":lq.get("samples"),"local_queue_fence":lq.get("handoff_fence")},"minimal_local_alternative_design":{"status":"design_only_not_implemented_or_accepted","purpose":"separate default-off local quiescence evidence; never call it USB::FirmwareStop","points":["pre-EBS verified Glink/Npa/USBConfig identity and callback set plus EBS attempt","post-EBS success before any XNU RPM write: copy preallocated evidence; no boot services/freed-object dereference","XNU first RPM pre-write: bounded AP indices and RX prefix with local write count=0"],"falsifiers":["XNU-unattributed AP index/prefix change after EBS","prequeued VERSION_ACK/OPEN_ACK","multiple protocol interfaces or identity failure","nonce/attempt mismatch or missing/malformed record"],"does_not_prove_when_clean":["no other core/TZ writer","remote RPM reset/cleanup","global AP FIFO exclusivity","successful RPM ACK"],"forbidden_substitutes":["640 B RPM_USB_DIAG","256 B CB-HEV","all-zero four-index snapshot","caller booleans"]}},"candidate_boolean_audit":ba,"scenario_decisions":{"if_r2118_single_boot_succeeds":{"new_boot_can_add":["protocol_handle_count>0","unique_interface_count==1 (interface only)","pre-EBS loaded-image pin and boot-nonce-bound digests","same-record pre/post EBS marker/EBS status"],"does_not_change":["strict 40 B cold record/mode","TOC full digest/at-cold-finish fence","producer_stopped_record_valid","RX prefix/no prequeued ACK","predecessor_exit_proven/unique_successor_writer_proven","type5/AP/W0 in current parser because R2.118 args omit cb-rpm-bundle"],"decision":"Do not send VERSION/OPEN; CB-HEV only improves interface-instance confidence in its own new boot."},"if_r2118_single_boot_fails":{"capture_missing_or_parse_failure":"Unknown, not hardware failure.","specific_identity_or_enumeration_failure":"protocol-not-found/multiple-interfaces/loaded-image-invalid/image-pin-mismatch/nonce-missing/ebs-return-failed can falsify that exact identity/ordering assumption and redirect implementation work.","decision":"Still no VERSION/OPEN authorization; do not retry automatically; old R2.112 boot evidence is not invalidated."}},"recommendation":{"recommend_r2118_single_boot_for_version_decision":False,"reason":"R2.118 enables only cb-rebs and CB-HEV, not cb-rpm-bundle/cb-rpm-desc/cb-usbdiag; it cannot produce the R2.112 type5/AP/USB data set in its own boot. CB-HEV keeps producer stop/TOC/local fence/RX freshness/nextMessageID/unique writer unknown. No local 64 B USB::FirmwareStop producer exists, so this run cannot resolve the earliest gate blocker and cannot be cross-boot spliced.","next_step":{"id":"local_quiescence_evidence_design","owner":"next offline round; explicit scope approval before any gate change","description":"Design (and only then implement default-off) a separate local quiescence evidence record/validator at existing verified pre-EBS and XNU pre-write boundaries; keep the sagit 64 B format as a separate permanent dependency until explicitly replaced.","acceptance":["no FIFO index write/clear and no USB lifecycle change","fails closed on missing/stale/cross-boot/multiple-interface/changed-index evidence","never promotes a clean snapshot to global exclusivity or remote cleanup"]}},"decisions":{"version_only_review_ready":False,"hardware_evidence_ready":False,"r3_authorized":False,"production_gate_changed":False},"resource_msg_id":{"placement":"resource-vote stage only","not_required_for_version_open":True,"r2112_rebs_message_id_is_not_producer_next_message_id":True,"r2118_next_message_id":"unknown"}}
    report["report_sha256"]=sha(json.dumps(report,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")); return report
def main(argv:list[str]|None=None)->int:
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument("--run-dir",type=Path,default=DEFAULT_RUN); ap.add_argument("--r2117",type=Path,default=DEFAULT_R2117); ap.add_argument("--r2118",type=Path,default=DEFAULT_R2118); ap.add_argument("--toc",type=Path,default=DEFAULT_TOC); ap.add_argument("--cbhev-capture",type=Path); ap.add_argument("--no-reparse-raw",action="store_true"); ap.add_argument("--output",type=Path); a=ap.parse_args(argv); cap=json.loads(a.cbhev_capture.read_text(encoding="utf-8")) if a.cbhev_capture and a.cbhev_capture.is_file() else None; r=build_report(a.run_dir,a.r2117,a.r2118,a.toc,not a.no_reparse_raw,cap); s=json.dumps(r,ensure_ascii=False,indent=2)+"\n"; a.output.write_text(s,encoding="utf-8",newline="\n") if a.output else print(s,end=""); return 0
if __name__=="__main__": raise SystemExit(main())
