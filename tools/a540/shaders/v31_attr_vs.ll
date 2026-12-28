; SPDX-License-Identifier: MIT
;
; Project-authored minimal A540 vertex shader for the V3.1 offscreen draw.
; Contract:
;   in  location 0: float2 clip-space xy, VFD decodes from offset 0 (F32x2)
;   in  location 1: float4 normalized color, VFD decodes from offset 8
;                   (UChar4Normalized; byte order is fixed by VFD format/swap)
;   out position:  clip(x, y, 0, 1)
;   out varying:   normalized float4 color, smooth/perspective interpolation
;
; The vertex format lives in the pipeline/VFD state, not in this shader.

source_filename = "v31_attr_vs"
target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v16:16:16-v24:32:32-v32:32:32-v48:64:64-v64:64:64-v96:128:128-v128:128:128-v192:256:256-v256:256:256-v512:512:512-v1024:1024:1024-n8:16:32"
target triple = "air64-apple-ios16.6.0"

define <{ <4 x float>, <4 x float> }> @v31_attr_vs(<2 x float> %xy, <4 x float> %color) local_unnamed_addr {
  %x = extractelement <2 x float> %xy, i32 0
  %y = extractelement <2 x float> %xy, i32 1
  %p0 = insertelement <4 x float> <float 0.000000e+00, float 0.000000e+00, float 0.000000e+00, float 1.000000e+00>, float %x, i32 0
  %p1 = insertelement <4 x float> %p0, float %y, i32 1
  %r0 = insertvalue <{ <4 x float>, <4 x float> }> undef, <4 x float> %p1, 0
  %r1 = insertvalue <{ <4 x float>, <4 x float> }> %r0, <4 x float> %color, 1
  ret <{ <4 x float>, <4 x float> }> %r1
}

!air.version = !{!0}
!air.language_version = !{!1}
!air.vertex = !{!2}

!0 = !{i32 2, i32 5, i32 0}
!1 = !{!"Metal", i32 3, i32 0, i32 0}
!2 = !{ptr @v31_attr_vs, !3, !6}
!3 = !{!4, !5}
!4 = !{!"air.position", !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
!5 = !{!"air.vertex_output", !"generated(5colorDv4_f)", !"air.arg_type_name", !"float4", !"air.arg_name", !"color"}
!6 = !{!7, !8}
!7 = !{i32 0, !"air.vertex_input", !"air.location_index", i32 0, i32 1, !"air.arg_type_name", !"float2", !"air.arg_name", !"xy"}
!8 = !{i32 1, !"air.vertex_input", !"air.location_index", i32 1, i32 1, !"air.arg_type_name", !"float4", !"air.arg_name", !"color"}