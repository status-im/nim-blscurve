# blst_aux.h lists unstable interfaces that might be promoted to blst.h depending on their worthiness
# This assumes blst_abi is included

{.push cdecl, importc, header: headerPath.}

proc blst_derive_master_eip2333*[T: byte|char](
  out_SK: ptr cblst_scalar,
  IKM: openArray[T])

proc blst_derive_child_eip2333*(
  out_SK: ptr cblst_scalar,
  SK: ptr cblst_scalar,
  child_index: uint32)

{.pop.}

# The `ptr ptr` signatures these functions had before taking `ConstPtrs_*`.
proc blst_p1s_to_affine*(dst: ptr cblst_p1_affine; points: ptr ptr cblst_p1; npoints: uint) {.inline.} =
  blst_p1s_to_affine(dst, ConstPtrs_cblst_p1(points), npoints)
proc blst_p1s_add*(ret: ptr cblst_p1; points: ptr ptr cblst_p1_affine; npoints: uint) {.inline.} =
  blst_p1s_add(ret, ConstPtrs_cblst_p1_affine(points), npoints)
proc blst_p1s_mult_wbits_precompute*(table: ptr cblst_p1_affine; wbits: uint; points: ptr ptr cblst_p1_affine; npoints: uint) {.inline.} =
  blst_p1s_mult_wbits_precompute(table, wbits, ConstPtrs_cblst_p1_affine(points), npoints)
proc blst_p1s_mult_wbits*(ret: ptr cblst_p1; table: ptr cblst_p1_affine; wbits: uint; npoints: uint; scalars: ptr ptr byte; nbits: uint; scratch: ptr limb_t) {.inline.} =
  blst_p1s_mult_wbits(ret, table, wbits, npoints, ConstPtrs_byte(scalars), nbits, scratch)
proc blst_p1s_mult_pippenger*(ret: ptr cblst_p1; points: ptr ptr cblst_p1_affine; npoints: uint; scalars: ptr ptr byte; nbits: uint; scratch: ptr limb_t) {.inline.} =
  blst_p1s_mult_pippenger(ret, ConstPtrs_cblst_p1_affine(points), npoints, ConstPtrs_byte(scalars), nbits, scratch)
proc blst_p1s_tile_pippenger*(ret: ptr cblst_p1; points: ptr ptr cblst_p1_affine; npoints: uint; scalars: ptr ptr byte; nbits: uint; scratch: ptr limb_t; bit0: uint; window: uint) {.inline.} =
  blst_p1s_tile_pippenger(ret, ConstPtrs_cblst_p1_affine(points), npoints, ConstPtrs_byte(scalars), nbits, scratch, bit0, window)
proc blst_p2s_to_affine*(dst: ptr cblst_p2_affine; points: ptr ptr cblst_p2; npoints: uint) {.inline.} =
  blst_p2s_to_affine(dst, ConstPtrs_cblst_p2(points), npoints)
proc blst_p2s_add*(ret: ptr cblst_p2; points: ptr ptr cblst_p2_affine; npoints: uint) {.inline.} =
  blst_p2s_add(ret, ConstPtrs_cblst_p2_affine(points), npoints)
proc blst_p2s_mult_wbits_precompute*(table: ptr cblst_p2_affine; wbits: uint; points: ptr ptr cblst_p2_affine; npoints: uint) {.inline.} =
  blst_p2s_mult_wbits_precompute(table, wbits, ConstPtrs_cblst_p2_affine(points), npoints)
proc blst_p2s_mult_wbits*(ret: ptr cblst_p2; table: ptr cblst_p2_affine; wbits: uint; npoints: uint; scalars: ptr ptr byte; nbits: uint; scratch: ptr limb_t) {.inline.} =
  blst_p2s_mult_wbits(ret, table, wbits, npoints, ConstPtrs_byte(scalars), nbits, scratch)
proc blst_p2s_mult_pippenger*(ret: ptr cblst_p2; points: ptr ptr cblst_p2_affine; npoints: uint; scalars: ptr ptr byte; nbits: uint; scratch: ptr limb_t) {.inline.} =
  blst_p2s_mult_pippenger(ret, ConstPtrs_cblst_p2_affine(points), npoints, ConstPtrs_byte(scalars), nbits, scratch)
proc blst_p2s_tile_pippenger*(ret: ptr cblst_p2; points: ptr ptr cblst_p2_affine; npoints: uint; scalars: ptr ptr byte; nbits: uint; scratch: ptr limb_t; bit0: uint; window: uint) {.inline.} =
  blst_p2s_tile_pippenger(ret, ConstPtrs_cblst_p2_affine(points), npoints, ConstPtrs_byte(scalars), nbits, scratch, bit0, window)
proc blst_miller_loop_n*(ret: ptr cblst_fp12; Qs: ptr ptr cblst_p2_affine; Ps: ptr ptr cblst_p1_affine; n: uint) {.inline.} =
  blst_miller_loop_n(ret, ConstPtrs_cblst_p2_affine(Qs), ConstPtrs_cblst_p1_affine(Ps), n)
