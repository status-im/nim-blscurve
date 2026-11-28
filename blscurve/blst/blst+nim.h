/**
 * Copyright (c) 2024 Status Research & Development GmbH
 * Licensed under either of
 *  * Apache License, version 2.0, ([LICENSE-APACHE](LICENSE-APACHE))
 *  * MIT license ([LICENSE-MIT](LICENSE-MIT))
 * at your option.
 * This file may not be copied, modified, or distributed except according to
 * those terms.
 */

#ifndef BLST_NIM_H
#define BLST_NIM_H

// Nim does not support annotating pointer destinations with C `const`.
//
// This leads to errors on certain platforms and toolchains
// when interacting with APIs involving nested pointers, e.g.:
//     expected 'const blst_p1_affine * const*'
//     but argument is of type 'blst_p1_affine **'
//     [-Wincompatible-pointer-types]
//
// To prevent these issues, the offending functions are shadowed by macros
// of the same name that add the `const` casts. A macro is not expanded inside
// its own expansion, so they call the real functions, and they work no matter
// whether `blst.h` was included before this header.

#include "../../vendor/blst/bindings/blst.h"

#define blst_p1s_to_affine(dst, points, npoints) \
  blst_p1s_to_affine(dst, (const blst_p1 *const *)(points), npoints)
#define blst_p1s_add(ret, points, npoints) \
  blst_p1s_add(ret, (const blst_p1_affine *const *)(points), npoints)
#define blst_p1s_mult_wbits_precompute(table, wbits, points, npoints) \
  blst_p1s_mult_wbits_precompute(table, wbits, (const blst_p1_affine *const *)(points), npoints)
#define blst_p1s_mult_wbits(ret, table, wbits, npoints, scalars, nbits, scratch) \
  blst_p1s_mult_wbits(ret, table, wbits, npoints, (const byte *const *)(scalars), nbits, scratch)
#define blst_p1s_mult_pippenger(ret, points, npoints, scalars, nbits, scratch) \
  blst_p1s_mult_pippenger(ret, (const blst_p1_affine *const *)(points), npoints, (const byte *const *)(scalars), nbits, scratch)
#define blst_p1s_tile_pippenger(ret, points, npoints, scalars, nbits, scratch, bit0, window) \
  blst_p1s_tile_pippenger(ret, (const blst_p1_affine *const *)(points), npoints, (const byte *const *)(scalars), nbits, scratch, bit0, window)

#define blst_p2s_to_affine(dst, points, npoints) \
  blst_p2s_to_affine(dst, (const blst_p2 *const *)(points), npoints)
#define blst_p2s_add(ret, points, npoints) \
  blst_p2s_add(ret, (const blst_p2_affine *const *)(points), npoints)
#define blst_p2s_mult_wbits_precompute(table, wbits, points, npoints) \
  blst_p2s_mult_wbits_precompute(table, wbits, (const blst_p2_affine *const *)(points), npoints)
#define blst_p2s_mult_wbits(ret, table, wbits, npoints, scalars, nbits, scratch) \
  blst_p2s_mult_wbits(ret, table, wbits, npoints, (const byte *const *)(scalars), nbits, scratch)
#define blst_p2s_mult_pippenger(ret, points, npoints, scalars, nbits, scratch) \
  blst_p2s_mult_pippenger(ret, (const blst_p2_affine *const *)(points), npoints, (const byte *const *)(scalars), nbits, scratch)
#define blst_p2s_tile_pippenger(ret, points, npoints, scalars, nbits, scratch, bit0, window) \
  blst_p2s_tile_pippenger(ret, (const blst_p2_affine *const *)(points), npoints, (const byte *const *)(scalars), nbits, scratch, bit0, window)

#define blst_miller_loop_n(ret, Qs, Ps, n) \
  blst_miller_loop_n(ret, (const blst_p2_affine *const *)(Qs), (const blst_p1_affine *const *)(Ps), n)

#endif
