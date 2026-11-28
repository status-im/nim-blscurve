# Nim-BLSCurve
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed under either of
#  * Apache License, version 2.0, ([LICENSE-APACHE](LICENSE-APACHE))
#  * MIT license ([LICENSE-MIT](LICENSE-MIT))
# at your option.
# This file may not be copied, modified, or distributed except according to
# those terms.

# blscurve must compile in a C file that already included blst's own header,
# as libraries bundling blst do (e.g. c-kzg-4844).

import std/[os, strutils, unittest]

const blstHeader =
  currentSourcePath.rsplit({DirSep, AltSep}, 1)[0] & "/../vendor/blst/bindings/blst.h"

# Used first, so this module's C file includes `blst.h` before blscurve's header.
proc rawP1Generator(): pointer {.importc: "blst_p1_generator", header: blstHeader.}

import ../blscurve/blst/blst_lowlevel

suite "blst.h included before blscurve":
  test "multi-point operation":
    let points = [cast[ptr cblst_p1](rawP1Generator())]
    var affine: cblst_p1_affine
    blst_p1s_to_affine(affine.addr, points[0].unsafeAddr, 1)
    check bool blst_p1_affine_is_equal(affine.addr, blst_p1_affine_generator())
