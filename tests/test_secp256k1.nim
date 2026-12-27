import
  ../secp256k1,
  std/unittest,
  stew/ptrops

from ../secp256k1/abi import SECP256K1_TAG_PUBKEY_ODD

{.used.}

const
  msg0 = SkMessage([
    0'u8, 0, 0, 0, 0, 0, 0, 0,
    0'u8, 0, 0, 0, 0, 0, 0, 0,
    0'u8, 0, 0, 0, 0, 0, 0, 0,
    0'u8, 0, 0, 0, 0, 0, 0, 0,
  ])
  msg1 = SkMessage([
    1'u8, 0, 0, 0, 0, 0, 0, 0,
    1'u8, 0, 0, 0, 0, 0, 0, 0,
    1'u8, 0, 0, 0, 0, 0, 0, 0,
    1'u8, 0, 0, 0, 0, 0, 0, 0,
  ])
  msg2: array[40, byte] = [
    0'u8, 0, 0, 0, 0, 0, 0, 0,
    0'u8, 0, 0, 0, 0, 0, 0, 0,
    0'u8, 0, 0, 0, 0, 0, 0, 0,
    0'u8, 0, 0, 0, 0, 0, 0, 0,
    0'u8, 0, 0, 0, 0, 0, 0, 0,
  ]

proc workingRng(data: var openArray[byte]): bool =
  for i in 0 ..< data.len:
    data[i] = byte(i + 1)
  true

proc otherRng(data: var openArray[byte]): bool =
  for i in 0 ..< data.len:
    data[i] = byte(i + 2)
  true

proc brokenRng(data: var openArray[byte]): bool = false

suite "secp256k1":
  test "Key ops":
    let
      sk = SkSecretKey.random(workingRng).expect("should get a key")
      pk = sk.toPublicKey()

    check:
      SkSecretKey.fromRaw(sk.toRaw())[].toHex() == sk.toHex()
      SkSecretKey.fromHex(sk.toHex())[].toHex() == sk.toHex()
      SkPublicKey.fromRaw(pk.toRaw())[].toHex() == pk.toHex()
      SkPublicKey.fromRaw(pk.toRawCompressed())[].toHex() == pk.toHex()
      SkPublicKey.fromHex(pk.toHex())[].toHex() == pk.toHex()
      SkXOnlyPublicKey.fromRaw(pk.toXOnly.toRaw())[].toHex() == pk.toXOnly.toHex()
      SkXOnlyPublicKey.fromHex(pk.toXOnly.toHex())[].toHex() == pk.toXOnly.toHex()
      SkSecretKey.random(brokenRng).isErr

  test "Signatures":
    let
      sk = SkSecretKey.random(workingRng)[]
      pk = sk.toPublicKey()
      otherPk = SkSecretKey.random(otherRng)[].toPublicKey()
      sig = sign(sk, msg0)
      sig2 = signRecoverable(sk, msg0)
      sig3 = signSchnorr(sk, msg0, workingRng)[]
      sig4 = signSchnorr(sk, cast[array[SkMessageSize, byte]](msg0), workingRng)[]
      sig5 = signSchnorr(sk, msg2, workingRng)[]

    check:
      verify(sig, msg0, pk)
      not verify(sig, msg0, otherPk)
      not verify(sig, msg1, pk)
      recover(sig2, msg0)[] == pk
      recover(sig2, msg1)[] != pk
      SkSignature.fromDer(sig.toDer())[].toHex() == sig.toHex()
      verify(sig3, msg0, pk)
      sig3 == sig4
      verify(sig5, msg2, pk)

  test "Message":
    check:
      SkMessage.fromBytes([]).isErr()
      SkMessage.fromBytes([0'u8]).isErr()
      SkMessage.fromBytes(array[32, byte](msg0)).isOk()

  test "Negated and tweaked keys":
    var tweak: array[32, byte]
    doAssert workingRng(tweak)

    var one: array[32, byte] # The tweaked x-only key has an odd Y coordinate
    one[31] = 1

    for t in [tweak, one]:
      for negated in [false, true]:
        var sk = SkSecretKey.random(otherRng)[]
        let pk = sk.toPublicKey()
        if negated:
          sk.negate()
          check:
            sk.toPublicKey() != pk
            sk.toPublicKey().toXOnly() == pk.toXOnly()

        # Adding to the secret key or to its public key is the same
        var
          tweakedSk = sk
          tweakedPk = sk.toPublicKey()
        check:
          tweakedSk.tweakAdd(t).isOk
          tweakedPk.tweakAdd(t).isOk
          tweakedPk == tweakedSk.toPublicKey()

        # x-only keys have an even Y coordinate, so negate `sk` if its Y is odd
        if sk.toPublicKey().toRawCompressed()[0] == SECP256K1_TAG_PUBKEY_ODD:
          sk.negate()
        check:
          sk.tweakAdd(t).isOk
          pk.toXOnly().tweakAdd(t)[] == sk.toPublicKey()

        for size in [0, 1, 31]:
          check:
            tweakedPk.tweakAdd(t.toOpenArray(0, size - 1)).isErr
            pk.toXOnly().tweakAdd(t.toOpenArray(0, size - 1)).isErr

    # The sum is the point at infinity
    var sk = SkSecretKey.random(otherRng)[]
    let pk = sk.toPublicKey()
    sk.negate()
    var tweaked = pk
    check:
      tweaked.tweakAdd(sk.toRaw()).isErr
      tweaked == pk

    # Out of range
    for b in tweak.mitems:
      b = 0xff
    check:
      tweaked.tweakAdd(tweak).isErr
      tweaked == pk
      pk.toXOnly().tweakAdd(tweak).isErr

  test "Taproot tweak":
    # https://github.com/bitcoin/bitcoin/blob/v32.1/src/test/data/bip341_wallet_vectors.json#L5-L12
    let
      internal = SkXOnlyPublicKey.fromHex(
        "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d")[]
      tweak = SkSecretKey.fromHex(
        "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70")[]
    check internal.tweakAdd(tweak.toRaw())[].toXOnly().toHex() ==
      "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"

  test "Custom hash function":
    proc customHash(output: ptr byte, x32, y32: SkConstPtrByte, data: pointer): cint
                    {.cdecl, raises: [].} =
      # Save x and y as uncompressed public key
      output[] = 0x04
      copyMem(output.offset(1), cast[pointer](x32), 32)
      copyMem(output.offset(33), cast[pointer](y32), 32)
      return 1

    proc skone(_: type SkSecretKey): SkSecretKey =
      # silence noisy warning: Cannot prove that 'result' is initialized.
      result = SkSecretKey.random(workingRng)[]
      var data: array[SkRawSecretKeySize, byte]
      zeroMem(data[0].addr, data.len)
      data[31] = 1
      copyMem(result.addr, data[0].addr, data.len)

    let
      sone = SkSecretKey.skone()
      sb32 = SkSecretKey.random(workingRng)[]
      pk0  = sone.toPublicKey
      pk1  = sb32.toPublicKey

    var
      # compute using ECDH function with custom hash function
      outputEcdh = ecdh[65](sb32, pk0, customHash, nil).get
      # compute "explicitly"
      pointSer = pk1.toRaw

    check equalMem(outputEcdh.addr, pointSer.addr, 65)
