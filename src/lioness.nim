## LIONESS wide block cipher for Nim.
##
## LIONESS is a wide-block cipher constructed from a stream cipher and a hash
## function, described in:
##   "Two Practical and Provably Secure Block Ciphers: BEAR and LION"
##   by Ross Anderson and Eli Biham (1996).
##
## This implementation uses:
##   - ChaCha20  (8-byte nonce / original Bernstein variant) as the stream cipher
##   - BLAKE2b-512 as a keyed MAC (output truncated to 32 bytes = lSize)
##
## The parameterisation matches applied-mixnetworks/go-lioness so that test
## vectors and interoperability with Sphinx/Katzenpost should hold.
##
## Key layout (192 bytes total):
##   k1 [  0.. 31]  32 bytes  – stream cipher key (round 1)
##   k2 [ 32.. 95]  64 bytes  – hash/MAC key      (round 2)
##   k3 [ 96..127]  32 bytes  – stream cipher key (round 3)
##   k4 [128..191]  64 bytes  – hash/MAC key      (round 4)
##
## Block layout:
##   L  [  0..31]  32 bytes   (= streamCipherKeyLen = lSize)
##   R  [ 32..]    blockSize - 32 bytes
##
## Four rounds (encrypt):
##   R = R ⊕ S( L ⊕ k1 )      stream cipher keyed with (L xor k1)
##   L = L ⊕ H( k2, R )       BLAKE2b-MAC of R, truncated to 32 bytes
##   R = R ⊕ S( L ⊕ k3 )
##   L = L ⊕ H( k4, R )
##
## Decrypt reverses rounds 4→1.

import nimcrypto/blake2
import lioness/chacha20

export chacha20.ChaChaKeySize

const
  StreamCipherKeyLen* = 32
    ## Length in bytes of a ChaCha20 key used as a sub-key in each stream round.

  HashKeyLen* = 64
    ## Length in bytes of a BLAKE2b-512 key used as a sub-key in each hash round.

  KeyLen* = 2 * StreamCipherKeyLen + 2 * HashKeyLen
    ## Total LIONESS key length in bytes (192).

  MinBlockSize* = StreamCipherKeyLen + 1
    ## Minimum plaintext/ciphertext block size: L (32 bytes) + at least 1 byte of R.

type
  LionessError* = object of CatchableError
    ## Raised on invalid arguments.

  LionessCipher* = object
    ## Holds the four round sub-keys derived from the master key.
    ## Create via `newLionessCipher`.
    blockSize: int
    k1: array[StreamCipherKeyLen, byte]
    k2: array[HashKeyLen, byte]
    k3: array[StreamCipherKeyLen, byte]
    k4: array[HashKeyLen, byte]

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

proc xorInto(dst: var openArray[byte], a, b: openArray[byte]) {.inline.} =
  ## dst[i] = a[i] xor b[i]  (all same length)
  for i in 0 ..< dst.len:
    dst[i] = a[i] xor b[i]

proc blake2bMAC(key: openArray[byte], data: openArray[byte],
                outLen: int): seq[byte] =
  ## BLAKE2b keyed hash. Returns `outLen` bytes (truncated from 64-byte digest).
  ## key must be 1..64 bytes; outLen must be 1..64.
  doAssert key.len in 1..64
  doAssert outLen in 1..64
  var ctx: blake2_512
  ctx.init(key)
  ctx.update(data)
  let full = ctx.finish()
  result = newSeq[byte](outLen)
  for i in 0 ..< outLen:
    result[i] = full.data[i]

proc streamXOR(key: openArray[byte], data: var openArray[byte]) =
  ## XOR `data` in-place with ChaCha20 keystream.  Nonce = 8 zero bytes.
  var ctx: ChaCha20Ctx
  var zeroNonce: array[ChaChaNonceSize, byte]
  initChaCha20(ctx, key, zeroNonce)
  xorKeyStream(ctx, data, data)

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

proc newLionessCipher*(key: openArray[byte], blockSize: int): LionessCipher =
  ## Create a new LionessCipher.
  ##
  ## Parameters:
  ##   key       – exactly `KeyLen` (192) bytes
  ##   blockSize – size of blocks to encrypt/decrypt, must be > `StreamCipherKeyLen` (32)
  ##
  ## Raises `LionessError` on invalid arguments.
  if key.len != KeyLen:
    raise newException(LionessError,
      "LIONESS key must be exactly " & $KeyLen & " bytes, got " & $key.len)
  if blockSize <= StreamCipherKeyLen:
    raise newException(LionessError,
      "LIONESS blockSize must be > " & $StreamCipherKeyLen &
      " (lSize), got " & $blockSize)

  result.blockSize = blockSize
  # Slice master key into four sub-keys
  let o1 = 0
  let o2 = o1 + StreamCipherKeyLen
  let o3 = o2 + HashKeyLen
  let o4 = o3 + StreamCipherKeyLen
  for i in 0 ..< StreamCipherKeyLen: result.k1[i] = key[o1 + i]
  for i in 0 ..< HashKeyLen:         result.k2[i] = key[o2 + i]
  for i in 0 ..< StreamCipherKeyLen: result.k3[i] = key[o3 + i]
  for i in 0 ..< HashKeyLen:         result.k4[i] = key[o4 + i]

proc encrypt*(cipher: LionessCipher, plaintext: openArray[byte]): seq[byte] =
  ## Encrypt a block of exactly `cipher.blockSize` bytes.
  ## Returns the ciphertext as a new `seq[byte]`.
  ## Raises `LionessError` if `plaintext.len != blockSize`.
  if plaintext.len != cipher.blockSize:
    raise newException(LionessError,
      "LIONESS encrypt: input length " & $plaintext.len &
      " != blockSize " & $cipher.blockSize)

  let lSize = StreamCipherKeyLen
  let rSize = cipher.blockSize - lSize

  var l = newSeq[byte](lSize)
  var r = newSeq[byte](rSize)
  for i in 0 ..< lSize: l[i] = plaintext[i]
  for i in 0 ..< rSize: r[i] = plaintext[lSize + i]

  # Round 1: R = R ⊕ S(L ⊕ k1)
  var tmp = newSeq[byte](lSize)
  xorInto(tmp, l, cipher.k1)
  streamXOR(tmp, r)

  # Round 2: L = L ⊕ H(k2, R)   [truncated to lSize bytes]
  let h2 = blake2bMAC(cipher.k2, r, lSize)
  xorInto(l, l, h2)

  # Round 3: R = R ⊕ S(L ⊕ k3)
  xorInto(tmp, l, cipher.k3)
  streamXOR(tmp, r)

  # Round 4: L = L ⊕ H(k4, R)
  let h4 = blake2bMAC(cipher.k4, r, lSize)
  xorInto(l, l, h4)

  result = newSeq[byte](cipher.blockSize)
  for i in 0 ..< lSize: result[i] = l[i]
  for i in 0 ..< rSize: result[lSize + i] = r[i]

proc decrypt*(cipher: LionessCipher, ciphertext: openArray[byte]): seq[byte] =
  ## Decrypt a block of exactly `cipher.blockSize` bytes.
  ## Returns the plaintext as a new `seq[byte]`.
  ## Raises `LionessError` if `ciphertext.len != blockSize`.
  if ciphertext.len != cipher.blockSize:
    raise newException(LionessError,
      "LIONESS decrypt: input length " & $ciphertext.len &
      " != blockSize " & $cipher.blockSize)

  let lSize = StreamCipherKeyLen
  let rSize = cipher.blockSize - lSize

  var l = newSeq[byte](lSize)
  var r = newSeq[byte](rSize)
  for i in 0 ..< lSize: l[i] = ciphertext[i]
  for i in 0 ..< rSize: r[i] = ciphertext[lSize + i]

  # Reverse round 4: L = L ⊕ H(k4, R)
  let h4 = blake2bMAC(cipher.k4, r, lSize)
  xorInto(l, l, h4)

  # Reverse round 3: R = R ⊕ S(L ⊕ k3)
  var tmp = newSeq[byte](lSize)
  xorInto(tmp, l, cipher.k3)
  streamXOR(tmp, r)

  # Reverse round 2: L = L ⊕ H(k2, R)
  let h2 = blake2bMAC(cipher.k2, r, lSize)
  xorInto(l, l, h2)

  # Reverse round 1: R = R ⊕ S(L ⊕ k1)
  xorInto(tmp, l, cipher.k1)
  streamXOR(tmp, r)

  result = newSeq[byte](cipher.blockSize)
  for i in 0 ..< lSize: result[i] = l[i]
  for i in 0 ..< rSize: result[lSize + i] = r[i]
