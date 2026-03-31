## ChaCha20 stream cipher (original 8-byte nonce variant by D.J. Bernstein).
## This is the Yawning/go-lioness compatible variant used internally by Lioness.
##
## Reference: https://cr.yp.to/chacha/chacha-20080128.pdf

import std/endians

const
  ChaChaKeySize*  = 32  ## ChaCha20 key size in bytes
  ChaChaNonceSize* = 8  ## 8-byte nonce (original Bernstein variant, not IETF 12-byte)

type
  ChaCha20Ctx* = object
    ## Internal ChaCha20 state.
    state: array[16, uint32]
    keystream: array[64, byte]
    keystreamPos: int

# ChaCha20 sigma constant
const Sigma = [0x61707865'u32, 0x3320646e'u32, 0x79622d32'u32, 0x6b206574'u32]

template rotl32(v, n: uint32): uint32 =
  (v shl n) or (v shr (32'u32 - n))

template quarterRound(a, b, c, d: var uint32) =
  a += b; d = rotl32(d xor a, 16)
  c += d; b = rotl32(b xor c, 12)
  a += b; d = rotl32(d xor a, 8)
  c += d; b = rotl32(b xor c, 7)

proc loadLE32(src: openArray[byte], offset: int): uint32 {.inline.} =
  result = uint32(src[offset]) or
           (uint32(src[offset + 1]) shl 8) or
           (uint32(src[offset + 2]) shl 16) or
           (uint32(src[offset + 3]) shl 24)

proc storeLE32(dst: var openArray[byte], offset: int, v: uint32) {.inline.} =
  dst[offset]     = byte(v)
  dst[offset + 1] = byte(v shr 8)
  dst[offset + 2] = byte(v shr 16)
  dst[offset + 3] = byte(v shr 24)

proc chacha20Block(state: array[16, uint32], output: var array[64, byte]) =
  ## Generate one 64-byte ChaCha20 keystream block.
  var x = state
  for _ in 0 ..< 10:
    quarterRound(x[0], x[4], x[8],  x[12])
    quarterRound(x[1], x[5], x[9],  x[13])
    quarterRound(x[2], x[6], x[10], x[14])
    quarterRound(x[3], x[7], x[11], x[15])
    quarterRound(x[0], x[5], x[10], x[15])
    quarterRound(x[1], x[6], x[11], x[12])
    quarterRound(x[2], x[7], x[8],  x[13])
    quarterRound(x[3], x[4], x[9],  x[14])
  for i in 0 ..< 16:
    storeLE32(output, i * 4, x[i] + state[i])

proc initChaCha20*(ctx: var ChaCha20Ctx, key: openArray[byte], nonce: openArray[byte]) =
  ## Initialise a ChaCha20 context with a 32-byte key and an 8-byte nonce.
  ## Counter starts at 0.
  doAssert key.len == ChaChaKeySize, "ChaCha20 key must be 32 bytes"
  doAssert nonce.len == ChaChaNonceSize, "ChaCha20 nonce must be 8 bytes (original variant)"

  ctx.state[0] = Sigma[0]
  ctx.state[1] = Sigma[1]
  ctx.state[2] = Sigma[2]
  ctx.state[3] = Sigma[3]

  for i in 0 ..< 8:
    ctx.state[4 + i] = loadLE32(key, i * 4)

  # 8-byte nonce variant: words 12–13 are the 64-bit counter (little-endian),
  # words 14–15 hold the 8-byte nonce.
  ctx.state[12] = 0'u32   # counter low
  ctx.state[13] = 0'u32   # counter high
  ctx.state[14] = loadLE32(nonce, 0)
  ctx.state[15] = loadLE32(nonce, 4)

  ctx.keystreamPos = 64   # trigger block generation on first use

proc xorKeyStream*(ctx: var ChaCha20Ctx, dst: var openArray[byte], src: openArray[byte]) =
  ## XOR src with ChaCha20 keystream, writing to dst.
  ## dst and src must have the same length.
  doAssert dst.len == src.len
  var i = 0
  while i < src.len:
    if ctx.keystreamPos == 64:
      # Refill keystream block
      chacha20Block(ctx.state, ctx.keystream)
      # Increment 64-bit counter (words 12–13)
      ctx.state[12] += 1
      if ctx.state[12] == 0:
        ctx.state[13] += 1
      ctx.keystreamPos = 0
    let available = 64 - ctx.keystreamPos
    let chunk = min(src.len - i, available)
    for j in 0 ..< chunk:
      dst[i + j] = src[i + j] xor ctx.keystream[ctx.keystreamPos + j]
    ctx.keystreamPos += chunk
    i += chunk
