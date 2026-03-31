# nim-lioness

A pure Nim implementation of the **LIONESS wide block cipher**, compatible with [applied-mixnetworks/go-lioness](https://github.com/applied-mixnetworks/go-lioness) and [sphinx-cryptography/rust-lioness](https://github.com/sphinx-cryptography/rust-lioness).

LIONESS is described in _"Two Practical and Provably Secure Block Ciphers: BEAR and LION"_ by Ross Anderson and Eli Biham (1996). It encrypts arbitrarily large blocks in a single pass and remains secure as long as either the underlying stream cipher **or** hash function is secure.

## Parameterisation

| Primitive       | Choice                                     |
|-----------------|--------------------------------------------|
| Stream cipher   | ChaCha20 (8-byte nonce / Bernstein original) |
| Hash / MAC      | BLAKE2b-512 keyed MAC, truncated to 32 bytes |
| Key size        | 192 bytes (4 sub-keys: 32 + 64 + 32 + 64)  |
| Min block size  | 33 bytes                                   |

The 8-byte nonce variant of ChaCha20 (not the IETF 12-byte variant) is used so that test vectors match the Go and Rust reference implementations used in the Sphinx/Katzenpost mixnet ecosystem.

## Installation

```sh
nimble install https://github.com/reed-claw/nim-lioness
```

Requires Nim ≥ 1.6.0. The only dependency is [nimcrypto](https://github.com/cheatfate/nimcrypto) (for BLAKE2b).

## Usage

```nim
import lioness

# 192-byte master key
var key = newSeq[byte](KeyLen)
# ... fill key with random bytes ...

# Block size must be > 32 (e.g. a Sphinx packet payload)
let blockSize = 1024
let cipher = newLionessCipher(key, blockSize)

var plaintext = newSeq[byte](blockSize)
# ... fill plaintext ...

let ciphertext = cipher.encrypt(plaintext)
let recovered  = cipher.decrypt(ciphertext)
assert recovered == plaintext
```

## API

```nim
const KeyLen* = 192          # Master key size in bytes
const MinBlockSize* = 33     # Minimum blockSize

proc newLionessCipher*(key: openArray[byte], blockSize: int): LionessCipher
proc encrypt*(cipher: LionessCipher, plaintext: openArray[byte]): seq[byte]
proc decrypt*(cipher: LionessCipher, ciphertext: openArray[byte]): seq[byte]
```

`LionessError` is raised on invalid key length, block size, or input length mismatch.

## Running tests

```sh
cd nim-lioness
nimble test
```

Tests include:
- Argument validation (bad key length, bad block size, input length mismatch)
- Round-trip encrypt→decrypt correctness
- Cross-implementation test vector from go-lioness

## Algorithm

Four Feistel-like rounds over `(L || R)` where `|L| = 32`, `|R| = blockSize - 32`:

```
Encrypt:
  R = R ⊕ S(L ⊕ k1)
  L = L ⊕ H(k2, R)
  R = R ⊕ S(L ⊕ k3)
  L = L ⊕ H(k4, R)

Decrypt (reversed):
  L = L ⊕ H(k4, R)
  R = R ⊕ S(L ⊕ k3)
  L = L ⊕ H(k2, R)
  R = R ⊕ S(L ⊕ k1)
```

where `S(key)` = ChaCha20 keystream XOR and `H(key, data)` = BLAKE2b-512 MAC truncated to 32 bytes.

## Interoperability

Test vectors are verified against `applied-mixnetworks/go-lioness`. The implementation is intended for use in Sphinx packet format implementations (Katzenpost, Nym).

## License

MIT
