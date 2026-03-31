# Package
version       = "0.1.0"
author        = "Reed"
description   = "LIONESS wide block cipher for Nim (ChaCha20 + BLAKE2b)"
license       = "MIT"
srcDir        = "src"

# Dependencies
requires "nim >= 1.6.0"
requires "nimcrypto >= 0.5.4"

# Tasks
task test, "Run all tests":
  exec "nim c -r tests/test_lioness"
