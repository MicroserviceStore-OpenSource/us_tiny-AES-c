# TinyAES (tiny-AES-C)

Upstream: kokke / https://github.com/kokke/tiny-AES-C (Unlicense / public domain).  
Microservice wraps AES-256 CBC only.

## Build

1. `make init_repo` — clones `Libs/libraries.txt` into `Libs/tiny-AES-c/`.
2. Apply `Libs/0001-Microservice-Store-Changes-Enable-192-and-256-Bit-Ke.patch` in `Libs/tiny-AES-c/` so AES256 can be selected by compiler switches.
3. `make CONFIG=sim simulator` — x86 smoke test. Pass line: `> usTest : SUCCESS`.

## Configuration

- AES-256 (`-DAES256=1`), CBC only (`-DCBC=1 -DECB=0 -DCTR=0`).
- Main stack size: 756 bytes (Design Decisions).
- One session at a time.
- Max data per CBC call: `US_TINYAES_MAX_DATA_SIZE` (224 bytes). Split larger buffers. No padding.

## Limitations

- Package payload at most 244 bytes.
- CBC lengths must be multiples of 16.
- Do not reuse an IV with the same key.
