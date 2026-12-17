# go_md5

x86-64 CLI that hashes strings with MD5 and stops at the first full match against a reference hash.

CPU is always available. Strings of 0-50 bytes are hashed eight at a time with AVX2, or sixteen at a time when the CPU has AVX-512. Longer strings use scalar `crypto/md5`. If an OpenCL GPU can be loaded at runtime, batches go there instead. A discrete GPU is preferred over an integrated one, and it is fed with large overlapped batches. A missing loader, driver, or GPU falls back to the CPU unless a GPU was requested.

`-r rules.txt` applies a hashcat rule file to each input string before hashing. A rule is an ordered list of at most 31 byte operations. Rejects are skipped, not hashed. The printed match is the mutated bytes, not the original line. Rules run on the GPU when one is selected: the word list and the compiled rules are uploaded, and each work-item is one word/rule pair. Words longer than 256 bytes are rejected, matching hashcat. Memory rules (`M`, `4`, `6`, `X`, `Q`) and class rules (`~`) are rejected at load time.

## Requirements

- x86-64-v3 (AVX, AVX2, BMI1, BMI2, FMA)
- Linux kernel 6 or newer, or Windows 11
- GPU path: `libOpenCL.so.1` or `OpenCL.dll`, and a little-endian GPU device

The binary does not link OpenCL. It starts on a machine with no GPU driver.

## Build

```bash
make build
```

That sets `GOAMD64=v3`, `GOEXPERIMENT=simd`, and `CGO_ENABLED=0`. The SIMD experiment turns on `simd/archsimd`, which the CPU path uses to hash eight strings per AVX2 instruction stream. Strings longer than 50 bytes stay on scalar `crypto/md5`. A Windows binary can be cross-compiled with `make windows`.

## Usage

```text
go_md5 [flags] <index-file> [string...]
```

`index-file` is one full MD5: 32 hex digits, or exactly 16 raw bytes. An 8-digit prefix is rejected.

Input strings come from remaining arguments, `-f file` (one per line, trailing CR stripped), or stdin when neither is given. `-f` maps the file and hashes it in place, so the whole file does not have to be copied into the Go heap. It prints a single stderr progress line once a second:

```text
1230/5000 - 83 h/sec - ETA 45s
```

A match is printed to stdout and the process exits. The hot path compares the full digest. A GPU hit is recomputed with `crypto/md5` before it is accepted.

```bash
go_md5 -f words.txt target.md5
go_md5 -r rules/best66.rule -f words.txt target.md5
go_md5 -device cpu target.md5 alpha beta
go_md5 -list-devices
```

| Exit | Meaning |
|---|---|
| 0 | match printed |
| 1 | no match |
| 2 | usage, I/O, platform, or a requested GPU was unavailable |

`-device auto` (the default) falls back to the CPU. `-device gpu` and `-device N` do not.
