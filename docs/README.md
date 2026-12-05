# Documentation Index

Welcome to the `bazel-sandbox-windows` technical documentation. This directory captures the system architecture, design evolution, API interception surface, ecosystem comparisons, and verification benchmarks for running hermetic Bazel builds on Windows.

---

## Reading Guide

### 1. Getting Started & Bazel Integration
* **[Root `README.md`](../README.md)** — Overview, quickstart, CLI flags, and trust model.
* **[`integration/README.md`](../integration/README.md)** — Step-by-step instructions for compiling **Bazel 9 LTS** (`bazel-9-windows-sandbox.patch`) or **Bazel 10** (`bazel-10-windows-sandbox.patch`), wiring custom Bazel binaries into **Bazelisk** (`USE_BAZEL_VERSION` & `tools\bazel.bat`), and configuring `.bazelrc`.
* **[`troubleshooting.md`](troubleshooting.md)** — Diagnosing `--sandbox_debug` (`-D`) and `--trace` logs, standalone action replay (`@sandbox_args.txt`, `-e`, `-E`), and resolving undeclared-input, symlink, network, and worker issues.

### 2. Architecture & Internals
* **[`architecture.md`](architecture.md)** — **Software Architect reference.** Covers the subtractive in-place isolation model, module decomposition, 6-stage action lifecycle, binary `FileAccessManifest` FNV-1 path trie, `--filter-inputs` (`NOT_FOUND` masking, `DeclaredInput` `0x2000` junction rescue, `NtQueryDirectoryFile` compaction), `--write-overlay` CoW VFS, `--map-config` per-action path mapping, cross-process file-append reporting, and `/MT` CRT invariants.
* **[`hooked-functions.md`](hooked-functions.md)** — Complete module-by-module reference of all **84 intercepted Windows APIs** (`ntdll.dll`, `kernel32.dll` / `kernelbase.dll`, and `ws2_32.dll`).
* **[`src/enforcement/PROVENANCE.md`](../src/enforcement/PROVENANCE.md)** — Upstream `microsoft/BuildXL` commit lineage and hard-fork divergence summary.

### 3. Project History & Ecosystem Comparisons
* **[`history-and-design-evolution.md`](history-and-design-evolution.md)** — Where this project came from (GSoC 2018 `rongjiecomputer/BuildXL`), why we re-grounded on C++17 and stock upstream Detours, and what happened with every major experiment along the way (NTFS symlink farms, Windows `ProjFS` / `PrjFlt` hydration benchmarks, `ACCESS_DENIED` vs `NOT_FOUND`, the `goyacc` concurrent write race, and the evolution of `--write-overlay`).
* **[`comparisons.md`](comparisons.md)** — Side-by-side comparison against **Bazel's `linux-sandbox`**, **Microsoft Execution Containers (`windows-sandbox-mxc`) & filter drivers (`ProjFS` / `WinFsp`)**, and the **GSoC 2018 prototype**.

### 4. Testing & Benchmarks
* **[`testing-and-benchmarks.md`](testing-and-benchmarks.md)** — The 3-tier verification strategy (GoogleTest enforcement suite, 8-language hermetic E2E matrix, and `smoke.ps1` differential OSS benchmarks across `rules_js`, `rules_ts`, `rules_dotnet`, `abseil-cpp`, `jgit`, and Bazel self-builds) plus `rules_js` Windows runfiles notes.

