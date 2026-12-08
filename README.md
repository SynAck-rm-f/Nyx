# Offensive C/C++ Research Arsenal

A collection of low-level C and C++ research projects focused on Windows internals, process execution, PE loading, memory management, and adversary techniques.

The repository documents practical implementations, technical experiments, and research into mechanisms commonly encountered in offensive security, malware analysis, and endpoint security research.

## Research Areas

- Windows Internals and Process Management
- Process Execution and Memory Manipulation
- PE Format and Manual Mapping
- Shellcode and Position-Independent Code
- Dynamic API Resolution
- System Calls and Native Windows APIs
- Endpoint Security and EDR Telemetry
- Cryptography and Payload Formats
- Anti-Analysis Mechanisms

## Implemented Projects

Projects currently available in the repository, with their corresponding phase in the research roadmap:

- `self_injection` — Basic self-injection research. *(Phase 0.5)*
- `remote_injection` — Windows x64 process injection experiments. *(Phase 0.5)*
- `custom_process_dll` — Custom process and DLL initialization. *(Phase 0.5)*
- `dll_injection` — Classic Windows DLL injection research. *(Phase 0.5)*
- `primitives` — Windows memory allocation, protection, and execution primitives. *(Phase 0.5)*
- `pe-parser-lght` — Lightweight PE parser and import/export inspection. *(Phase 0.5)*
- `rdi_srdi` — Reflective DLL loading research. *(Phase 3 — Process Injection & Execution)*
- `shellcode_asm` — Linux x86_64 position-independent assembly and shellcode lab. *(Phase 0.5 / Phase 4.4)*

## Research Roadmap

The full dependency-ordered roadmap is maintained in [`ROD.md`](./ROD.md).

Techniques are listed there in prerequisite order (Phases 0 through 7, plus Phase 0.5 for already-implemented primitives). Their presence in the roadmap does **not** imply an existing implementation. This file only tracks what is actually implemented — when a technique from the roadmap is completed, it is moved here and marked with its phase.

## Environment

- Windows x64
- C / C++
- Windows API and Native API
- NASM
- Linux x86_64

All experiments are intended for controlled research and laboratory environments.