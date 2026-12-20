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

Projects currently available in the repository:

- `self_injection` — Basic self-injection research. See the [project README](./self_injection/README.md).
- `remote_injection` — Windows x64 process injection experiments. See the [project README](./remote_injection/README.md).
- `custom_process_dll` — Custom process and DLL initialization. See the [project README](./custom_process_dll/README.md).
- `dll_injection` — Classic Windows DLL injection research. See the [project README](./dll_injection/README.md).
- `hijacking_dll` — DLL search-order hijacking and export-forwarding lab. See the [project README](./hijacking_dll/README.md).
- `primitives` — Windows memory allocation, protection, and execution primitives. See the [project README](./primitives/README.md).
- `pe-parser-lght` — Lightweight PE parser and import/export inspection. See the [project README](./pe-parser-lght/README.md).
- `rdi_srdi` — Reflective DLL loading research. See the [project README](./rdi_srdi/README.md).
- `shellcode_asm` — Linux x86_64 position-independent assembly and shellcode lab. See the [project README](./shellcode_asm/README.md).

## Research Roadmap

The full dependency-ordered roadmap is maintained in [`ROD.md`](./ROD.md).

The roadmap lists techniques in prerequisite order. Its presence does **not** imply an existing implementation; this file only tracks projects that are currently present in the repository.

## Environment

- Windows x64
- C / C++
- Windows API and Native API
- NASM
- Linux x86_64

All experiments are intended for controlled research and laboratory environments.