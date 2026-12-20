# DLL Hijacking and Export Forwarding Lab

A small Windows/C++ laboratory project demonstrating DLL search-order hijacking and export forwarding. The current payload displays a message box when the DLL is loaded, while the generated `.def` file forwards expected exports to a renamed copy of the legitimate DLL.

> **Scope and safety:** Use this project only in an isolated, authorized lab environment or against binaries you own. Do not replace system DLLs or test against production software.

## Project layout

| File | Description |
|---|---|
| `dll_entry.c` | Minimal DLL entry point. Displays a message box on `DLL_PROCESS_ATTACH`. |
| `gen_def.py` | Generates a GNU linker `.def` file from a target DLL export table. |
| `secur32.def` | Export-forwarding definitions generated from `secur32.dll`. |
| `secur32.dll` | Input/sample DLL used to generate the export list. |

The `.venv` directory contains the local Python virtual environment and is not required for the Windows DLL itself.

## How it works

1. An application attempts to load a DLL by name.
2. In a controlled test directory, the search order may resolve that name to the lab DLL first.
3. The lab DLL runs its `DllMain` entry point and displays the demonstration message box.
4. If the application expects exports from the original DLL, the `.def` file forwards those exports to a separately renamed legitimate DLL, such as `secur32_orig.dll`.

This project combines two related concepts:

- **DLL hijacking:** causing an application to load an unintended DLL.
- **DLL proxying/export forwarding:** preserving the expected export names by forwarding them to the legitimate implementation.

Forwarding is not required when the test application does not use any exports from the replaced DLL, but it is usually necessary to prevent missing-entry-point errors in realistic cases.

## Requirements

- Windows x64 test machine or VM
- MinGW-w64 cross-compiler, for example:
  - `x86_64-w64-mingw32-gcc`
  - `x86_64-w64-mingw32-g++`
- Python 3
- Python package `pefile`
- An isolated test executable that you are authorized to analyze

The executable, replacement DLL, and legitimate DLL must use the same architecture. Do not mix x86 and x64 binaries.

## Build the demonstration DLL

From a MinGW-w64 environment:

```bash
x86_64-w64-mingw32-gcc -shared -Wall -Wextra -o dll_entry.dll dll_entry.c
```

For debugging, omit stripping options such as `-s`. Add them only for a final test build if needed.

## Generate an export-forwarding definition file

Create and activate a Python environment, then install `pefile`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pefile
## uv 
uv venv
uv pip install pefile
source .venv/bin/activate
```

Generate a `.def` file from the original DLL. The second argument is the module name of the renamed legitimate DLL, without `.dll`:

```bash
python gen_def.py secur32.dll secur32_orig
```

This produces `secur32.def` with entries similar to:

```text
EXPORTS
    InitializeSecurityContextW=secur32_orig.InitializeSecurityContextW @32
```

Rebuild the proxy DLL with the definition file:

```bash
x86_64-w64-mingw32-gcc -shared -Wall -Wextra \
    -o dll_entry.dll dll_entry.c secur32.def
```

## Controlled test arrangement

For an isolated test directory only:

1. Keep a copy of the legitimate DLL under a different name, such as `secur32_orig.dll`.
2. Rename the built demonstration DLL to the name the test application requests.
3. Place both files beside the authorized test executable, or in the specifically configured test location.
4. Launch the test executable and verify the load behavior with a monitoring tool.

Never overwrite the Windows system copy of a DLL. Restore the test directory after the experiment.

## Verification and troubleshooting

Inspect the generated exports with a PE inspection tool, for example:

```bash
x86_64-w64-mingw32-objdump -p dll_entry.dll
```

Check that:

- the expected export names and ordinals are present;
- forwarding targets reference the renamed legitimate DLL;
- the forwarding target exists in the test directory or an explicitly configured search path;
- all components are x64 (or all x86);
- the application is not loading a different DLL from another search-path location.

Common failures include:

- `STATUS_ENTRYPOINT_NOT_FOUND`: an expected export is absent or has the wrong ordinal;
- application startup crashes: the proxy DLL does not match the original export table or architecture;
- no message box: the application did not load this DLL, or a safer search-path policy selected another copy;
- recursive loading: the forwarding target has the same module name as the replacement DLL;
- loader hangs: work performed from `DllMain` interacts poorly with the Windows loader lock.

## Development notes

`dll_entry.c` currently performs UI work directly from `DllMain`. This is acceptable only as a minimal demonstration and is not a robust production pattern. `DllMain` should remain minimal; avoid blocking operations, complex initialization, loader calls, or thread synchronization there.

The export generator should be reviewed against the exact PE being tested. Forwarded exports, ordinal-only exports, API-set redirections, and differences between Windows versions can require additional handling.

## Defensive perspective

Defenders can investigate suspected DLL hijacking by monitoring:

- unsigned or unexpected DLLs loaded from application directories;
- DLL search paths and relative `LoadLibrary` calls;
- mismatched signatures, hashes, timestamps, and export tables;
- process creation followed by unusual DLL loads;
- changes to application directories and writable search-path locations.

Prefer absolute DLL paths, `LoadLibraryEx` with restricted search flags, code signing, and appropriate directory permissions when developing software that loads DLLs.
