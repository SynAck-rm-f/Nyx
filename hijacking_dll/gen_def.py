import os
import sys
import pefile

if len(sys.argv) < 2:
    print(f"Usage: {sys.argv[0]} <path/to/target.dll> [forward_target_no_ext]")
    sys.exit(1)

pe_path = sys.argv[1]
# Nom de la DLL cible du forwarding (sans .dll), ex. "secur32_orig"
forward_dll = sys.argv[2] if len(sys.argv) >= 3 else os.path.splitext(os.path.basename(pe_path))[0]
out_def = os.path.basename(pe_path).rsplit(".", 1)[0] + ".def"

try:
    pe = pefile.PE(pe_path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])

    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        raise RuntimeError("No export table found in PE")

    lines = ["EXPORTS"]
    for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        ordinal = int(sym.ordinal)
        if ordinal <= 0:
            continue

        if sym.name:
            name = sym.name.decode("utf-8", errors="replace")
            if sym.forwarder:
                fwd = sym.forwarder.decode("utf-8", errors="replace")
                lines.append(f"    {name}={fwd} @{ordinal} NONAME" if False else f"    {name}={fwd} @{ordinal}")
            else:
                lines.append(f"    {name}={forward_dll}.{name} @{ordinal}")
        else:
            # Export par ordinal uniquement : NONAME requis dans un fichier .def GNU ld
            if sym.forwarder:
                fwd = sym.forwarder.decode("utf-8", errors="replace")
                lines.append(f"    ord_{ordinal}={fwd} @{ordinal} NONAME")
            else:
                lines.append(f"    ord_{ordinal}={forward_dll}.#{ordinal} @{ordinal} NONAME")

    with open(out_def, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Successfully created {out_def} ({len(lines) - 1} entries)")
except Exception as exc:
    print(f"Failed to create .def file: {exc}")
    sys.exit(1)