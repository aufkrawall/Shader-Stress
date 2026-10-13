# Developer & Debug Tools

This directory contains standalone, non-mutating developer and debug tooling for ShaderStress.

## Tool Discovery: `discover-debug-tools.ps1`

`discover-debug-tools.ps1` is a generic, non-mutating Windows tool-discovery helper used during development, debugging, and audit tasks.

It does **not** install packages, download tools, edit PATH, or change debugger or system state.

### Outputs

By default, the script writes machine-local discovery evidence under:

```text
%LOCALAPPDATA%\LLMDebugTools\debug-tool-manifest.json
%LOCALAPPDATA%\LLMDebugTools\debug-tool-warnings.txt
%LOCALAPPDATA%\LLMDebugTools\debug-tool-availability.md
```

The output root can be overridden with `-OutputRoot`.

The generic manifest also records a `windows_sdk_debugger_architectures` matrix so architecture-specific Windows SDK copies (x64, x86, ARM64, ARM) are visible independently instead of being hidden behind only the host-preferred result.

### Path Resolution Order

For Windows SDK Debugging Tools (`cdb.exe`, `windbg.exe`, `dumpchk.exe`, `symchk.exe`, `dbh.exe`, `pdbcopy.exe`, `symstore.exe`, `gflags.exe`, `umdh.exe`):
1. Architecture-specific roots from `tool-paths.env` or matching process environment variables (`WINDOWS_SDK_DEBUGGERS_X86`, `WINDOWS_SDK_DEBUGGERS_X64`, `WINDOWS_SDK_DEBUGGERS_ARM`, `WINDOWS_SDK_DEBUGGERS_ARM64`);
2. Standard Windows SDK roots derived from `ProgramFiles(x86)` and `ProgramFiles` (`Windows Kits\10\Debuggers\<arch>\<tool>`);
3. Current `PATH` / `Get-Command`.

For MSVC tools (`dumpbin.exe`, `link.exe`, `lib.exe`, `editbin.exe`, `undname.exe`):
1. `MSVC_TOOLS_X86`, `MSVC_TOOLS_X64`, and `MSVC_TOOLS_ARM64` overrides;
2. Visual Studio installation discovery via `vswhere.exe`;
3. Current `PATH`.

For LLVM tools (`lldb.exe`, `llvm-objdump.exe`, `llvm-readobj.exe`, `llvm-nm.exe`, `llvm-pdbutil.exe`, `llvm-symbolizer.exe`, `llvm-objcopy.exe`):
- `LLVM_ROOT` from `tool-paths.env` (configured by default to point to `toolchains/llvm-mingw-20260519-ucrt-x86_64/llvm-mingw-20260519-ucrt-x86_64/bin`);
- PATH fallback.

Sysinternals and FFmpeg tools check `SYSINTERNALS_ROOT` and `FFMPEG_ROOT`, followed by PATH.

### Usage

Run from the project root:

```powershell
.\tools\discover-debug-tools.ps1 -ProjectRoot .
```

To configure machine-specific paths, copy `tool-paths.example.env` to `tool-paths.env` and fill in the paths. Relative paths are resolved against `-ProjectRoot`. Do not commit `tool-paths.env` or generated manifests to git.
