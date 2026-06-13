# Residentmem - Volatility 3 Plugin

`residentmem` for Volatility 3 obtains the number of memory pages resident in memory per module (exe or dll) and per driver from a Windows memory dump.

> This is the Volatility 3 port. The original Volatility 2.6 version is kept on the `volatility2-latest` branch.

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

## Installation

Copy `residentmem.py` into a directory and point Volatility 3 at it with the
`-p`/`--plugin-dirs` option (or drop it under `volatility3/framework/plugins/windows/`).

## Usage

```
usage: vol.py residentmem.ResidentMem [-h] [--pid [PID ...]]
                                      [--page-size PAGE-SIZE] [--dump]

Counts how many memory pages are resident in a Windows memory image per module
(exe or dll) and per system driver.

optional arguments:
  -h, --help            show this help message and exit
  --pid [PID ...]       Process IDs to include (all other processes are excluded)
                        (e.g. --pid 252  |  --pid 252 452 2852)
  --page-size PAGE-SIZE
                        Page size in bytes used to walk the modules (default: 4096)
  --dump                Dump a CSV (virtual,physical address) file per module/driver
```

Notes on differences from the Volatility 2 version:

- `--pid` now takes a space-separated list (Volatility 3 convention) instead of
  the comma-separated `-p` option.
- `-D DUMP_DIR` is replaced by `--dump`. CSV files are written to Volatility 3's
  global output directory (set with `-o DIR`), one file per module/driver
  (`pid.<pid>.<process>.<module>.csv` and `driver.<module>.csv`).
- The `--logfile` option has been removed: Volatility 3 does not truncate the
  full module/path names, and complete, machine-readable output is available via
  the built-in renderers (`-r csv`, `-r json`, ...).

## Usage example

```
$ python3 vol.py -p /path/to/plugin -o dump-dir -f /path/to/memory.dump residentmem --pid 260 --dump
Volatility 3 Framework 2.28.1
Pid  Process   Module Name  File Version    Module Base   Resident Total Path                              Dump file
260  smss.exe  smss.exe     6.1.7601.24545  0x47760000    32       32    \SystemRoot\System32\smss.exe     pid.260.smss.exe.smss.exe.csv
260  smss.exe  ntdll.dll    -               0x76f40000    177      415   C:\Windows\SYSTEM32\ntdll.dll     pid.260.smss.exe.ntdll.dll.csv
N/A  --        ntoskrnl.exe 6.1.7601.24545  0xf80001867000 1501    1501  \SystemRoot\system32\ntoskrnl.exe driver.ntoskrnl.exe.csv
N/A  --        CLFS.SYS     -               0xf88000cb0000 92      96    \SystemRoot\system32\CLFS.SYS     driver.CLFS.SYS.csv
...
```

For drivers, the `Pid` column is `N/A` and the `Process` column is `--`.

## License

Licensed under the [GNU GPLv3](LICENSE) license.
