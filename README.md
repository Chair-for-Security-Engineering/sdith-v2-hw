<!--
SPDX-FileCopyrightText: 2026 Stef Halmans, Niklas Höher
SPDX-License-Identifier: LicenseRef-RUB-SecEng
-->

# Storing Less in-the-Head: SDitH-v2 Signing Hardware

Artifact for the Asiacrypt 2026 paper *Storing Less in-the-Head: An
Area-Efficient Hardware Architecture for SDitH-v2*:
[published version (Springer)](https://link.springer.com/chapter/10.1007/978-3-032-45186-6_13),
[free version (ePrint 2026/938)](https://eprint.iacr.org/2026/938).

It contains a SystemVerilog implementation of signing for SDitH-v2, the
version of the SDitH signature scheme submitted to round 2 of the NIST
process for additional post-quantum signatures ([sdith.org](https://sdith.org/)).
It also contains a simulation testbench that checks the signatures against
the official NIST known-answer tests (KATs), and the Vivado flow for the
area results. All 12 configurations of the paper are built from the same
code: security level 1, 3 or 5, fast or short parameter set, and PIOP
variant HP0 or HP1.

## Repository structure

```
rtl/sdith_params_pkg.sv   design parameters
rtl/common/               AES/Rijndael, SHAKE/Keccak, GF multiplier, memories
rtl/sign/                 signing pipeline
rtl/sign/tb/              cocotb testbench and Makefile
synth/                    Vivado flow
scripts/                  KAT download, KAT test driver, KAT parser and paper tables
docs/                     block diagrams
KAT/                      official SDitH-v2 KAT files (downloaded, see below)
shell.nix                 simulation environment (Nix)
requirements.txt          Python packages of the simulation
LICENSES/                 licence texts (see Licence)
```

## Architecture

![Block diagram of sign_top](docs/architecture.svg)

The top level is `rtl/sign/sign_top.sv`. It contains the signing pipeline,
the two AES cores, the SHAKE core and the internal memories. The key, message
and signature are in external memories. `rtl/sign/sign.sv`
sequences the signing phases and shares the cores and memories between
them. All sizes are derived from `rtl/sdith_params_pkg.sv`.

The phases use the memories as follows (R = read, W = write). All phases use
the AES and SHAKE cores.

| Phase | FSM state in `sign.sv` | Tree cache | Scratchpad | Key | Message | Signature |
|---|---|---|---|---|---|---|
| 1 Tree-cache population | `S_DFS` | W | R/W | | | |
| 2 BLC h_aux | `S_PHASE12` | R | R/W | | | R/W |
| 3 BLC h_lines | `S_HLINES` | R | R/W | R | | R/W |
| 4 PIOP prover | `S_PIOP` | R | R/W | R | R | R/W |
| 5 Open random evaluation | `S_OPEN_RAND_EVAL` | | R/W | | | R/W |

In phases 2 to 4, the tree cache is read by the leaf generation, which
recomputes leaves from the stored tree nodes. Between phases 1 and 2, the state `S_WRITE_SALT` copies the salt into the
signature memory.

### Testbench

![Block diagram of the KAT testbench](docs/testbench.svg)

The testbench (`rtl/sign/tb/test_sign.sv` and `test_test_sign_kat.py`)
loads the secret key and message of a KAT entry into the testbench
memories, runs the signing pipeline and compares the signature with the one
in the KAT file. The random salt and seed that the reference implementation
used for that signature are recomputed from the entry's seed with the random
number generator of the NIST KAT generator (AES-256 CTR-DRBG, in
`scripts/kat_to_vectors.py`).

The device under test is `sign`. `test_sign.sv` connects it to the same
cores and memories as `sign_top`, and adds ports to load and read the
memories and to observe the current phase. One part differs: in the level 1
short HP0 configuration, `sign_top` stores the scratchpad words that do not
fit into one block RAM in an additional RAMB18, while the testbench uses
registers for them.

## Requirements

The simulation tools can be installed with Nix or by hand. The Nix shell is
the preferred and tested method. It does not require NixOS.

**Option 1: Nix shell (preferred).** The
[Nix package manager](https://nixos.org/download/) can be installed on any
Linux distribution. `shell.nix` pins all tools
(Verilator 5.044, Python 3.13, cocotb 2.0.1, pycryptodome 3.23, GCC 15.2).
Run

```
nix-shell
```

in the artifact folder. The first call downloads the tools. It opens a
shell in which they are available (the prompt starts with `[nix-shell:`);
leave it with `exit`. A single command can also be run directly, e.g.
`nix-shell --run 'scripts/run_kat.sh sec1_fast_hp0'`. If Nix has no `nixpkgs`
channel, it prints an error about `bashInteractive` first; this is harmless,
it then uses the installed bash.

**Option 2: manual installation.** Use this if Nix is not an option. Needed
are Verilator 5.044, Python 3 with the packages in `requirements.txt`, a C++
compiler, GNU Make and zlib. The Verilator packages of many distributions are too old for cocotb 2.0, which
needs version 5.036 or newer. On Ubuntu 24.04:

```
sudo apt-get install git ca-certificates curl unzip make g++ autoconf flex bison \
    help2man perl libfl-dev zlib1g-dev python3 python3-dev python3-venv

git clone --depth 1 --branch v5.044 https://github.com/verilator/verilator
(cd verilator && autoconf && ./configure && make -j"$(nproc)" && sudo make install)

python3 -m venv .venv
source .venv/bin/activate          # repeat in every new shell
pip install -r requirements.txt
```

Run all simulation commands below in the Nix shell or the activated Python
environment.

**KAT files:** the official KAT files are not included. Download them once
with

```
scripts/get_kat.sh
```

This fetches the SDitH-v2 submission package of round 2 of the NIST
additional signatures process from the NIST website, extracts the six
`PQCsignKAT_*.rsp` files into `KAT/` and checks their SHA-256 checksums. If
the download no longer works, copy the `KAT` folder of the round-2 package
into the artifact root by hand, so that the files end up as
`KAT/sdith_cat<1|3|5>_<fast|short>/PQCsignKAT_*.rsp`. Packages of later rounds
may use different KAT files.

**Synthesis (optional):** AMD Vivado 2024.2. The free ML Standard edition
supports the target FPGA (Artix-7 xc7a100tcsg324-3). Vivado is not part of
the Nix environment.

Tested on x86_64 Linux.

## Reproducing the paper

| Paper | Command | Needs |
|---|---|---|
| Table 4, area and frequency | `synth/run_synth.sh all` | Vivado |
| Table 4, latency | `scripts/run_kat.sh all` | simulation tools |
| Table 5a (area per submodule) | `synth/run_synth.sh sec1_fast_hp0 sec3_fast_hp0 sec5_fast_hp0` | Vivado |
| Table 5b (latency per phase) | `scripts/run_kat.sh sec1_fast_hp0 sec3_fast_hp0 sec5_fast_hp0` | simulation tools |

Then print the tables with

```
scripts/paper_tables.py
```

It collects all results that are available, prints them in the layout of the
paper, and lists below each table the values that differ from the paper.
Missing results are shown as `-`, so it can also be used after running only
some configurations, or without Vivado. The delay is the latency divided by
the frequency, so it needs both results.

The tables use the latency of KAT entry 0, which is the entry that
`run_kat.sh` simulates by default. The latencies in the paper were measured
with a different input, so not all values are equal. The first three phases
should match exactly and the PIOP prover almost exactly. The open random
evaluation can take more than twice or only about half as many cycles as in
the paper, because the number of proof-of-work attempts depends on the input.
It is a small part of the signing time: in the configurations compared so far,
the total latency differs from the paper by up to about 4 %.

The commands are explained in the following sections. Add `--jobs N` to run N
configurations in parallel.

## Configurations

Both scripts below take configuration names of the form
`sec<1|3|5>_<fast|short>_hp<0|1>`, e.g. `sec3_short_hp1`, or `all` for all
12. A name sets the following compile-time defines of
`rtl/sdith_params_pkg.sv`:

| Define | Values |
|---|---|
| `SEC_LEVEL` | 1, 3, 5 |
| `PARAM_SET` | 0 = short, 1 = fast |
| `HALF_POLY` | 0 = HP0, 1 = HP1 |

Two further defines can be set as Make variables (`make sign_kat ...
CACHE_DEPTH=10`) or as environment variables for the scripts
(`CACHE_DEPTH=10 synth/run_synth.sh sec1_fast_hp0`):

- `CACHE_DEPTH`: depth of the GGM tree cache, default 8 for level 1 and 7
  for levels 3 and 5.
- `HCOM_IN_PHASE12=1`: hashes the GGM leaf commitments in the order of the
  specification (the leaf order of BLC.Commit) instead of the order of the
  reference implementation. This removes the separate depth-first pass over
  the tree, but the signatures no longer match the KAT files, which follow
  the reference implementation, so the KAT test reports them as failing.
  Default 0.

## Simulation and KAT tests

The simulation gives the correctness and latency results of the paper
(latency column of Table 4, and Table 5b):

```
scripts/run_kat.sh sec1_fast_hp0          # first KAT entry of one configuration
scripts/run_kat.sh --jobs 12 all          # first KAT entry of all 12 configurations, 12 in parallel
scripts/run_kat.sh --start 10 --count 5 sec3_short_hp1   # KAT entries 10 to 14
```

`--count all` simulates all 100 KAT entries. Logs go to `results/kat/`.
The summary at the end shows per configuration how many KAT entries passed,
the latency in Mcycles and the cycles spent in each signing phase. The
latency differs between KAT entries, mainly because the number of
proof-of-work attempts in the last phase depends on the input.

Simulation time for one KAT entry, measured on one CPU core:

| | fast HP0 | fast HP1 | short HP0 | short HP1 |
|---|---|---|---|---|
| Level 1 | 6 min | 5 min | 27 min | 19 min |
| Level 3 | 15 min | 13 min | 1.9 h | 1.3 h |
| Level 5 | 24 min | 21 min | 2.7 h | 1.9 h |

The testbench can also be run with Make directly:

```
cd rtl/sign/tb
make sign_kat SEC_LEVEL=3 PARAM_SET=1 HALF_POLY=0 KAT_COUNT=1
```

Without `KAT_COUNT` all 100 entries are simulated. `WAVES=1` writes an FST
waveform, `make clean` removes build output.

## Synthesis (Vivado)

The synthesis gives the area results of the paper (LUT to slices in Table 4,
and Table 5a). Run it in a normal shell, outside the Nix shell. Vivado must
be on `PATH`, or set `VIVADO` to its executable.

```
source /tools/Xilinx/Vivado/2024.2/settings64.sh   # puts vivado on PATH (adjust to your install)
synth/run_synth.sh sec1_fast_hp0                    # one configuration
synth/run_synth.sh --jobs 4 all                     # all 12 configurations, 4 in parallel
```

Each configuration takes 10-20 minutes and about 8 GB of RAM. Reports are
written to `synth/results/<config>/`. The summary at the end lists LUT, FF,
BRAM, DSP and estimated slices of `sign_top`, followed by the area per
submodule. The flow places and routes the design with retiming, at the
clock constraint used for the paper. The key, message and signature
memories are not counted.

The frequency in the paper is the highest one for which timing closure was
reached in a search over several clock constraints. The flow does not repeat
this search; it runs once at the constraint that was found, and
`run_info.txt` in the results folder states the worst slack (`wns_ns`). The
constraint is met if the slack is not negative.

Options of `synth/run_synth.sh`:

| Option | Effect |
|---|---|
| `--jobs N` | run N configurations in parallel (default 1) |
| `--threads N` | Vivado threads per run (default 2) |
| `--out DIR` | results folder (default `synth/results`) |
| `--period NS` | use this clock constraint for all configurations |
| `--synth-only` | stop after synthesis, without place and route (faster) |

## Licence

Every file states its copyright holders and licence in an SPDX header; the
full licence texts are in `LICENSES/`.

`rtl/common/rijndael/` is based on
[rijndael-sv](https://github.com/nhoeher/rijndael-sv).

## AI acknowledgement

Generative AI tools were used to assist with parts of the proof-of-concept
implementation. All code was reviewed by the authors and verified by
simulation against the official KATs.
