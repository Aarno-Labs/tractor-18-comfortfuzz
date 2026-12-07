# Branch-coverage pipeline for C libraries

Given a C library's source and its public header, this pipeline produces a
fuzzing harness, a corpus, and an account of every branch direction of the
library: covered by an input, or the stated reason it is not.

This file is the whole guide:
- [Prerequisites](#prerequisites)
- [Start here](#start-here), [Architecture and disk layout](#architecture-and-disk-layout)
- [Set up model access](#set-up-model-access)
- [Onboard your own library](#onboard-your-own-library)
- [The samples](#the-samples), [Model access and spend limits](#model-access-and-spend-limits)
- [Commands](#commands), [The image](#the-image)
- [Limits](#limits), [Licence](#licence)

## Prerequisites

- An x86_64 Linux machine. The analysis does not run under emulation.
- Docker (v23+), `git` and `make`. On Ubuntu 24.04:

      sudo apt update
      sudo apt install git make docker.io docker-buildx
      sudo usermod -aG docker $USER      # then log out and back in

  `docker run hello-world` should work without `sudo` before you go on.
- 30 GB of free disk after the image is pulled (the image is about 7 GB).
  A run refuses to start with less, the smoke test below included.
- 8 or more cores recommended.
- A Claude subscription or an Anthropic API key.

## Start here

Get the repository and the image, and check that the image runs on your
machine (no model access needed):

    git clone https://github.com/elahtinen/aarno-tractor-comfortfuzz
    cd aarno-tractor-comfortfuzz
    docker pull ghcr.io/elahtinen/aarno-tractor-coverage:19
    make smoke-quick

It replays a sample library, libcsv, in a few minutes. Near the end it
prints a line that starts `quick libcsv:` with the count of directions
covered, then the directions that are still open. This is a 30-second
fuzzing run, so the count can be below the 265 of 354 that a full run
reaches. That sample is now in `work/libcsv/`.

Two sample libraries ship with their harnesses and results; see
[The samples](#the-samples) to replay them or to see what a finished run
looks like. For a library of your own, go to
[Onboard your own library](#onboard-your-own-library).

## Architecture and disk layout

Almost all of the [pipeline](#3-run-the-pipeline) runs in the container.
It holds a specialized LLVM and the scripts to build and analyze a
library. The `brcov` command drives four phases, with a setup step before
the first and a staging step after it:
- a model writes a harness to exercise the client API
- AFL++ fuzzes the target using the harness
- the coverage is read out: which branch directions were covered
- DIODE, a solver driven by DataFlowSanitizer traces, and then the model
  work on the remaining directions

Where the account then shows that the harness itself keeps a direction
from being taken, [further rounds](#further-rounds) extend the harness.

The library is built in the container, but its source, build and analysis
files are stored in its own directory on the host under `work/`.
The entire `work/` directory is mounted in the container as `/work`.

### `work` directory structure

`work/` holds one directory per library, and `home/` for your sign-in:

    work/
        mylib/       your library
        libcsv/      a sample, copied here by `brcov replay libcsv`
        home/        home directory; holds your sign-in

Removing `work/` returns you to a fresh install. Removing one library's
directory removes everything about that library.

### A library directory

Everything the pipeline knows about a library, and everything it produces
for it, is in that library's directory. Every `brcov` command that takes the
directory writes nothing outside it.

    mylib/
        app.toml     what to build: name, public headers, sources, flags
        src/         the library's source
        harness/     harness.c, written by the model
        corpus/      the harness's test inputs
        results/     the readout, the account, and the inputs found
        .brcov/      everything generated: builds, runs, logs

`.brcov/` can hold gigabytes. It can be deleted when a run is complete:
`harness/`, `corpus/` and `results/` stay. After that, `brcov report` and
`--from` have nothing to read for that run, and the library's spend ledger
starts again from zero.

## Set up model access

A model writes the harness, so onboarding needs your own model access, in
one of two ways. Nothing ships in the image. The samples replay without it.

**Sign in with a Claude subscription.** Once per `work/` directory:

    make login

The command prints a link. Open it in a browser on any machine, sign in to
your Claude account, and paste the code it shows back into the terminal. The
sign-in is kept in `work/home/.claude`, so later runs find it.

**Or use an API key.** Create a key in the Anthropic Console and set it in
the shell you run the commands from; `make shell` passes it into the
container:

    export ANTHROPIC_API_KEY=...

To check either one, open a shell in the container with `make shell` and
run `brcov version`. It ends with `model credentials: login` or
`model credentials: api_key`. If both are
present, the key is used. The differences, the spend limits and the cautions
are in [Model access and spend limits](#model-access-and-spend-limits).

## Onboard your own library

Onboarding does not use the library's build system. You name its `.c`
files and its public header, and the pipeline compiles them itself, with
the instrumentation each phase needs. For a self-contained C library there
is no build to set up.

Onboarding builds and runs the library's code, and code the model wrote.
Read [What a run can touch](#what-a-run-can-touch) first.

Before you start, have:

- The library's source in one directory.
- The names of the `.c` files to compile.
- The name of its public header, or headers.
- Model access: see [Set up model access](#set-up-model-access).

### 1. Put the source in its library directory

The container sees one directory of the host: `work/`, as `/work`. Make
the library's directory there with the source in `src/`, then open a shell
in the image:

    mkdir -p work/mylib && cp -r ~/src/mylib work/mylib/src
    make shell

The shell starts in `/work`, and the `brcov` commands below are typed in
it. A host path such as `~/src/mylib` does not exist in the container.

### 2. Describe the library

    brcov init mylib --source mylib.c --source util.c --header mylib.h

This writes `mylib/app.toml` from the options. `mylib/src/` is left as it
is.

| Option | Meaning |
|---|---|
| `--src DIR` | Copy the library from `DIR` to `mylib/src/`, without `.git`, when it is not there already. |
| `--source F` | A `.c` file to compile, relative to `src/`. Repeat. None for a header-only library. |
| `--header H` | A public header, relative to `src/`. Repeat. |
| `--header H:LO-HI` | Only lines `LO` to `HI` of `H` are public. Use this for a single-header library that declares its internal functions in the same file. |
| `--include D` | An extra include directory, relative to `src/`. Repeat. See [Include directories](#include-directories). |
| `--cflags`, `--libs` | Extra compiler and link flags, for example `--libs -lm`. |
| `--timeout N` | Seconds one run of the harness may take (default 7). |
| `--name NAME` | The library's name in reports (default: the directory's name). Lower-case letters, digits and `-`. |

It ends with the count of public functions it found in the headers, in a
line like this one:

    public API: 12 functions, 31 parameters, 2 structs

Check that count: that set is what the harness is asked to exercise.

You may also edit an `app.toml` file directly; the next run reads it.

    name = "mylib"
    headers = ["mylib.h"]
    sources = ["mylib.c", "util.c"]
    include = []
    system_headers = []
    cflags = ""
    libs = ""
    timeout = 7

Paths in `app.toml` are relative to `src/`. If the function count was wrong,
give the header a line range: `headers = ["mylib.h:40-310"]`.

#### Include directories

The pipeline compiles the library itself, so it has to know where the
library's headers are. It searches the top of `src/` and the directory of
each public header. If the library keeps other headers somewhere else,
name that directory with `--include` (`include` in `app.toml`); a "file
not found" error for one of the library's own headers means one is
missing.

One case is handled for you. If the library carries its own copy of a
header that is also installed in the image, for example its own `png.h`
in `include/`, that directory is added so the library's copy is used, and
a line says so:

    include: include added, so that <png.h> is the library's and not /usr/include/png.h

Two variations of that case need you:

- The library has that header in more than one directory. The command
  stops and names them; put the one to use in `include`.
- The library's copy is not meant for this system, for example a
  `win32/unistd.h`. Name the header in `system_headers` to keep the
  system one: `system_headers = ["unistd.h"]`.

Optional: an `[annotations]` table in `app.toml` tells the harness checker
which parameter is the length of which buffer, which parameters are C
strings and which are outputs. `examples/json-h/app.toml` shows the form.

### 3. Run the pipeline

    brcov onboard mylib

| Step | What it does | Model |
|---|---|---|
| `setup` | Generates the build tree from `app.toml` and the sandbox the model works in. | no |
| `phase1` | The model writes `harness.c` and test inputs, checked after every round. | yes |
| `stage` | The harness and tests become the library's build and seed corpus. | no |
| `phase2` | Instrumented build, then AFL++ until it stops finding new directions. | no |
| `phase3` | The readout: branch directions covered, of the library alone, as `llvm-cov` counts them. | no |
| `phase4` | DIODE, a solver driven by DataFlowSanitizer traces, tries the directions left; then the model settles the rest, writing an input for a direction or the reason none exists; then the account. | optional |
| `gaps` | [Further rounds](#further-rounds) while the account has `api_gap` rows. | yes |

A step that fails stops the run and says how to continue, for example
`--from phase2`. `--to STEP` stops early. `--name RUN` keeps several runs of
one library apart (default `run`). `--afl-jobs N` sets the number of AFL++
instances. `--rounds N` sets the number of model rounds in phase 1
(default 4), and `--model NAME` the model for both model steps.

Once a library has a harness, `brcov onboard` refuses to write another:
`brcov replay mylib` runs the saved one again, and `brcov onboard mylib
--force` has the model write a new one.

`--quick` checks that every step runs, in a few minutes: one 30-second AFL++
round on 2 instances and no model in phase 4. Its readout is not a result.

#### Further rounds

An `api_gap` row is a direction that needs a call the harness does not
make. While the account has such rows, the `gaps` step runs another round:

1. The model adds an entry to the harness for each missing call. An entry
   is a function the program runs when it is started as
   `harness FILE NAME`; started with one argument, the harness behaves as
   before.
2. Every input found so far is replayed on the new harness. If a direction
   that was covered is no longer covered, the round is dropped and the
   account before it stands.
3. If the account had ten or more `api_gap` rows, AFL++ fuzzes each new
   entry for ten minutes.
4. The model settles the rows that were open, and the account is written
   again.

A round is a run of its own, named `RUN_g1`, `RUN_g2` and so on. The
rounds stop when the account has no `api_gap` row, when a round changes
nothing, or after `--gap-rounds N` rounds (default 2; 0 turns them off).
DIODE runs in the first pass only. The rounds need model access and are
skipped without it, and with `--quick`.

`onboard` refuses to start with less than 30 GB free on the disk holding
the library directory (`--min-free-gb`). The sample runs kept between 10 MB
and 10 GB per library, and the DIODE stage holds up to 15 GB of traces while
it runs.

### 4. Read the results

The complete run ends with a final accounting: directions covered, and
for each one left, its status and the reason.

| Status | Meaning |
|---|---|
| `covered` | An input file was observed taking the direction. Always measured, never claimed. |
| `impossible` | The model says no input through the public API can take it, with a reason class (`dead`, `fault_only`, `null_check`, `infeasible`, `internal_only`, `cpp`) and a written reason. |
| `crash` | Reached only by an input that crashes the library. |
| `special` | Needs a particular environment. |
| `api_gap` | Needs a call sequence the harness does not make. |
| `unresolved` | Got no answer. |

`impossible` is the model's claim, not a proof; treat those rows as claims
to review.

When a run finishes, its outputs are copied into the library directory:
the account and the harness of the last round, and the inputs of every
round. A run stopped before phase 4 with `--to` leaves `results/` as it
was.

| Path | What it is |
|---|---|
| `mylib/harness/harness.c` | The harness. `CONSTANTS` and `NOTES.md` beside it are the model's notes. |
| `mylib/corpus/` | The test inputs the model wrote for it |
| `mylib/results/report.txt` | The account, as printed |
| `mylib/results/phase3.json` | The readout |
| `mylib/results/phase4.json` | The account, per direction |
| `mylib/results/seeds/` | The inputs found in phase 4 and in the further rounds. One named `X.call-NAME` is run as `harness X.call-NAME NAME`. |

`brcov replay` leaves `harness/` as it was. If its further rounds extended
the harness, the extended one is `results/harness.c`.

    brcov report mylib          # print the account again
    brcov report mylib RUN      # for a run started with --name RUN

## The samples

json-h and libcsv ship in the image and in this repository under
`examples/`, as library directories: untouched upstream source in `src/`,
the harness and tests the model wrote, and the final results. The companion
repository
[aarno-tractor-benchmark-apps](https://github.com/elahtinen/aarno-tractor-benchmark-apps)
has the record of runs on sixteen libraries, in `results/sixteen-apps.md`.

The samples come with the harness the model wrote for them, so they run
without model access. `brcov replay` does everything after phase 1: it
builds the saved harness, fuzzes it with AFL++, reads out the coverage, runs
the DIODE stage, has the model settle the directions left, and prints the
account. With model access it then runs the
[further rounds](#further-rounds). The model steps run only if you have set
up model access; without it those directions stay `unresolved`.

    make smoke                 # on the host: libcsv through the readout, about 20 minutes
    brcov replay libcsv        # in the container: the whole replay
    brcov replay json-h

`make smoke` stops at the readout, so it prints the count and leaves
`results/` as shipped; its run is named `smoke`.

`brcov replay libcsv` copies the sample from the image into `./libcsv`
when there is no such directory, then replays it there. After that it is
an ordinary library directory.

To check a replay, compare the covered count it prints after fuzzing with
the expected one: 265 of 354 for libcsv, 1181 of 1244 for json-h. Fuzzing
is random, so your count can differ by a few: json-h replays have given
1178 to 1181. The expected counts are from
`examples/<name>/results/phase3.json` in this repository; your own are in
`work/<name>/results/phase3.json`.

## Model access and spend limits

Three steps call a language model through the Claude Code command-line
tool, which is installed in the image: phase 1 writes the harness, the last
part of phase 4 settles the directions that AFL++ and DIODE left, and each
further round extends the harness and settles the rows it opened.
Everything else runs without a model.

| | Sign-in | API key |
|---|---|---|
| What you need | A Claude subscription | An Anthropic Console account with credit |
| Set up | `make login`, once per work directory | `ANTHROPIC_API_KEY` in the environment of every run |
| Cost figures | Estimates priced from token counts | What the key is billed |
| When usage runs out | The run waits for the plan's window to reset | The call fails when the credit is spent |

About the sign-in:

- `make login` needs a terminal. Without the Makefile it is
  `mkdir -p work && docker run --rm -it -v $PWD/work:/work ghcr.io/elahtinen/aarno-tractor-coverage:19 brcov login`.
- A new work directory needs a new sign-in. `brcov logout` removes it.
- The reported cost is an estimate, so the spend limits below bound usage
  only approximately.
- When the plan's usage window is exhausted, the run waits for the reset and
  carries on, which can take hours.
- The pipeline runs unattended under your account. Whether your plan allows
  that is for you to check against its terms.
- The stored sign-in is a credential. It is in `work/home/.claude`, not in
  any library directory, so a library directory can be shared. Do not share
  or archive `work/home`, and do not copy it into an image.

About the key: it is read from the environment at run time and is not
written to disk by the pipeline. Do not put it in a Dockerfile, an image
layer or a file under the work directory.

With neither, phase 1 stops at once with a message saying so, and the model
part of phase 4 and the further rounds are skipped; the report is still
written.

### Spend limits

Each call to the model reports its cost, and the pipeline adds it to the
library's ledger at `mylib/.brcov/runs/arms_param/llm_budget.json`. These
limits apply; a stage stops cleanly before starting a call that would follow
a reached limit.

| Limit | Default | How to change it |
|---|---|---|
| One model call in phase 1 | 10 USD | `--max-usd-per-round` |
| One model call in the last pass | 8 USD | `--max-usd-per-session` |
| The harness edit of one further round | 5 USD | fixed |
| One library, under one run name | 40 USD | `LLM_APP_BUDGET_USD` (0 turns it off) |
| The whole ledger | 150 USD | `LLM_BUDGET_USD` (0 turns it off) |

Run names that differ only in a trailing number (`run`, `run2`) count as
one. The further rounds of a run (`run_g1`, `run_g2`) count as one more,
with 40 USD of their own. A run started with another `--name` has its own 40 USD, so only the
whole-ledger limit bounds a library across run names.

The `LLM_*` variables here and below are read inside the container.
`make shell` passes only `ANTHROPIC_API_KEY` from the host, so `export`
them in the container shell, or pass them with `docker run -e`.

Each library has its own ledger, so the whole-ledger limit is also per
library unless you share one: set `LLM_BUDGET_FILE` to a single path, for
example `/work/llm_budget.json`, and the limit then counts every
library that uses it. Deleting `.brcov/` deletes that library's ledger and
starts its count again. Each entry records which credentials were in use
(`auth`: `api_key` or `login`).

For scale: on the sixteen libraries of the results table the model cost
between 0 and 32 USD per library, 91 USD in total.

When the service reports a rate or usage limit, the pipeline waits and runs
the same call again, for up to `LLM_LIMIT_WAIT_MAX` seconds in total (default
eight hours).

| Variable | Meaning |
|---|---|
| `CLAUDE_CLI` | Path of the command-line tool, if it is not `claude` on `PATH` |
| `LLM_BUDGET_FILE` | Path of the ledger |
| `LLM_LIMIT_RETRY_SECS` | Wait between retries when no reset time is given (default 900) |

## Commands

`brcov` is the one command in the container; `brcov help` lists these:

| Command | What it does |
|---|---|
| `brcov init DIR --header H [--source F ...]` | Describe the library in `DIR/src`: writes `DIR/app.toml` |
| `brcov onboard DIR` | Run the pipeline; the model writes the harness |
| `brcov replay DIR` | Run the pipeline again with the harness saved in `DIR/harness` and `DIR/corpus` |
| `brcov replay libcsv`, `brcov replay json-h` | Copy that sample here and replay it |
| `brcov report DIR [RUN]` | Print a run's account, of its last round |
| `brcov login`, `brcov logout` | Make or remove the sign-in for the model steps |
| `brcov version` | Versions in the image, and the model credentials found |

## The image

### Starting the container yourself

`make shell` is a shortcut for one `docker run` command:

    mkdir -p work
    docker run --rm -it \
        --security-opt seccomp=$PWD/seccomp.json \
        -e ANTHROPIC_API_KEY \
        -v $PWD/work:/work \
        ghcr.io/elahtinen/aarno-tractor-coverage:19 bash

Any directory of yours can be the work directory: `make shell WORK=~/fuzz`,
or `-v ~/fuzz:/work`.

The container runs as the owner of the work directory, not as root, so
files come out owned by you.

`seccomp.json` is Docker's default profile with two additions. Under the
default profile about half of the traced runs would fail without a message,
so the image checks for both when it starts and refuses to run a pipeline
command without them.

- `personality(ADDR_NO_RANDOMIZE)`: traced runs turn address randomisation
  off so that addresses repeat from run to run.
- `unshare`: phase 4 replays run in a private network namespace with only
  loopback, so that a harness which opens a socket behaves the same on every
  run and on every machine.

No capability is added and the container is not privileged.

### What a run can touch

The pipeline builds and runs the library's code, and code the model wrote.
This is not a sandbox. The harness is a C program running with your user's
rights inside the container: it can read and write everything under `/work`,
including other library directories and your sign-in, and outside phase 4
replays it can use the network. Do not onboard a library you would not
build and run yourself.

### Machine size

Every parallel step uses at most half the cores it may run on: AFL++ up to
16 instances, the other steps up to 6 or 8 jobs. Set `COMFORT_FUZZ_CORES` in
the container shell to make the pipeline count fewer (or more) cores. The number of AFL++ instances
changes what AFL++ finds in a given time, so results from a small machine
can differ from the shipped ones.

### Building it from source

`make image` builds everything; `image/versions.env` names every source
and version. The first build compiles LLVM: about 10 minutes on 32
cores, and allow 30 GB of disk and 6 GB of memory per parallel link
(`make image LINK_JOBS=2` on a small machine). The toolchain (LLVM 19.1.2
with a DataFlowSanitizer logging pass and the `dfsan_parse` tool) is in
[aarno-tractor-diode](https://github.com/elahtinen/aarno-tractor-diode).

## Limits

- **C only.** The library and the harness are C; there are no C++
  harnesses yet.
- **The library's own build is not run.** Every `.c` file named in
  `app.toml` is compiled with one set of flags and linked with the harness.
  A library that needs a file its build generates works once that file is
  in `src/`: qrencode, among the sixteen, was onboarded with a hand-written
  `config.h` and `--cflags -DHAVE_CONFIG_H`.
- **Dependencies are not built.** A library can link what is already
  installed in the image, with `--libs`.
- **The model is reached through the Claude Code command-line tool**, with
  your own sign-in or key.

## Licence

MIT; see `LICENSE`. Third-party components, including the two samples'
libraries, are listed in `NOTICE`.
