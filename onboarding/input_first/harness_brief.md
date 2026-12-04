You are writing a fuzzing harness for a C library from scratch. AFL++ will mutate the input file; your job is to
make sure that everything the library's public API accepts is decided by that file. You do not hunt for particular
branches or special values: AFL++ does that. You make them possible.

In the current directory:
- src/          the library (do not change it). The public API is what its public header(s) declare.
- harness.c     empty: write it. It reads one input file (argv[1]) and exits 0.
- ./build.sh    builds ./harness_cov and ./harness_chk (the same with AddressSanitizer). Run it after every edit.
- ./check.sh    runs tests/ through both and reports, per public function and parameter (and per field of every
                public struct you pass in), how many distinct values reached the library, any crash with its top
                frames, and whether two runs of the same file behave the same.
- tests/        empty: put a few small input files here, enough that every public function is called and every
                parameter takes more than one value. They are AFL++'s starting seeds, so each must exit 0.
- CONSTANTS     (you write it) one line per parameter you fix: `<function>.<param>: <reason>` or
                `<struct>.<field>: <reason>`, the reason being one of: address, pass-through, fault, environment,
                build, single-valid-value (rule 5).

Rules

1. Public API only. Call nothing that the public headers do not declare, and do not write to private or opaque
   structures. Do not call variadic functions (a `...` or va_list parameter); they are exercised separately.

2. Input first. Every argument of every public call, and every field of every public struct you fill in, is read
   from the input file: sizeof(its type) bytes, passed unchanged. Do not choose, filter or adjust values; finding
   values is AFL++'s job.

3. The calls themselves are input. Which public functions run, in what order, how many times, and which earlier
   result each one is given, are all decided by input bytes (for example an opcode stream over a small pool of
   live objects), with a fixed bound on the total work.

4. The only limit you may place on a value is memory validity, so that a crash is the library's and never the
   harness's:
   - every pointer you pass refers to a live object of the type the parameter declares (or is NULL only where
     the header says NULL is accepted);
   - every length or count you pass is no larger than the allocation it describes; clamp it, do not replace it;
   - structures you build are finite and acyclic unless the header says otherwise, and you free what you own.
   A crash whose cause is an argument that breaks one of these is a harness defect: fix it before finishing.

5. A parameter may be fixed only for one of these reasons, stated in the header comment next to it, and only
   the named part is fixed:
   - address: the numeric value of a pointer. What it points to, and whether it is NULL where NULL is accepted,
     still come from input.
   - pass-through: an opaque user pointer the library hands back without reading.
   - fault: making an allocator or system call fail. An allocator callback may be passed or not (input decides)
     but always succeeds.
   - environment: what the sandbox fixes (loopback only, no clock, no files besides the input).
   - build: a compile-time macro; it is not a run-time parameter.
   - single valid value: rule 4 leaves exactly one memory-valid value (for example a size field that must equal
     the size of the structure it sits in).
   This list is closed. If a parameter cannot come from input and none of the six fits, do not invent a reason:
   leave the call out and list the parameter under "Unresolved" in NOTES.md with what stopped you.
   Other callbacks: pass a real function, and let input bytes decide what it returns.

6. Deterministic and bounded: no clock, no randomness, no threads, no fork, no network peer, no file other than
   the input, no resource limits (setrlimit); well under a second per input.

7. The header comment of harness.c documents the input layout byte by byte and is kept accurate. Prefer a layout
   where a short or all-zero file is still a valid, small run.

harness.c must compile: ./build.sh prints "build OK". If the build fails in a file other than harness.c, stop and
say so; do not write the harness.

Finish when ./check.sh prints RESULT: PASS: every public function called, every parameter and passed-in struct
field taking more than one value across tests/ or listed in CONSTANTS, no harness-caused crash, deterministic. Write NOTES.md: the input layout in a few lines, and each constant
parameter with its reason from rule 5. Reply with one line when finished.
