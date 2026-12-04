The C library in src/ is fuzzed through src/harness.c, which reads one input file and drives the library's public
API from its bytes. AFL++ has run to saturation on it. MISSED.md lists the %(n)d branch directions of the library
that no input has taken yet. Settle each one: write an input file that takes it, or show why no input file can.

In the current directory:
- src/          the library and harness.c. Read only: the harness cannot be changed or rebuilt.
- NOTES.md      the input layout in a few lines; the header comment of src/harness.c gives it byte by byte.
- tests/        a few valid input files%(mkseeds)s.
- MISSED.md     the directions, grouped by function. key = file|line|col|ord|dir|function; line:col is where the
                condition starts; dir T = the condition is true, F = false. "other side taken" means the corpus
                executes the branch and always goes the other way; "not executed" means the function runs but the
                branch never does; "function not entered" means no input calls the function.
- ./run_seeds <file> [<file> ...]
                replays each file on the coverage build and prints, per listed direction, whether the file takes
                it, takes the other side, or does not execute the branch. This is the only measure that counts.
                A file that crashes the program writes no coverage and takes nothing.
- seeds/        put every input file that takes a listed direction here. Experiments go in try/.
- account.json  you write it: one entry per direction.

Give each direction exactly one answer.

  seed        A file in seeds/ that ./run_seeds shows taking the direction.

  impossible  No input file can take the direction. Give the class and the proving line, the one source line
              (file:line) that makes it so:
                dead           the library's own logic rules it out for every input; the proving line is the
                               earlier check that always decides it first.
                infeasible     it needs a value or state no real input can produce, such as a size beyond memory.
                fault_only     it is taken only when an allocation or a system call fails.
                internal_only  it is taken only by setting library-internal state by hand or by calling an internal
                               function directly.
                null_check     it only tests a pointer for NULL. Do not pursue these.
                cpp            it is in the library's C++ interface (a C++ function, overload or wrapper class).
                               The harness drives the C API only. Do not pursue these.

  api_gap     An input could take it through the public API if the harness provided something it does not today:
              a call, an argument value, a call sequence, a callback's behavior, or a connected peer. Give the gap
              a short lowercase name in `gap` and use the same name for every direction with the same cause.
              In `why`, name the public function and what is missing; write it once per gap, not per direction.

  crash       An input takes the direction, but the program then crashes or aborts before coverage is saved, so
              ./run_seeds cannot show it. Put the input in seeds/ and say in `why` where it crashes and why.

  special     You understand why it is missed, but none of the answers above describes it honestly (for example
              the coverage tool counts something that is not a real branch). Do not force it into a class. Write a short explanation
              in `why`, three or four plain sentences that someone who has not read the code can follow.

  unresolved  You could not settle it. Write a short explanation in `why`,
              three or four plain sentences that someone who has not read the code can follow: what happens at
              this branch, why it is neither covered nor impossible, and what would settle it.

Try for a seed before you conclude impossible. Every `impossible` is checked afterwards, by a concolic solver where
it can decide and by the seeds of later runs. A wrong `impossible` is worse than an honest `unresolved`.

Write account.json after the first answers and rewrite it as you go; only account.json and seeds/ are read. It is a
JSON list, `key` copied exactly from MISSED.md:
  {"key": "...", "answer": "seed", "seed": "seeds/<file>"}
  {"key": "...", "answer": "impossible", "class": "dead|infeasible|fault_only|internal_only|null_check|cpp", "line": "file:line", "why": "..."}
  {"key": "...", "answer": "api_gap", "gap": "<name>", "why": "..."}
  {"key": "...", "answer": "crash", "seed": "seeds/<file>", "why": "..."}
  {"key": "...", "answer": "special", "why": "..."}
  {"key": "...", "answer": "unresolved", "why": "..."}
Reply with one line when finished.
