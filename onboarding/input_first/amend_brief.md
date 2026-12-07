harness.c is a fuzzing harness for the C library in src/: it reads one input file and drives the library's public
API from its bytes. Some calls cannot be expressed by any input file today. Add a separate entry for each and leave
everything else as it is.

When the program is started with a second argument, `harness <file> <name>`, main calls only the function for that
name and exits 0. Each function reads its arguments from the bytes of <file> and makes its call. The calls to add:

%(calls)s

A variadic function is called from specific functions you write: fixed format strings with matching valid
arguments, the argument contents taken from <file>, a byte of <file> choosing the format.

Every call must still pass valid memory. If a call in the list can only be made with invalid memory (a length
beyond its allocation, a pointer to nothing), do not add it; list it in NOTES.md under "Not added" with the reason.

An entry that needs a network peer is optional. Add it only if a small, straightforward function does it, with
the harness as its own peer on loopback and the peer's bytes taken from <file>. Otherwise list it under
"Not added"; do not work around problems with it.

Where a call above has no name, give it a short lowercase one. Write the names, one per line, in a file ENTRIES.
Started with one argument, the program runs exactly as it does today. Add a short section to NOTES.md that gives,
for each name, the byte layout its function reads.

harness.c must compile: ./build.sh prints "build OK". Finish when ./check.sh prints RESULT: PASS. Reply with one
line when finished.
