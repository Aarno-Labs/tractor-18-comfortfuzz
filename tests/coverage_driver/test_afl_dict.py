"""afl_dict: an afl-fuzz dictionary from the bitcode's string literals."""
from experiments.coverage_driver import afl_dict

LL = rb'''
@.str = private unnamed_addr constant [5 x i8] c"IDAT\00", align 1
@.str.1 = private unnamed_addr constant [12 x i8] c"subscribe\0D\0A\00", align 1
@.str.2 = private unnamed_addr constant [2 x i8] c"x\00", align 1
@.str.3 = private unnamed_addr constant [40 x i8] c"a message that is too long to be a word\00", align 1
@tab = internal constant [4 x i8] c"\01\00\02\03", align 1
@q = private unnamed_addr constant [4 x i8] c"a\22\5C\00", align 1
@n = internal constant [4 x i32] [i32 1, i32 2, i32 3, i32 4], align 16
'''


def test_tokens_are_the_short_string_literals():
    toks = afl_dict.tokens_from_ll(LL)
    assert b'IDAT' in toks and b'subscribe\r\n' in toks and b'a"\\' in toks
    assert b'x' not in toks                                   # one byte: afl-fuzz finds those itself
    assert not any(len(t) > afl_dict.MAX_LEN for t in toks)   # messages are not keywords
    assert not any(b'\0' in t for t in toks)                  # byte tables are not strings


def test_dictionary_file_is_in_afl_format(tmp_path):
    p = tmp_path / 'afl.dict'
    assert afl_dict.write_dict([b'IDAT', b'subscribe\r\n', b'a"\\'], str(p)) == 3
    assert p.read_text().splitlines() == ['"IDAT"', '"subscribe\\x0d\\x0a"', '"a\\x22\\x5c"']


def test_no_bitcode_means_no_dictionary(tmp_path):
    assert afl_dict.build(str(tmp_path / 'missing'), '/nonexistent/llvm-dis', str(tmp_path / 'd')) is None
