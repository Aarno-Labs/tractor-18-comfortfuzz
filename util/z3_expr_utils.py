import z3
import re
from util.utils import decode

from typing import (
    Dict, Set, Union, cast
)

class Z3ExprUtils(object):
    # A class variable to cache expressions to their variables.
    expr_to_variables = {} # type: Dict[int, Set[z3.BitVecRef]]

    TOP_LEVEL_VAR_NAME = '__dfsan_top_level'

    @classmethod
    def get_bv_variables_for(cls, expr):
        #type: (z3.ExprRef) -> Set[z3.BitVecRef]
        """Returns the variables used by the passed *raw z3 expression*.

        The return value is an unordered list of z3 objects representing the
        variables in this expression.

        We simplify the expression before getting the variables for
        a couple of reasons:
        - gettting the variables after simplification will give you the true
          set of variables that matter, not just all the ones mentioned
          in the expression.
        - get_vars is recursive and big enough expressions (like those
          used by nginx) can trigger 'Recursion limit' exceptions. You
          can work around those with sys.setrecursionlimit if simplification
          doesn't do the trick.
        - for really large expressions (like those used by nginx) runtime
          becomes a problem because of this. Running the overflow search
          goes from 1h20m without simplification to just 3 minutes with
          simplifcation

        We disable expanding sign-ext operator using concat and extract
        because: a) it makes getting the variables for some jasper branches
        extremely slow (goes from 5 seconds to 5 minutes) b) we don't support
        concats in other parts of the project.

        We don't use z3.z3util.get_vars for a couple of reasons:
        - It doesn't cache the parts of the tree that it already
        visited. Some expressions that we're interested in (e.g.
        branch constraints for cwebp 0.6) heavily re-use the same
        parts of the tree over and over. Without this caching,
        this function would just go on forever.
        - It's recursive which in some large expressions has led to
        us running into python's max recursion limit.

        Finally, we have an internal (class-level) cache from
        expressions to their corresponding variables, in case we ask
        for the same across an experiment run.
        """
        # We need to use the hash as the key because sets use __eq__
        # and z3 expressions have overridden their __eq__ methods
        key = expr.hash()
        if key in cls.expr_to_variables:
            return cls.expr_to_variables[key]

        simplified = z3.simplify(expr, elim_sign_ext=False)
        checked = set() #type: Set[z3.ExprRef]
        the_vars = set() #type: Set[z3.BitVecRef]
        candidates = [simplified]
        while candidates:
            expr = candidates.pop()
            if expr in the_vars:
                continue

            # No need to go down the same path again
            if expr in checked:
                continue

            if z3.is_const(expr):
                if not z3.z3util.is_expr_val(expr):
                    assert z3.is_bv(expr), "Found non-bv expression: %s" % expr.sexpr()
                    the_vars.add(cast(z3.BitVecRef, expr))
                checked.add(expr)
                continue

            candidates = candidates + expr.children()

            checked.add(expr)

        cls.expr_to_variables[key] = the_vars
        return the_vars


    @staticmethod
    def expr_to_json(expr):
        #type: (z3.ExprRef) -> str
        """Returns a string representation of a raw z3 expression which can be put into json

        The string is the expression in stm2 format
        """
        # In order to serialize to smt2 we need a solver object
        solver = z3.Solver()
        if z3.is_bool(expr):
            solver.add(expr)
        elif z3.is_bv(expr):
            # need to create a boolean top-level expression. the
            # simplest is to say
            #   'expression == some_variable'
            solver.add(expr == z3.BitVec("__FOR_JSON__", expr.size()))
        else:
            raise NotImplementedError("Don't know how to json-ize expression %s" % expr.sexpr())
        return solver.to_smt2()


    @staticmethod
    def expr_from_json(json_in):
        #type: (str) -> z3.ExprRef
        """Parses a z3 expression from a json string

        We save z3 exprs as smt2 strings (see expr_to_json above). This method
        parses that string back into a z3 object, then figures out if the
        original expression was a straight up boolean expression or it was
        a bit-vector expression which got converted to a boolean for serialization
        purposes.
        """
        parsed_lst = z3.parse_smt2_string(json_in)
        if len(parsed_lst) != 1:
            raise TypeError("Got too many expressions from smt2 parser %d expected 1" %
                            len(parsed_lst))

        parsed = parsed_lst[0]
        if not z3.is_bool(parsed):
            raise TypeError("Got a non-boolean expression from smt2: %s" % parsed)

        # Check if this was a non-boolean expression and go 1 level down
        child_info = [idx for (idx, child) in enumerate(parsed.children())
                      if z3.is_const(child) and child.decl().name() == "__FOR_JSON__"]
        if not child_info:
            return parsed

        assert len(child_info) == 1, "Got too many __FOR_JSON__ children: %s" % child_info

        real_child_index = 1 if child_info[0] == 0 else 0
        return parsed.children()[real_child_index]


    @staticmethod
    def raw_z3_expression_bool(expr_in):
        #type: (str) -> z3.BoolRef
        """Imports a boolean dfsan expression

        z3 expressions are serialized as solvers, not individual expressions
        (for Z3 Reasons). Thus, a single expression will come to us as
        a list of one element. We take the value in that list, make sure
        it's a boolRef, and return it
        """
        expr_lst = z3.parse_smt2_string(expr_in)
        if len(expr_lst) != 1:
            raise TypeError("Got too many expressions from smt2 parser %d expected 1" %
                            len(expr_lst))
        expr = expr_lst[0]
        if not z3.is_bool(expr):
            raise TypeError("Got constraint with non-boolean z3 expression: %s" % expr)
        return cast(z3.BoolRef, expr)


    @staticmethod
    def is_our_top_level_var(expr):
        #type: (z3.ExprRef) -> bool
        """Returns True if the passed expression is our top-level one

        See raw_z3_expression_bv for details on what's
        the deal with our top-level expression
        """
        if not z3.is_const(expr):
            return False

        return expr.decl().name() == Z3ExprUtils.TOP_LEVEL_VAR_NAME


    @staticmethod
    def raw_z3_expression_bv(expr_in):
        #type: (str) -> z3.BitVecRef
        """Imports a bitvector dfsan expression

        DFSan saves expressions in SMT2 format, surrounded by a simple solver.

        """
        # The expression is wrapped in a solver with a simple top-level equals operator:
        # (= __dfsan_top_level <our expression>)
        # We need to:
        # - verify that this is indeed what we see
        # - figure out which of the children is our expression
        expr_lst = z3.parse_smt2_string(expr_in)
        if len(expr_lst) != 1:
            raise TypeError("Got too many expressions from smt2 parser %d expected 1" %
                            len(expr_lst))
        expr = expr_lst[0]
        if not z3.is_bool(expr):
            raise TypeError("Got serialized non-boolean top-level expression: %s. "
                            "Type is %s" % (expr, expr.__class__.__name__))

        if Z3ExprUtils.is_our_top_level_var(expr.children()[0]):
            target = expr.children()[1]
        else:
            assert Z3ExprUtils.is_our_top_level_var(expr.children()[1])
            target = expr.children()[0]

        if not z3.is_bv(target):
            raise TypeError("Top-level expression is not a bit-vector: %s. "
                            "Type is %s" % (target, target.__class__.__name__))
        return cast(z3.BitVecRef, target)


    @staticmethod
    def z3_to_raw_str(expr: z3.ExprRef) -> str:
        """Take a z3 expression and return the raw output that
        dfsan_parse would generate"""
        top_level_var_name = "__dfsan_top_level"
        solver = z3.Solver(ctx=expr.ctx)
        top = z3.BitVec(top_level_var_name, expr.size(), ctx=expr.ctx)
        eq = (expr == top)
        solver.add(eq)
        return solver.to_smt2()


    @staticmethod
    def z3_min(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
        return z3.If(a < b, a, b)


    @staticmethod
    def z3_max(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
        return z3.If(a > b, a, b)


    @staticmethod
    def escape_for_z3(s: Union[str, bytes]) -> str:
        """Given a string, make it into a valid z3 variable name

        Replace bad characters with '_'
        """
        r = re.compile("[\w*]")
        return "".join(c if r.match(c) else "_" for c in decode(s))
