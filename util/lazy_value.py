from typing import (
    Generic, Optional, Type,
    Union, Callable
)
import util.types as ts

class LazyValue(Generic[ts.T]):
    """Descriptor to represent a "lazy" value. This would be muuuuch cleaner
    with macros, but we don't have them, so here we are

    In order to make a class member be lazy, simply declare it as
    `<name> = LazyValue("<name>")`. Then, instead of initializing it
    with a value, you can either initialize it with a value (at which
    point it will act like a normal member variable) or with a thunk
    (a function which takes no arguments)

    When a LazyValue is accessed, its thunk will be executed and the returned
    value will be both cached and returned

    Note that you should NOT under any circumstances use this to store a
    callable as the value

    See https://realpython.com/python-descriptors/ for an explanation
    of what's going on here
    """
    def __init__(self, name):
        #type: (str) -> None
        # The name under which we will store the thunk in the object's __dict__
        self.fn_name = "_lazy_%s_fn" % name
        # The name under which we will store the cached value in the object's
        # __dict__
        self.val_name = "_lazy_%s" % name


    def __get__(self, obj, type=None):
        #type: (object, Optional[Type]) -> ts.T
        assert self.fn_name in obj.__dict__ or self.val_name in obj.__dict__, \
               "trying to access a lazy value before setting it"

        if not self.val_name in obj.__dict__:
            obj.__dict__[self.val_name] = obj.__dict__[self.fn_name]()
        return obj.__dict__.get(self.val_name) #type: ignore


    def __set__(self, obj, value):
        #type: (object, Union[ts.T, Callable[[], ts.T]]) -> None
        # A bit jenky -- if this is set to a callable, we assume that callable
        # is a thunk and is not the returned value. Thus, don't use
        # thunks that return callables, or this is likely to get weird/broken
        if callable(value):
            # Setting the thunk
            if self.val_name in obj.__dict__:
                del obj.__dict__[self.val_name]
            obj.__dict__[self.fn_name] = value
        else:
            # Setting the actual value
            obj.__dict__[self.val_name] = value
