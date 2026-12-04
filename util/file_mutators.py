"""Functions for mutating files
"""
import os
import shutil
import copy
import z3
from typing import (
    BinaryIO,
)

import ac2_logging

from util.utils import (
    raw_byte_prefix,
    get_raw_byte_info
)
from util.app_info.app_info_util import OSSFuzzInfo

from util.string_gen import (
    StringGen,
    get_string_assignment,
    get_string_assignment_name
)

from util.utils import get_offset_bytes_for_value
import util.types as ts
from util.metadata import Metadata


def _short_path(path: str) -> str:
    """Return the portion of a file path after '/analysis/', or the basename if not found."""
    marker = '/analysis/'
    idx = path.find(marker)
    return path[idx + len(marker):] if idx != -1 else os.path.basename(path)


_MODEL_STRLEN = os.getenv('COMFORT_MODEL_STRLEN', '') == '1'
_MODEL_STRSTR = os.getenv('COMFORT_MODEL_STRSTR', '') == '1'
_STRLEN_GROWTH = int(os.getenv('COMFORT_STRLEN_GROWTH', '64'))


class FileMutatorRaw(ts.FileMutator):
    """Mutates files using simple byte assignment"""

    def __init__(self, info):
        #type: (ts.AppInfoTy) -> None
        self.bad_bytes = info.bad_bytes
        self.use_http_mutator = info.use_http_mutator
        self.use_png_mutator = info.use_png_mutator
        self.use_mavlink_mutator = info.use_mavlink_mutator
        self.use_zip_mutator = info.use_zip_mutator

    def mutate(self,
               seed_file: str,
               mutated_file: str,
               assignments: ts.Assignment,
              ) -> None:
        """Given a solver solution sets the bytes to the file to the corresponding values.

        It also supports string assignments (see _do_string_mutation)
        """
        logger = ac2_logging.logger("file_mutator")
        logger.debug("Creating mutated file %s from assignment:\n%s", _short_path(mutated_file), assignments)

        shutil.copyfile(os.path.expanduser(seed_file), os.path.expanduser(mutated_file))

        if self.use_http_mutator:
            self.do_http_mutation(seed_file, mutated_file, assignments)
            return

        if self.use_png_mutator:
            try:
                self.do_png_mutation(seed_file, mutated_file, assignments)
                return
            except ValueError:
                logger.debug("PNG mutation failed for %s, falling through to raw mutation",
                             _short_path(seed_file))

        if self.use_mavlink_mutator:
            try:
                with open(os.path.expanduser(mutated_file), "r+b") as out_handle:
                    assignments = self._do_string_mutation(out_handle, assignments)
                self.do_mavlink_mutation(mutated_file, mutated_file, assignments)
                return
            except ValueError:
                logger.debug("MAVLink mutation failed for %s, falling through to raw mutation",
                             _short_path(seed_file))

        if self.use_zip_mutator:
            try:
                self.do_zip_mutation(seed_file, mutated_file, assignments)
                return
            except ValueError:
                logger.debug("ZIP mutation failed for %s, falling through to raw mutation",
                             _short_path(seed_file))

        with open(os.path.expanduser(mutated_file), "r+b") as out_handle:
            file_size_assignments = {name: value for name, value in assignments.items()
                                     if name.startswith("file_size_")}
            if len(file_size_assignments) > 1:
                raise ValueError("Expected at most one file_size assignment, got: %s"
                                 % list(file_size_assignments.keys()))
            assignments = self._do_string_mutation(out_handle, assignments)
            for (name, value) in assignments.items():
                if not raw_byte_prefix(name):
                    continue

                info = get_raw_byte_info(name)
                start_offset = info['start']
                stop_offset = info['end']

                assert(start_offset <= stop_offset)

                for (file_offset, byte_value) in get_offset_bytes_for_value(name, value):
                    value_byte_array = bytearray([byte_value])
                    out_handle.seek(file_offset)
                    out_handle.write(value_byte_array)

            if file_size_assignments:
                target_size = next(iter(file_size_assignments.values()))
                self._do_file_size_mutation(out_handle, target_size)

    def do_http_mutation(self,
                         seed_file: str,
                         mutated_file: str,
                         assignments: ts.Assignment) -> None:
        """Mutate a 'true' http file

        Given a string assignment, performs a much simpler mutation
        process for an http file than we normally have to do for strings

        This process preserves content-length and is much easier to
        expand to multiple strings than the base string mutator version.
        While the normal mutator edits strings via byte offsets and string
        lengths, this parses the original http packet and then edits
        individual fields instead of treating it as one giant blob of text

        See util.http_parse.py for details"""
        logger = ac2_logging.logger("string_mutator")

        if any(raw_byte_prefix(name) for name, value in assignments.items()):
            raise NotImplementedError("Don't support raw byte assignments in http mode")

        generated_string = StringGen.get_from_assignments(assignments, self.bad_bytes)
        string_name = get_string_assignment_name(assignments)

        if generated_string is None or string_name is None:
            raise ValueError("http file without string assignment")

        generated_bytes = generated_string.generate_bytes()
        logger.debug("writing string %s ", bytearray(generated_bytes))

        string_assignment = get_string_assignment(string_name, assignments)

        with open(os.path.expanduser(seed_file), "rb") as seed_handle:
            from util.http_parse import HTTPRequest
            req = HTTPRequest(seed_handle)

        req.set_by_offset(string_assignment.start_offset, bytes(generated_bytes))

        logger.debug("writing mutated file to %s" % os.path.expanduser(mutated_file))

        with open(os.path.expanduser(mutated_file), "wb") as out_handle:
            out_handle.write(req.to_bytes())

    def do_png_mutation(self,
                        seed_file: str,
                        mutated_file: str,
                        assignments: ts.Assignment) -> None:
        """Mutate a PNG file while keeping chunk CRCs valid.

        Applies raw byte mutations to chunk data sections, then recomputes
        CRCs. This allows the mutated file to pass libpng's CRC validation
        and reach deeper code paths.

        Mutations to structural fields (signature, chunk length, chunk type,
        CRC bytes) are silently ignored — we always compute CRCs from the
        (possibly mutated) data. So even if the solver assigned values to CRC
        bytes to flip a branch, we discard those and write correct CRCs instead.

        See util/png_parse.py for details."""
        logger = ac2_logging.logger("file_mutator")

        if get_string_assignment_name(assignments) is not None:
            raise NotImplementedError("String assignments not supported in PNG mode")

        with open(os.path.expanduser(seed_file), 'rb') as f:
            from util.png_parse import PNGFile
            png = PNGFile(f)

        for (name, value) in assignments.items():
            if not raw_byte_prefix(name):
                continue
            for (file_offset, byte_value) in get_offset_bytes_for_value(name, value):
                png.set_byte(file_offset, byte_value)

        logger.debug("writing PNG-mutated file to %s", os.path.expanduser(mutated_file))

        with open(os.path.expanduser(mutated_file), 'wb') as f:
            f.write(png.to_bytes())

    def do_zip_mutation(self,
                        seed_file: str,
                        mutated_file: str,
                        assignments: ts.Assignment) -> None:
        """Mutate a ZIP file while keeping structural fields and CRCs valid.

        Mutations are applied only to variable-length regions (file data of
        stored entries, file names, extra fields, comments). For stored
        entries the file-data CRC32 is recomputed in both the local file
        header and the matching central directory header. Other offsets
        (signatures, lengths, offsets, fixed-size header fields) are
        silently skipped, since a ZIP checker bails the moment those
        disagree, hiding the deeper code paths we want to exercise.

        See util/zip_parse.py for details."""
        logger = ac2_logging.logger("file_mutator")

        if get_string_assignment_name(assignments) is not None:
            raise NotImplementedError("String assignments not supported in ZIP mode")

        with open(os.path.expanduser(seed_file), 'rb') as f:
            from util.zip_parse import ZipFile
            zf = ZipFile(f)

        for (name, value) in assignments.items():
            if not raw_byte_prefix(name):
                continue
            for (file_offset, byte_value) in get_offset_bytes_for_value(name, value):
                zf.set_byte(file_offset, byte_value)

        logger.debug("writing ZIP-mutated file to %s", os.path.expanduser(mutated_file))

        with open(os.path.expanduser(mutated_file), 'wb') as f:
            f.write(zf.to_bytes())

    def do_mavlink_mutation(self,
                            seed_file: str,
                            mutated_file: str,
                            assignments: ts.Assignment) -> None:
        """Mutate a MAVLink v2 packet while keeping the X.25 CRC valid.

        Applies raw byte mutations to the packet, then recomputes the
        checksum. This allows the mutated packet to pass MAVLink's CRC
        validation and reach deeper code paths.

        Mutations to the CRC bytes (last 2) are silently ignored — we
        always compute the CRC from the (possibly mutated) content.

        See util/mavlink_parse.py for details."""
        logger = ac2_logging.logger("file_mutator")

        if get_string_assignment_name(assignments) is not None:
            raise NotImplementedError("String assignments not supported in MAVLink mode")

        with open(os.path.expanduser(seed_file), 'rb') as f:
            from util.mavlink_parse import MAVLinkPacket
            pkt = MAVLinkPacket(f)

        for (name, value) in assignments.items():
            if not raw_byte_prefix(name):
                continue
            for (file_offset, byte_value) in get_offset_bytes_for_value(name, value):
                pkt.set_byte(file_offset, byte_value)

        logger.debug("writing MAVLink-mutated file to %s", os.path.expanduser(mutated_file))

        with open(os.path.expanduser(mutated_file), 'wb') as f:
            f.write(pkt.to_bytes())

    def _do_string_mutation(self,
                            out_handle,         #type: BinaryIO
                            assignments         #type: ts.Assignment
                           ):
        #type: (...) -> ts.Assignment
        """Handle the string portion of the assignments

        This includes generating a string to fulfil the string assignment
        and actually mutating the input with it
        """
        logger = ac2_logging.logger("string_mutator")

        # XXX: For strlen and strnlen ---
        # Our logger stores the value of strlen in the form of a strindex_of,
        # looking for the null byte. When trying to manipulate the value of
        # strlen, the solver ends up trying to manipulate the "**index_..." var
        # But that direct assignment doesn't actually make sense.
        #
        # Currently, the string mutator's behavior is coupled with what
        # information is available in the String sink, i.e. the string metadata.
        # The "overflower" func for the StringSink uses a custom subclass of
        # z3.Optimize to add additional constraints such as the offsets into
        # the string.
        #
        # The correct solution is probably to make a more general
        # z3.Optimize subclass that adds constraints for `indexof` vars when it
        # sees any. That involves updates to all the overflow funcs and
        # generalizing what the StringSinkOverFlower's approach. But I feel
        # that change is extensive and requires more diligence and time than
        # what we can currently afford. The following is a band-aid that adds
        # just enough information for strlen and strnlen to be able to be
        # solved for simple cases, but this is technical debt I'm willing to
        # take on.

        indexof_infos_to_add = set()
        for name, value in assignments.items():
            if not name.startswith("**index_"):
                continue
            indexof_info = Metadata.get_first_indexof_info_for(name)
            # Under COMFORT_MODEL_STRSTR the solver constrains the haystack
            # bytes directly; the raw byte writes below place the needle.
            if _MODEL_STRSTR and indexof_info.needle and indexof_info.needle != b'\x00':
                continue
            if indexof_info.string_name not in assignments:
                indexof_infos_to_add.add((name, indexof_info, value))

        for name, info, value in indexof_infos_to_add:
            # value is the absolute address the solver assigned to the indexof
            # variable.  Convert to a string offset by subtracting string_address,
            # clamping to 0 if the solver went below the string base (e.g. value=0).
            # Under COMFORT_MODEL_STRLEN the strlen var is a length, not an
            # address; the solver has already bounded it.
            if _MODEL_STRLEN and (not info.needle or info.needle == b'\x00'):
                # Clamp: the solver bounds only the vars it saw; an unseen
                # one can carry any 64-bit value.
                length = Metadata.get_first_string_info_for(info.string_name).length
                off_val = min(value, length + _STRLEN_GROWTH)
            else:
                # Without the solver-side model the indexof var is unconstrained,
                # so the model can hand back any 64-bit value; an "offset" of
                # 2**64 - 2**36 would size the generated string accordingly
                # (MemoryError / OverflowError in StringGen).  Clamp as the
                # modelled path does.
                length = Metadata.get_first_string_info_for(info.string_name).length
                off_val = min(max(0, value - info.string_address), length + _STRLEN_GROWTH)
            assignments["**off_%s" % name] = off_val
            start = z3.simplify(info.start_expr)
            # A symbolic start pointer (strstr in a loop over tainted
            # offsets) has no single offset; the solver-side model owns it.
            assignments["**off_start_%s" % name] = (
                start.as_long() - info.string_address
                if z3.is_bv_value(start) else 0
            )
            assignments[info.string_name] = off_val

        # End of band-aid for strlen & strnlen ---

        generated_string = StringGen.get_from_assignments(assignments, self.bad_bytes)
        string_name = get_string_assignment_name(assignments)

        if generated_string is None or string_name is None:
            return copy.copy(assignments)

        generated_bytes = generated_string.generate_bytes()
        logger.debug("writing string %s ", bytearray(generated_bytes))

        string_assignment = get_string_assignment(string_name, assignments)

        # Calculate values we're going to need in a bit
        delta_size = string_assignment.new_size - string_assignment.old_size
        new_end_of_string = string_assignment.start_offset + string_assignment.new_size
        old_end_of_string = string_assignment.start_offset + string_assignment.old_size

        # Save the contents of the file that should end up after the new string
        out_handle.seek(old_end_of_string)
        rest_of_file = out_handle.read()

        # Insert our new string
        out_handle.seek(string_assignment.start_offset)
        out_handle.write(bytearray(generated_bytes))

        # Write the saved contents of the file to after the new string
        # XXX: We should be clearing the rest of the file first, in case the
        # new string is shorter than the old string
        out_handle.write(rest_of_file)

        # Make a new copy of assignments with only the (unhandled) byte assignments
        # present
        new_assignments = {} #type: ts.Assignment
        for (name, value) in assignments.items():
            if not raw_byte_prefix(name):
                continue

            info = get_raw_byte_info(name)
            if info['start'] > new_end_of_string:
                # In theory, the below code should work, but as it's not tested, I'm leaving
                # a NotImplementedError here until someone runs into it/tests to make sure this
                # is actually correct
                raise NotImplementedError("We don't currently support/have tests for bytes "
                                          "which are after the end of the string.")

                new_name = "**value_0_%s_%s_%s" % (hex(info['start'] + delta_size),
                                                   hex(info['end'] + delta_size),
                                                   info['endiannes'])
                new_assignments[new_name] = value
            elif info['start'] > string_assignment.start_offset:
                for (file_offset, byte_value) in get_offset_bytes_for_value(name, value):
                    offset_into_string = file_offset - string_assignment.start_offset
                    if offset_into_string >= len(generated_string.chars):
                        continue
                    str_char = generated_string.chars[offset_into_string]
                    if not str_char.contains(byte_value):
                        logger.warning("Raw byte assignment %s=%d conflicts with generated "
                                       "string character at offset %d; keeping the raw byte "
                                       "assignment (will overwrite the filler)",
                                       name, byte_value, offset_into_string)
                new_assignments[name] = value
            else:
                new_assignments[name] = value

        return new_assignments

    def _do_file_size_mutation(self,
                               out_handle,   #type: BinaryIO
                               target_size   #type: int
                              ):
        #type: (...) -> None
        """Resize the file to target_size by padding with null bytes or truncating at the end."""
        out_handle.seek(0, 2)
        current_size = out_handle.tell()

        MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
        if target_size > current_size:
            # Growth is bounded like the solver's file_size_* vars; a
            # 10 MB zero pad makes lil trace 1.4 GB in its timeout.
            growth = int(os.getenv('COMFORT_FILE_GROWTH', '65536'))
            capped_size = min(target_size, MAX_FILE_SIZE, current_size + growth)
            if capped_size > current_size:
                out_handle.write(b'\x00' * (capped_size - current_size))
        elif target_size < current_size:
            out_handle.truncate(target_size)


def test():
    #type: () -> None
    from util.app_info.swfplay_info import get_app_info
    from util.utils import get_app_home

    _test_assignments = {'**value_0_0x278_0x278_little': 248,
                         '**value_0_0x277_0x277_little': 255,
                         '**value_0_0x27d_0x27d_little': 19,
                         '**value_0_0x279_0x279_little': 255,
                         '**value_0_0x27a_0x27a_little': 249,
                         '**value_0_0x283_0x283_little': 17}

    mutator = FileMutatorRaw(get_app_info({}))
    app_home = get_app_home()
    seed_file = os.path.join(app_home, "swfplay-0.5.5", "base",
                             "analysis", "swfplay-0.5.5.swf.SEEDFILE.swf")
    mutator.mutate(seed_file, "/tmp/test.mutated.swf", _test_assignments)


if __name__ == "__main__":
    test()
