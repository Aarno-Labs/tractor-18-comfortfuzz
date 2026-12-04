

from typing import (
    TypeVar, Union, TYPE_CHECKING,
    List, Optional
)
import util.types as ts
from util.sinks import (
    Constraint as ConstraintBase,
    GetenvConstraint,
    MallocSink,
    IndexSink,
    MemtransferSink,
    DataSink,
    LoopAccessSink,
    InputSink,
    OverReadSink,
    StrcmpConstraint,
    StringSink,
    CommandExecSink,
    BranchConstraint,
    BufferInfo,
    Sink as SinkBase,
    PointOfInterest as PointOfInterestBase
)
if TYPE_CHECKING:
    from util.app_info.app_info_util import (
        AppInfoForAnalysis,
        ServerInfoForAnalysis,
        DeviceInfoForAnalysis,
        OSSFuzzInfoForAnalysis,
    )

PointOfInterest = TypeVar('PointOfInterest',
                          MallocSink,
                          IndexSink,
                          MemtransferSink,
                          DataSink,
                          LoopAccessSink,
                          InputSink,
                          OverReadSink,
                          StringSink,
                          CommandExecSink,
                          BranchConstraint,
                          SinkBase,
                          PointOfInterestBase,
                          ConstraintBase
                         )

Constraint = TypeVar('Constraint',
                     ConstraintBase,
                     BranchConstraint,
                     GetenvConstraint,
                     StrcmpConstraint)

Sink = TypeVar('Sink',
               MallocSink,
               IndexSink,
               MemtransferSink,
               DataSink,
               LoopAccessSink,
               InputSink,
               OverReadSink,
               StringSink,
               CommandExecSink,
               SinkBase,
              )

Gen_AppInfoForAnalysisTy = TypeVar('Gen_AppInfoForAnalysisTy',
                                   bound=Union['AppInfoForAnalysis',
                                               'ServerInfoForAnalysis',
                                               'DeviceInfoForAnalysis',
                                               'OSSFuzzInfoForAnalysis'])

# escape_input takes both bytes and list of ints,
# depending on its caller
#
# I think having them both handled by one function makes
# more sense than splitting them -- they should be performing
# the same logic, just on slightly different data types
# Byte-list payload type inlined here to drop the external dependency.
InputPayload = TypeVar('InputPayload', List[Optional[int]], bytes)
