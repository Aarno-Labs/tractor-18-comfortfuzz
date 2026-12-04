from typing import (
    TypeVar, Generic
)
Logger = None
# Either a stack trace or a path, depending on the sink
Ppt = None
SinkName = None
Assignment = None
LogLevel = None
BytesDiskRepr = None
CalcsEntry = None
BranchCalcsEntry = None
MallocSinkCalcsEntry = None
IndexSinkCalcsEntry = None
MemtransferSinkCalcsEntry = None
DataSinkCalcsEntry = None
LoopAccessSinkCalcsEntry = None
InputSinkCalcsEntry = None
StringSinkCalcsEntry = None
OverReadSinkCalcsEntry = None
CommandExecSinkCalcsEntry = None
CalcsFileEntry = None
BranchCalcsEntry = None
GetenvCalcsEntry = None
StrcmpCalcsEntry = None
ConstraintCalcsEntry = None
CalcsFileIndexOfInfo = None
CbRangeDiskRepr = None
CbFileEntry = None
PropsDict = None
TestSpec = None
Alloc = None
Index = None
Memtransfer = None
DataSinkByte = None
DataSink = None
LoopAccess = None
InputSink = None
CharExpr = None
StringSink = None
OverReadSink = None
CommandExecSink = None
DataByte = None
Sink = None
Constraint = None
Cbs = None
AppInfoTy = None
AppInfoForAnalysisTy = None
BuildableInfoTy = None
BuildableInfoForAnalysisTy = None
LocallyBuildableInfoTy = None
LocallyBuildableInfoForAnalysisTy = None
AppOrServerInfoTy = None
AppOrServerInfoForAnalysisTy = None
ServerLikeInfoTy = None
ServerLikeInfoForAnalysisTy = None
Z3Expr = None
Z3Model = None
SetupCleanupFn = None
Solver = None
PptNoBugInfo = None
NoBugsInfo = None
ConstraintsBySrcLoc = None
InjectResult = None
RawByteInfo = None

GetBranchesFn = None
GetCbsFn = None
OverflowFn = None
SolutionTranslator = None
FileValuesExtractor = None
E2EExperimentSpec = None
E2EPathfinderSpec = None
E2EDiodeSpec = None
E2ECodehawkInputSpec = None
E2EBufferOverflowSpec = None
E2EInjectSpec = None
E2EStackInputSpec = None
E2EReadSpec = None
E2EOneShotInputSpec = None
E2ECommandExecSpec = None
OverflowResults = None
OverflowAssignment = None
IndexOfMetadata = None
Payload = None
PreambleDict = None
HostOrConn = None
BackgroundProc = None

T = TypeVar('T')

# Classes representing Protocols in types.pyi. We define them
# here so we can use inheritance in the concrete classes that
# implement the corresponding protocol
SelfTy = TypeVar('SelfTy')
OtherTy = TypeVar('OtherTy')
BoolTy = TypeVar('BoolTy')
class SupportsArith(Generic[SelfTy, OtherTy, BoolTy]):
    """Dummy class that tells mypy "this class supports arithmetic"

    - SelfTy should always be the inheriting class (And is what arithmetic
    operations return)

    - OtherTy is the accepted types for the rhs of the arithmetic op

    - BoolTy is the type returned by __lt__ etc
    """
    pass

SupportsSelfArith = SupportsArith[SelfTy, SelfTy, SelfTy]

class RunnerTy(object):
    """Dummy class that allow us to use inheritance for the runner types"""
    pass


class BugChecker(object):
    """Dummy class that allow us to use inheritance for the bug checker types"""
    pass


class FileMutator(object):
    """Dummy class that allow us to use inheritance for the file mutator types"""
    pass


class AppRunnerTunnel(object):
    """Dummy class that allow us to use inheritance for the AppRunnerTunnel types"""
    pass


class AppRunner(object):
    """Dummy class that allow us to use inheritance for the AppRunner types"""
    pass

class SpawnApp(object):
    """Dummy class that allow us to use inheritance for the SpawnApp types"""
    pass

class MallocOverflower(object):
    """Dummy class to allow us to use inheritance for Overflower protocols"""
    pass
class BufferOverflower(object):
    """Dummy class to allow us to use inheritance for Overflower protocols"""
    pass
class BulkBufferOverflower(object):
    """Dummy class to allow us to use inheritance for Overflower protocols"""
    pass
class Overflower(object):
    """Dummy class to allow us to use inheritance for Overflower protocols"""
    pass
