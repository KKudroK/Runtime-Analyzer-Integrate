"""Read-only PodDump input. Version routing does not execute runtime analysis."""
from .errors import InputChangedError, InputFormatError, MemoryReadError
from .memory import ProcessMemory
from .models import (CaptureInfo, CapturedRange, FileMapping, InputLimits,
                     MemoryFragment, MemoryGap, MemoryMapping, Note, ReadResult, ThreadContext)
