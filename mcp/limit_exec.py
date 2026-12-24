"""Set resource limits in a fresh interpreter, then replace it with the scanner."""
import os
import resource
import sys


def limit(kind, ceiling):
    soft, hard = resource.getrlimit(kind)
    bound = min(x for x in (soft, hard, ceiling) if x != resource.RLIM_INFINITY)
    resource.setrlimit(kind, (bound, bound))


if __name__ == "__main__":
    try:
        limit(resource.RLIMIT_CORE, 0)
        limit(resource.RLIMIT_CPU, int(sys.argv[1]) + 1)
        # Darwin does not reliably enforce a process address-space limit.
        if sys.platform.startswith("linux"):
            limit(resource.RLIMIT_AS, 512 * 1024 * 1024)
        os.execv(sys.argv[2], sys.argv[2:])
    except (OSError, ValueError):
        sys.exit("Cannot set child resource limits or run BloodLog")
