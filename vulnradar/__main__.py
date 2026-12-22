"""Package entrypoint for `python -m vulnradar`."""

import sys

from vulnradar.cli import main

if __name__ == "__main__":
    sys.exit(main())
