# LEARNING COPY of origuard/__main__.py. Each "# ^" line explains the code line just above it.

import sys
# ^ Load Python's sys tools (for exiting).
from origuard.cli import main
# ^ Borrow the command's main function.

sys.exit(main())
# ^ Run it and exit with its code. (This file lets you type "python -m origuard check rules.zen".)
