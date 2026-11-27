"""Point d'entrée pour PyInstaller (qui ne gère pas les imports relatifs du __main__)."""

import sys

from cesi_portal.__main__ import main

sys.exit(main())
