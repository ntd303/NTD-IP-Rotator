"""Launch the installed copy regardless of the caller's working directory."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ntd_ip_rotator.__main__ import main

raise SystemExit(main())
