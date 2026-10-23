"""PeelSight — AI-Assisted Network Detection & Investigation.

Local mode: python -m ml.peelsight.server --workspace /tmp/peelsight-workspace --port 8766
"""

# Keep the existing implementation and import paths compatible. No second server,
# service, storage schema, security pipeline or static asset copy is introduced.
from ml.demo.server import Handler, DemoHTTPServer as PeelSightHTTPServer, main

__all__ = ['Handler', 'PeelSightHTTPServer', 'main']


if __name__ == '__main__':
    main()
