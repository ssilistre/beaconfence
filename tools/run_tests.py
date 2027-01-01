"""Return the real successful test count on stdout. Fail on an empty or skipped suite."""

import unittest

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover("tests", top_level_dir=".")
    result = unittest.TextTestRunner().run(suite)
    if not result.wasSuccessful() or result.skipped or result.expectedFailures or not result.testsRun:
        raise SystemExit(1)
    print(result.testsRun)
