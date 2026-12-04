import os

from util.app_info.ossfuzz_importers import csv_import_enable
from util.paths import GEN_DIR

# A library directory brings its own <app>_info.py.
if GEN_DIR:
    __path__.append(os.path.join(GEN_DIR, 'app_info'))


# Enable importing ossfuzz modules from a CSV file in this package.
# The original plan was to enable this only when doing the ossfuzz pipeline,
# but it never worked while in the Celery process.
# (worked on ipython though :'()
csv_import_enable()
