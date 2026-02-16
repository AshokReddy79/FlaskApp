import sys
import logging
logging.basicConfig(stream=sys.stderr)

# Add the app folder to sys.path
sys.path.insert(0, "/var/www/html/flaskapp")

from flaskapp import app as application
