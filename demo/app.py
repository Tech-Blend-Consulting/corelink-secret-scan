import os

# Read the connection string from the environment, never from the code.
DATABASE_URL = os.environ["DATABASE_URL"]
