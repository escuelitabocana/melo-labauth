"""Shared sign-up, login and account auth for the lab's Flask apps."""
from importlib.metadata import version

from .blueprint import create_blueprint
from .models import metadata

__version__ = version("melo-labauth")
__all__ = ["create_blueprint", "metadata"]
