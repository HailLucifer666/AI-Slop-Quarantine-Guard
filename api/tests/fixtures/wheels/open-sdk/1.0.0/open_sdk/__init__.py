"""An OPEN surface: a wildcard import means SQG011 cannot enumerate the namespace.

Absence from a namespace you cannot enumerate proves nothing, so every symbol check
against this package must refuse (a coverage issue), never accuse. This is the second
half of the rule's contract, and it needs a real wheel byte-for-byte like the closed one.
"""

from .impl import *

__all__ = ["Thing"]
