"""A closed package whose SUBMODULE does not parse.

`broken_sdk.sub` exists in the archive but cannot be read, so a name missing from it
might be there. The rule must refuse — "I could not read it" is never "it is absent".
"""
