"""A declared return type, so the surface is a normal module and not an open one."""

from dataclasses import dataclass


@dataclass
class Message:
    text: str
