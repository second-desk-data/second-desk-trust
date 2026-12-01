"""CapsuleKit — self describing artifact capsules for the AI era.

A capsule is a package any codebase, tool, dataset, or plugin can
ship so that any agent can know, in one read, exactly what it is,
what it says, and what it does — and can prove those claims by re
running the capsule's bundled checks and recomputing its hashes.

This package is the tooling: a validator and verifier, an inspector,
a packer that drafts capsules from existing Python codebases, and an
MCP server exposing inspection and verification as agent tools.

Python standard library only. The format is defined in SPEC.md
(capsule format 1.0). The format is machine first and, deliberately,
human auditable: an artifact an AI can verify and a human can audit
is worth more than one locked to either reader. CapsuleKit claims
instant exact understanding with proof — nothing more. It does not
claim token savings and does not replace any language.
"""

__version__ = "0.1.0"
CAPSULE_FORMAT = "1.0"

__all__ = ["__version__", "CAPSULE_FORMAT"]
