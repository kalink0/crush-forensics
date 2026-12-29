# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Self-contained format decoders.

Packages here import nothing from the rest of Crush and no Qt, so they can be
split out into their own package unchanged. Crush wires them in from the
layer above (parsers), where their status codes become ParseIssues.
"""
