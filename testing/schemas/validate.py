#!/usr/bin/env python3
# @file validate.py
# @brief Checks a JSON document of the standard input against a JSON schema.
# @author Santiago Caicedo
# @date 2026-12-28
# @since 0.7.0
# @copyright Apache-2.0
"""Usage: validate.py SCHEMA SHA256 < DOCUMENT

It ends with 0 if the document is valid, with 1 after one line for each error if
it is not, and with 2 if it cannot tell. Nothing is downloaded: a reference to
another document is an error.
"""

import hashlib
import json
import sys


def main() -> int:
    """Validates the document and returns the exit code."""
    try:
        import jsonschema
    except ImportError:
        print("there is no python3-jsonschema", file=sys.stderr)
        return 2
    path, expected = sys.argv[1:]
    with open(path, "rb") as file:
        contents = file.read()
    if hashlib.sha256(contents).hexdigest() != expected:
        print("the schema is not the one that was reviewed", file=sys.stderr)
        return 2
    schema = json.loads(contents)
    validator = jsonschema.validators.validator_for(schema, default=None)
    if validator is None:
        print("the version of the schema is not known", file=sys.stderr)
        return 2
    validator.check_schema(schema)
    errors = list(validator(schema).iter_errors(json.load(sys.stdin)))
    for error in errors:
        print(f"{error.json_path}: {error.message[:200]!a}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
