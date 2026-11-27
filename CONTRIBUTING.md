# Contributing

Thank you for helping improve `pyjsoncage`.

## Ground rules

- Keep the project dependency-free at runtime.
- Keep Python 3.9 compatibility. Do not use `match` statements, `tomllib`, or newer standard library modules in package code.
- Treat every untrusted payload as hostile. New features fail closed unless the user explicitly opts into a weaker policy.
- Add regression tests for every parser, serializer, pointer, merge patch, CLI, packaging, or diagnostic change.
- Do not include secrets, real tokens, private user data, or payload samples containing personal information in tests.

## Local verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The package itself has zero runtime dependencies. Building distributions locally uses the standard `build` frontend in an isolated environment.

## Security reports

Do not open a public issue for a vulnerability that is not already public. Follow `SECURITY.md`.
