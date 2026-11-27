# Contributing

Contributions are welcome. Please open an issue before large design changes.

## Development setup

The project has no runtime dependencies. Tests use only the Python standard library.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Required checks

Before submitting a change:

1. Run the complete unittest suite.
2. Run every example in `examples/`.
3. Build the wheel and source distribution.
4. Run `python3 scripts/check_dist.py dist`.
5. Keep runtime dependencies at zero.
6. Keep Python 3.9 compatibility.
7. Add regression tests for every security fix.

## Security rules for contributions

- Do not introduce XML parsing through `xml.etree`, `xml.dom`, `xml.sax`, or Expat for untrusted input.
- Do not add network access, shell execution, dynamic imports, or cryptographic implementations without discussion.
- Do not weaken byte, depth, element, attribute, expansion, or memoryview bounds.
- Keep secret values and raw identity data out of errors, findings, logs, and tests.
- Use deterministic tests. No network, wall-clock dependence, random ordering, or flaky sleeps.

## Style

Use compact standard-library Python, type annotations compatible with Python 3.9, and immutable public result objects. Findings must use stable public codes.
