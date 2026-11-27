# Good first issues

These are intentionally small, well-scoped starter specifications for new contributors. Each one should include tests and documentation.

## 1. Add a fuzz corpus seed directory

Create a small corpus of valid and invalid strict JSON payloads covering nesting, escapes, numbers, Unicode, duplicate keys, and boundary sizes. Wire the corpus into a test that iterates every file without adding dependencies.

## 2. Add CLI coverage for stdin size boundaries

Add tests that pipe exactly the configured byte cap and one byte over the cap to `pyjsoncage check -`. Verify exit status and stable output text.

## 3. Add number spelling regression cases

Add a generated matrix of valid and invalid number spellings, including exponent signs, fractions, leading zeroes, unsafe integers, overflow, and underflow. Keep the matrix in plain unittest code.

## 4. Add JSON Pointer fixture table

Create a table of RFC 6901 examples and adversarial cases. Include empty keys, tilde escapes, canonical array indexes, and traversal through primitive values.

## 5. Add merge patch immutability assertions

Add object graphs with nested arrays and objects. Prove neither target nor patch is mutated and prove replacement arrays are deep copies.

## 6. Add canonicalization round-trip matrix

Canonicalize representative documents, parse the result with `parse_safe_json`, and compare data equality and output stability across repeated runs.

## 7. Add a Windows-safe CLI file test

Isolate path and file-type logic so a regular-file success case can be tested without platform-specific FIFO assumptions. Keep symlink and FIFO tests platform aware.

## 8. Add diagnostic snapshot tests

Freeze the exact `InspectionResult.to_dict()` shape for duplicate keys, dangerous keys, malformed UTF-8, and depth-cap failures. Assert no full payload appears in the result.

## 9. Add benchmark smoke script

Add a standard-library-only script that times a small valid payload, a capped deep payload, and a canonicalization. It should print timings but never enforce fragile performance thresholds in CI.

## 10. Add API typing examples

Add a small typed example file using the public API and confirm `py.typed` is shipped in the wheel. Do not add a type checker dependency; compile the example with the standard library.
