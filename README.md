# pyjsoncage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pyjsoncage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pyjsoncage)

`pyjsoncage` is a zero-dependency Python security library for strict JSON parsing, inspection, canonicalization, JSON Pointer resolution, and JSON Merge Patch. It implements RFC 8259 syntax with I-JSON oriented interoperability checks and fail-closed resource limits.

The package is prepared for PyPI publication, but this repository does not claim that a release has already been published on PyPI. Until publication is complete, install from a local checkout or another explicitly trusted source.

## Why `json.loads()` is not enough

Python's standard `json` module is a correct general-purpose parser for trusted input, but it is not a security boundary for attacker-controlled payloads.

### Duplicate-key smuggling

RFC 8259 says object names ought to be unique, but it does not require every implementation to reject duplicates. Python keeps the last value:

```python
import json
json.loads('{"role":"user","role":"admin"}')["role"]
# "admin"
```

Escape-equivalent keys are worse. These two spellings decode to the same key:

```json
{"role":"user","ro\u006ce":"admin"}
```

Different proxies, validators, application servers, and databases can choose different duplicate-key behavior. An attacker can use that differential to make one layer validate `user` while another layer executes or stores `admin`. `pyjsoncage` decodes keys before comparison and rejects duplicates at every nesting level by default. Object keys supplied as Python data are also compared after valid UTF-16 surrogate pairs are combined, so a split pair spelling and the equivalent astral character cannot smuggle two different values for one semantic key.

### Non-standard numbers accepted by Python

Python's `json.loads()` accepts `NaN`, `Infinity`, and `-Infinity` even though they are not valid JSON:

```python
json.loads('{"x": NaN}')
# {'x': nan}
```

Those values can cross into a downstream service as invalid JSON, become missing values, or create a parser differential. `pyjsoncage` rejects them unconditionally.

### Stack-overflow denial of service

The standard parser uses recursive Python calls for nested containers. A sufficiently deep payload can hit `RecursionError` before an application gets a useful security error:

```python
json.loads("[" * 50000)
# RecursionError on ordinary Python recursion limits
```

`pyjsoncage` uses an explicit heap stack rather than recursive Python parser calls. Input such as fifty thousand opening brackets fails with `JSONCAGE_MAX_DEPTH` at the configured limit instead of consuming the Python call stack.

### Numeric interoperability

JSON numbers have arbitrary mathematical precision in the grammar, but most languages map them to finite binary or decimal types. Integers above the exact IEEE-754 safe integer range can round in a JavaScript consumer while remaining exact in Python or a database. Very large exponents can become infinity in an IEEE-754 consumer while being rejected elsewhere, and very small nonzero values can collapse to zero. Extremely long integer spellings can also trigger costly integer conversion paths, the class of problem behind CVE-2020-10735.

`pyjsoncage` rejects finite range overflow and nonzero underflow to zero by default, caps numeric literal digits, and can reject unsafe integers with `reject_unsafe_integers=True`.

### Unicode and encoding confusion

Lone UTF-16 surrogates, UTF-8 byte order marks, malformed UTF-8, NUL characters in keys, and non-standard JSON extensions are frequent sources of parser differentials. `pyjsoncage` rejects them fail-closed according to the options below.

## Install

After publication:

```sh
python3 -m pip install pyjsoncage
```

The PyPI name is intended for this project but is not claimed to be published on PyPI yet. For local development before publication:

```sh
PYTHONPATH=src python3 -c 'import pyjsoncage; print(pyjsoncage.__version__)'
```

## Quick start

```python
from pyjsoncage import parse_safe_json, inspect_json_payload

value = parse_safe_json('{"user":{"roles":["editor"]}}')

report = inspect_json_payload('{"a":1,"\\u0061":2}')
if not report.ok:
    for finding in report.findings:
        print(finding.code, finding.message)
```

`inspect_json_payload` does not throw for malformed or unsafe payload bytes. It returns frozen structured findings and resource statistics. Invalid library options still throw because they are programmer errors rather than payload data.

## API

### `parse_safe_json(text, options=None, **overrides)`

Parses a Python string containing one strict JSON value. Raises `JsonCageError` on the first violation. Input size is measured in UTF-8 bytes even though the input is a string.

Parsed values use ordinary immutable and mutable Python JSON types: `dict`, `list`, `str`, `int`, `float`, `bool`, and `None`. Dictionary key order is the input order for accepted unique keys.

### `parse_safe_json_bytes(data, options=None, **overrides)`

Accepts `bytes`, `bytearray`, or a contiguous `memoryview`. Bytes are decoded with strict UTF-8 error handling. Invalid UTF-8, overlong encodings, and encoded UTF-16 surrogate sequences fail with `JSONCAGE_INVALID_UTF8`. A leading byte order mark is rejected by default with `JSONCAGE_BOM_REJECTED`.

### `JsonCage(default_options=None)` and `create_json_cage()`

Creates a reusable configured security boundary:

```python
from pyjsoncage import JsonCage

cage = JsonCage({
    "max_bytes": 16384,
    "max_depth": 8,
    "reject_unsafe_integers": True,
})

payload = cage.parse('{"id":9007199254740991}')
report = cage.inspect('{"id":9007199254740993}')
```

Methods are `parse`, `parse_bytes`, `inspect`, `resolve_pointer`, `apply_merge_patch`, `canonicalize`, and `stringify`. Per-call keyword options override instance defaults.

### `inspect_json_payload(input_value, options=None, **overrides)`

Returns a frozen `InspectionResult`:

```python
InspectionResult(
    ok=False,
    findings=(
        Finding(
            code="JSONCAGE_DUPLICATE_KEY",
            message="duplicate object key after Unicode escape decoding",
            position=7,
            key="a",
        ),
    ),
    stats=JsonStats(
        bytes=18,
        max_depth_observed=1,
        total_nodes=3,
        duplicate_keys_found=1,
        dangerous_keys_found=0,
        unsafe_integers_found=0,
        lone_surrogates_found=0,
    ),
)
```

Recoverable policy violations such as duplicate keys can be collected while the audit continues. Fatal syntax and resource violations end the audit at the first unrecoverable point. Explicitly opting into `duplicate_keys="first"` or `"last"` accepts those duplicates for parsing, but the statistics still count them.

### `resolve_json_pointer(document, pointer, options=None, **overrides)`

Resolves an RFC 6901 JSON Pointer.

```python
from pyjsoncage import resolve_json_pointer

resolve_json_pointer({"a/b": [{"~key": 1}]}, "/a~1b/0/~0key")
# 1
```

Security behavior:

- `~0` and `~1` are the only accepted tilde escapes.
- Decoding is single-pass, so `~01` correctly means `~1`.
- `__proto__`, `constructor`, and `prototype` segments are rejected.
- Only exact `dict` and `list` container types are traversed. Attribute access is never used.
- Object key lookup treats a valid UTF-16 surrogate pair and its equivalent astral character as the same semantic key, and rejects ambiguous objects containing both spellings.
- Array indexes must be canonical non-negative decimal integers.
- Leading zeros, negative indexes, the JSON Patch append token `-`, and out-of-range indexes are rejected.
- Lone UTF-16 surrogates in pointer segments are rejected.
- Pointer byte, segment-count, and segment-length limits are enforced before or during traversal.

### `apply_safe_merge_patch(target, patch, options=None, **overrides)`

Applies an RFC 7396 JSON Merge Patch without mutating either input.

```python
from pyjsoncage import apply_safe_merge_patch

target = {"a": {"keep": 1, "remove": 2}}
patch = {"a": {"remove": None, "added": 3}}
result = apply_safe_merge_patch(target, patch)
# result == {"a": {"keep": 1, "added": 3}}
# target and patch are unchanged
```

Security behavior:

- The output is freshly allocated.
- Prototype pollution keys are rejected by default, stripped only with `proto_policy="strip"`, or accepted only with explicit `proto_policy="allow"`.
- Arrays are replacement values, as required by RFC 7396.
- Depth, key-count, array-length, string-length, numeric-digit, and total-node limits are enforced on attacker-controlled input before merging and again on generated output.
- Cyclic object graphs, unsupported values, non-string object keys, non-finite numbers, and lone surrogates fail closed, including in branches that the patch would later remove or replace.
- Target and patch keys are matched after valid UTF-16 surrogate pairs are combined, and collisions between equivalent spellings are rejected as duplicates.
- The algorithm uses explicit work stacks rather than recursive Python calls.

### `canonicalize_json(value, options=None, **overrides)`

Serializes strict JSON with object keys sorted by UTF-16 code unit order. The output is deterministic for equivalent data and is suitable as input to a hashing or signing pipeline. Number formatting follows ECMAScript-compatible shortest round-trip formatting for finite Python floats, and negative zero is normalized to `0`.

This is inspired by RFC 8785 and matches the `jsoncage` key-ordering model, but callers should treat it as pyjsoncage canonical JSON rather than claiming formal RFC 8785 conformance without an external conformance suite.

### `stringify_safe_json(value, options=None, **overrides)`

Serializes strict JSON while preserving object insertion order. Both serializers reject unsupported values instead of silently dropping object properties or converting arbitrary Python objects to JSON values. Cycles, lone surrogates, non-string keys, unsupported types, excess depth, excess node count, excess string length, excess output bytes, non-finite numbers, and collisions between UTF-16 surrogate-pair key spellings fail closed.

## Options

| Option | Default | Meaning |
| --- | ---: | --- |
| `max_bytes` | `1048576` | Maximum input size in UTF-8 bytes |
| `max_output_bytes` | `1048576` | Maximum serialized output size in UTF-8 bytes |
| `max_depth` | `32` | Maximum nested array or object depth; scalar values do not add structural depth |
| `max_keys` | `1000` | Maximum keys in one object |
| `max_array_length` | `10000` | Maximum elements in one array |
| `max_nodes` | `50000` | Maximum total JSON values |
| `max_string_length` | `65536` | Maximum parsed or serialized string length in UTF-16 code units |
| `max_key_length` | `256` | Maximum object key length in UTF-16 code units |
| `max_number_digits` | `1024` | Maximum digits in one numeric literal or integer value |
| `duplicate_keys` | `"reject"` | `"reject"`, or explicit opt-in to `"first"` or `"last"` |
| `proto_policy` | `"reject"` | `"reject"`, or explicit opt-in to `"strip"` or `"allow"` |
| `reject_bom` | `True` | Reject a leading Unicode byte order mark |
| `reject_nul_keys` | `True` | Reject NUL characters in object keys |
| `reject_nul_strings` | `False` | Reject NUL characters in string values |
| `reject_unsafe_integers` | `False` | Reject integers outside the exact IEEE-754 safe integer range |
| `reject_number_overflow` | `True` | Reject numeric literals that overflow to non-finite numbers or nonzero literals that underflow to zero |
| `max_pointer_bytes` | `4096` | Maximum JSON Pointer byte length |
| `max_pointer_segments` | `128` | Maximum JSON Pointer segment count |

Unknown option names throw `JSONCAGE_INVALID_OPTIONS`. This prevents a misspelled security control from silently disappearing.

## Finding and error codes

| Code | Meaning |
| --- | --- |
| `JSONCAGE_DUPLICATE_KEY` | Duplicate object key after escape decoding |
| `JSONCAGE_PROTOTYPE_KEY` | `__proto__`, `constructor`, or `prototype` encountered |
| `JSONCAGE_MAX_DEPTH` | Array or object nesting depth limit exceeded |
| `JSONCAGE_MAX_BYTES` | UTF-8 input, pointer, or serialized output byte limit exceeded |
| `JSONCAGE_MAX_NODES` | Total JSON value count limit exceeded |
| `JSONCAGE_MAX_KEYS` | Object key count limit exceeded |
| `JSONCAGE_MAX_ARRAY_LENGTH` | Array length limit exceeded |
| `JSONCAGE_MAX_STRING_LENGTH` | String length limit exceeded |
| `JSONCAGE_MAX_KEY_LENGTH` | Object key length limit exceeded |
| `JSONCAGE_MAX_NUMBER_DIGITS` | Numeric literal or integer digit limit exceeded |
| `JSONCAGE_LONE_SURROGATE` | Unpaired UTF-16 high or low surrogate |
| `JSONCAGE_NUMBER_OVERFLOW` | Number overflows the finite IEEE-754 range, a nonzero number underflows to zero, or a non-finite number was supplied |
| `JSONCAGE_UNSAFE_INTEGER` | Integer cannot be represented exactly as a JavaScript number |
| `JSONCAGE_INVALID_UTF8` | Byte input is not well-formed UTF-8 |
| `JSONCAGE_SYNTAX_ERROR` | Input violates strict RFC 8259 syntax |
| `JSONCAGE_BOM_REJECTED` | Leading Unicode byte order mark rejected |
| `JSONCAGE_NUL_REJECTED` | NUL rejected in a key or string by policy |
| `JSONCAGE_INVALID_INPUT` | API input type is not supported |
| `JSONCAGE_INVALID_OPTIONS` | Option mapping is unknown or invalid |
| `JSONCAGE_POINTER_SYNTAX` | JSON Pointer syntax is invalid |
| `JSONCAGE_POINTER_NOT_FOUND` | JSON Pointer cannot be resolved through the document |
| `JSONCAGE_UNSUPPORTED_VALUE` | Value cannot be represented as strict JSON |
| `JSONCAGE_CYCLE_DETECTED` | Cyclic object graph detected |

`JsonCageError` exposes `code`, `reason`, and contextual fields such as `position`, `key`, `path`, `limit`, `actual`, and `depth` when available. It never includes the full payload in the error object.

## CLI

```text
pyjsoncage check <file-or-dash> [--max-bytes N] [--max-depth N] [--strict-integers] [--json]
pyjsoncage canonicalize <file-or-dash> [--strict-integers]
```

Use `-` to read standard input. File inputs must be regular files. Directories, devices, FIFOs, and symbolic links are rejected before reading. On platforms that provide them, the CLI uses `O_NOFOLLOW` and `O_NONBLOCK` with `os.fstat` verification. Error output neutralizes terminal control characters in user-controlled command arguments and file paths. Exit codes are:

- `0`: safe input or successful canonicalization
- `1`: unsafe JSON findings or canonicalization input rejected
- `2`: usage error or I/O error

Examples:

```sh
printf '{"a":1}' | pyjsoncage check - --json
pyjsoncage canonicalize payload.json
python3 -m pyjsoncage check payload.json --max-depth 16 --strict-integers
```

## Strict rejection behavior

The parser rejects comments, trailing commas, single-quoted strings, unquoted object keys, `NaN`, `Infinity`, hexadecimal numbers, leading plus signs, leading zeroes, unescaped control characters, malformed Unicode escapes, lone surrogates, and trailing input. Whitespace is limited to the four characters allowed by RFC 8259: space, tab, carriage return, and line feed. Vertical tab, form feed outside strings, non-breaking space, U+2028, and U+2029 are not JSON whitespace.

## Security model and boundaries

`pyjsoncage` protects a process that accepts JSON from an attacker or crosses a trust boundary between parsers. It does not make an application authorization decision safe by itself, does not validate business semantics, and does not protect code that later copies parsed data with unsafe assignment or merge logic.

The library is not a sandbox. Input strings and byte arrays have already been allocated by the host process before they reach the API, so applications should also enforce transport, request-body, memory, and time limits at their outer boundary.

The dangerous-key defense is designed for data crossing into JavaScript, Node.js, document databases, template systems, or other key-sensitive consumers. Python dictionaries do not have JavaScript prototype inheritance, but the keys remain security relevant across the full data path.

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The project has zero runtime dependencies. Tests use only the Python standard library `unittest` runner.

## License

MIT. See `LICENSE`.
