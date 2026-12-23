# FOSSLight KB line-ending fixture

This fixture exercises the FOSSLight Source Scanner `fix/difference` branch. The verifier starts a local KB server with deterministic responses, runs the scanner in KB mode, and checks the request hashes and the `kb_reference` sheet in the generated Excel report.

Install the scanner from a `fix/difference` checkout that includes the `line_ending_fallback` evidence label and the Windows LF-normalized size check. From the `example` repository, run the fixture with that same Python environment.

```sh
python fixtures/kb-line-endings/verify.py
```

Pass `--output ../kb-fixture.xlsx` to keep a copy of the report.

The default uses the host platform. These commands exercise both code paths on the same machine.

```sh
python fixtures/kb-line-endings/verify.py --platform win32
python fixtures/kb-line-endings/verify.py --platform linux
```

| Input | Windows | Other platforms |
| --- | --- | --- |
| `shared-lf.c` | `exact_match` | `exact_match` |
| `shared-crlf.c` | `line_ending_fallback` using the existing LF result | No match |
| `fallback-crlf.c` | `line_ending_fallback` via a second KB job | No match |
| `exact-crlf.c` | `exact_match` even when the LF hash is also in the KB | `exact_match` |
| `threshold-150-crlf.c` | Skipped because its LF form is 150 bytes | Raw hash requested, no match |
| `threshold-151-crlf.c` | `line_ending_fallback` via the second KB job | No match |
| `lone-cr.c` | Raw hash requested, no fallback | No match |

Git preserves the input bytes independently of `core.autocrlf`. Keep the line endings intact when editing the files under `inputs/`.
