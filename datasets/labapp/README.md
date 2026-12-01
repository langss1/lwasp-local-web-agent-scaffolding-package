# LabApp2 and LabApp3 — synthetic cross-application holdout testbeds

These two deliberately-vulnerable web applications are the custom testbeds used to
build and validate the Neural Evidence Classifier (N3) response corpus, independently
of DVWA. They exist to test genuine cross-application generalisation: N3 is trained
only on DVWA, while LabApp2 (train-side auxiliary) and LabApp3 (held-out) use the same
vulnerability classes (union/error SQLi, boolean-blind SQLi, reflected XSS) but a
different stack, HTML templates, and marker strings.

Both are Python-stdlib HTTP servers backed by an in-memory SQLite database. All data
is dummy. They bind to 127.0.0.1 only and are read-only (SELECT / reflection); do not
expose them to a public network.

## Run

```
python datasets/labapp/labapp2.py        # http://127.0.0.1:8099
python datasets/labapp/labapp3.py        # http://127.0.0.1:8100
```

## Endpoints

LabApp2 (port 8099):
- `GET /sqli?q=<name>`  -> SELECT id,name,role FROM members WHERE name='<q>'  (SQLi)
- `GET /blind?id=<id>`  -> boolean "ACCOUNT ACTIVE" / "ACCOUNT NOT FOUND"      (blind SQLi)
- `GET /greet?name=<x>` -> reflects <x> unescaped                              (reflected XSS)

LabApp3 (port 8100):
- `GET /find?title=<t>` -> SELECT id,title,author FROM books WHERE title='<t>' (SQLi)
- `GET /auth?uid=<id>`  -> boolean "ACCESS GRANTED" / "ACCESS DENIED"          (blind SQLi)
- `GET /echo?msg=<x>`   -> reflects <x> unescaped                              (reflected XSS)

## Regenerating the N3 corpus

Start both servers, then run the dataset builder in `source_code/eval/build_dataset.py`
(LabApp2 on 8099, LabApp3 on 8100). The resulting labelled responses are the LabApp2
and LabApp3 portions of the published N3 corpus (`datasets/n3_big.jsonl`,
`analysis/n3_split_manifest.csv`).
