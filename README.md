# FoxProDB-Converter

Command-line tools that migrate a FoxPro database to PostgreSQL and check every value after the load. The tools read table, field and index definitions from the source files, so they need no code changes for a new schema. They never write to the source files. Each step records SHA-256 hashes, checks the hashes from earlier steps, and stops on a mismatch.

## Pipeline

![FoxPro to PostgreSQL pipeline from source assessment through reconciliation and release planning](docs/pipeline.png)

[Editable draw.io diagram](docs/pipeline.drawio)

Each step reads the output of earlier steps and writes a new folder under `reports/`.

| Step | Command | Output |
|---|---|---|
| 1. Assess | `assess` | File inventory, hashes, field dictionary and value profiles |
| 2. Analyze | `analyze` | Index tags, database container objects and tested relationship hypotheses |
| 3. Extract | `extract` | Verified copy of the source and one gzip JSON Lines file per table |
| 4. Package | `raw` | PostgreSQL schema, COPY load script and validation SQL |
| 5. Map types | `mapping` | Proposed PostgreSQL type for every field |
| 6. Quality | `quality` | Data quality issues and candidate keys |
| 7. Design | `design` | Proposed typed schema |
| 8. Load | `load` | Batched, resumable load into a test database |
| 9. Reconcile | `reconcile` | Comparison of every source value with the database, plus column totals |

## Install

You need Python 3.13 or later. Steps 8 and 9 also need PostgreSQL.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m unittest
```

## Usage

Run the steps in order from the repository root. Each output folder must not exist yet.

```powershell
$src = 'C:\path\to\DATA'
python -m etl assess $src --output reports\phase1-final
python -m etl analyze $src --assessment reports\phase1-final\assessment.json --output reports\phase2-final
python -m etl extract $src --assessment reports\phase1-final\assessment.json --output reports\phase3
python -m etl raw reports\phase3 --output reports\phase4
python -m etl mapping reports\phase3 reports\phase4 --output reports\phase5\specification
python -m etl quality reports
python -m etl design reports
python -m etl load --config etl.json
python -m etl load --config etl.json --apply
python -m etl reconcile reports --output reports\phase9
```

`quality` writes `reports\phase6` and `design` writes `reports\phase7`. `analyze` also accepts `--application-root` to scan FoxPro program and class files for relationship clues. `load` without `--apply` checks the whole load package without connecting to a database.

`assess` and `extract` exit with 0 when everything reconciles, 2 when they wrote reports with findings to review, and 1 on failure. Stop the pipeline on any nonzero exit.

## Project layout

```text
etl/
  common/      table decoding, index and container reading, hashing, SQL quoting
  extract/     assess, analyze and extract steps
  transform/   raw, mapping and design steps
  load/        load step
  validate/    quality and reconcile steps
tests/
etl.json       load settings
```

`python -m etl <step> --help` lists the arguments of a step.

## Supported tables and fields

The pipeline loads FoxPro 2.x, dBASE III tables without memos, and Visual FoxPro tables, with or without a database container.

| FoxPro type | PostgreSQL type |
|---|---|
| Character, Varchar, Memo | `text`, or `bytea` when the field is binary or contains NUL bytes |
| Varbinary, Blob, General, Picture | `bytea` |
| Numeric, Float | `numeric(p,s)`, or `numeric` when stored values exceed the declared size |
| Currency | `numeric(19,4)` |
| Integer | `integer` |
| Double | `double precision` |
| Date, DateTime | `date`, `timestamp(3)` |
| Logical | `boolean` |

NULL values in nullable fields become SQL NULL. Blank dates, numbers and logical values also become SQL NULL, and the raw table keeps their original bytes so you can tell the two apart.

## Names

Each source table gets a raw table in `foxpro_raw` and a typed table in `production`. Names are the lowercase FoxPro names. Spaces and symbols become underscores, and a second table with the same name gets the suffix `_2`.

To rename tables or columns, create `reports\names.json` before you run the `design` step.

```json
{
  "tables": {"cust": "customer"},
  "columns": {"CUSTNO": "customer_number"}
}
```

Table keys are the raw table names in `reports\phase4\mapping.csv`. Column keys are FoxPro field names and apply to every table.

## How the tools protect the data

- Source files open in binary read mode. The tools hash every file before and after reading it.
- Output must go to a new folder outside the source tree.
- The raw tables keep every record, including deleted ones, with padding and memo bytes as stored. The typed tables hold active records only.
- Relationships and keys are proposals. The typed tables get no foreign keys between business tables.

## Loading into PostgreSQL

`etl.json` holds the load settings.

| Key | Meaning |
|---|---|
| `reports` | Reports folder, relative to the config file |
| `batch_size` | Rows per transaction, 1 to 100000 |
| `retries` | Retries after a deadlock, serialization failure or lock timeout, 0 to 5 |
| `database` | Target database name. Must match `PGDATABASE` |
| `package_sha256` | SHA-256 of `phase4\package.json` |
| `proposal_sha256` | SHA-256 of `phase7\proposal.sql` |

Review both files, then replace the two placeholder hashes in `etl.json` with the lowercase output of `Get-FileHash`. The loader reads connection settings from the standard libpq variables `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER` and `PGPASSFILE`. A remote host also needs `PGSSLMODE=verify-full`. Keep passwords out of the config file.

Use an empty database created for the rehearsal. Never point `--apply` at a production database.

Each run writes `events.jsonl` and `validation.json` to `reports\phase8\<run id>`. If a run fails, fix the cause and rerun the same command. The loader verifies batches it already committed and skips them.

## Validation

`reconcile` reads the source files again and compares them with the loaded database. It exits with an error on any difference.

| Output | Contents |
|---|---|
| `files.csv` | Hash of every source file, its copy and the recorded value |
| `tables.csv` | Row counts, value counts and mismatches per table |
| `totals.csv` | Source and database sum of every numeric column |
| `lineage.csv` | Keys and source record links per loaded table |
| `relationships.csv` | Relationship tests repeated in the database |
| `discrepancies.json` | Record number and field of up to 20 mismatches per table |
| `summary.json` | Written only when every check passes |

## Limitations

- The loader stops if any record cannot be decoded, such as a number stored as asterisks. The Phase 3 output lists each one.
- dBASE III and IV `.dbt` memos and encrypted tables are not supported.
- Field names come from the table file, which stores at most 10 characters. Use `names.json` for longer names.
- `analyze` proposes relationships only between fields with the same name and definition.
- The tools do not validate index key trees, evaluate FoxPro expressions or run application code.
- Text decoding uses the code page in the table header. Pass `--encoding` to `assess` when the data owner confirms a different one.
- The tools rehearse a migration. They do not implement production cutover or replay of transactions entered after the snapshot.

## Privacy

Generated reports contain source records, amounts and identifiers. `.gitignore` excludes `reports/`, `source/` and FoxPro data files. Keep them out of version control.

## Tests

```powershell
python -m unittest
```

`tests/test_pipeline.py` builds a small FoxPro database and runs every step on it. The load and reconcile tests also need a PostgreSQL test server. Set the libpq variables for a user who can create databases, and set `FOXPRO_TEST_DB=1`.

## References

- [Visual FoxPro table structure](https://www.vfphelp.com/help/html/465e7a94-51b7-4e0c-98f9-432864fe5bcc.htm)
- [dbfread field types](https://dbfread.readthedocs.io/en/latest/field_types.html)

## License

MIT. Copyright 2026 Recon Technologies, Inc. See [LICENSE](LICENSE).
