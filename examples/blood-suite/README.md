# Review a model package offline

Run `python3 examples/blood-suite/verify.py` from the built checkout. It uses sibling builds of [BloodTriage](https://github.com/0xkernveil/BloodTriage) and [BloodDB](https://github.com/0xkernveil/BloodDB). Override their paths with `BLOOD_TRIAGE` and `BLOODDB_BIN` (absolute executable paths). No model download, Python dependencies or running database are needed.

The example generates a valid one-byte Safetensors tensor beside a synthetic config in a temporary directory. The loader mapping points outside the package. No code is fetched or run. These are review signals, not evidence of execution.

The two scanner modes feed their original JSON records directly to Sigma. For an existing local model directory, the equivalent commands are

```sh
blood-triage model --ndjson -- model | ./bloodlog sigma -r examples/blood-suite/rules
blood-triage model --bom -- model | ./bloodlog sigma -r examples/blood-suite/rules
```

The example checks the first config finding and the second BOM code entry in this fixture. For arbitrary packages, expand all findings into separate events first. These reports have no native logsource tags, so the rules constrain the schema and the CLI reports unverified source. The program compares indexed and linear results, including the negative tensor record.

The two alerts receive a fixed synthetic collection time because neither report records when it was collected. The 12:00 UTC five-minute bucket must contain one medium and one high alert. Use actual ingestion time in a live workflow. BloodDB compares the loader rule with the full pack on identical input in disposable branches. It must see exactly one new external-repository alert and zero differences on replay.
