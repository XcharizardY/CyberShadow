# CyberShadow experiment protocol

Use benchmark `company_v1` with the committed dataset and questions unchanged. Compare implementations on the same host where practical, using the same embedding model, LLM model, endpoint mode, `K=3`, and benchmark command.

## Commands

```powershell
$env:PYTHONPATH = "$PWD\backend"
python -m pytest backend/tests -q
python -m evaluation.run --provider deterministic --strategy baseline --k 3
python -m evaluation.run --provider deterministic --strategy hybrid --k 3
python -m evaluation.runtime_check
```

After installing Ollama and explicitly provisioning the configured local models, run `python -m evaluation.run --provider ollama --strategy hybrid --k 3` and `python -m evaluation.runtime_check --require-real`. Record hardware, operating system, Python, Node, Ollama version, model tag/quantization, database choice, and all generated reports.

At Phase 8, this host reached the local Ollama API but had an empty model catalogue. Treat this as a configuration/dependency failure, not evidence of an embedding or LLM validation result.

Compare Recall@1/3/5, Precision@3/5, MRR, citation correctness, unauthorized retrieval/answer/citation rates, indexing and retrieval latency, first-token latency, and total response latency. Do not combine them into an overall score. Environment differences or changed settings invalidate a direct comparison unless explicitly reported.
