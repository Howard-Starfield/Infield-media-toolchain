$ErrorActionPreference = "Stop"

python scripts/validate_sources.py
python scripts/validate_manifest.py manifests/stable.example.json
python scripts/validate_manifest.py manifests/canary.example.json
python -m unittest discover -s tests -v
python scripts/audit_workflows.py
python scripts/check_repository.py
