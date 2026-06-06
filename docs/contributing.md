# Contributing to MITRE ATT&CK Auto-Mapper

## Development Setup

```bash
git clone https://github.com/arnabpaul136/mitre-auto-mapper.git
cd mitre-auto-mapper
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

## Running Tests

```bash
pytest tests/ -v --cov=mitre_auto_mapper --cov-report=html
```

## Adding New Techniques

1. Add technique definition to `mappings/{domain}_techniques.yaml`
2. Add regex patterns for detection
3. Add context boost rules
4. Add test cases to `tests/test_classifier.py`
5. Update ground truth in `data/ground_truth/`

## Code Style

- Follow PEP 8
- Use black formatter
- All functions must have type hints and docstrings
- All public methods must have tests

## Pull Request Process

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Update documentation
6. Submit PR with clear description
