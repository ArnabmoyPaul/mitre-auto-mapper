# Architecture Documentation

## System Overview

The MITRE ATT&CK Auto-Mapper is a modular Python system for automated threat intelligence analysis.

## Module Dependencies

```
auto_mapper.py (orchestrator)
    ├── parser.py (CommandParser)
    ├── classifier.py (TechniqueClassifier)
    ├── report_generator.py (ReportGenerator)
    ├── synthetic_generator.py (SyntheticScenarioGenerator)
    ├── active_learner.py (ActiveLearner)
    └── validator.py (Validator)
```

## Data Flow

1. **Input**: Raw command string + execution context
2. **Parse**: CommandParser extracts features (regex + NLP)
3. **Classify**: TechniqueClassifier maps to ATT&CK (regex + ML)
4. **Score**: Confidence scoring with context multipliers
5. **Report**: ReportGenerator produces JSON-LD / Navigator / Markdown
6. **Validate**: Validator compares against ground truth
7. **Learn**: ActiveLearner incorporates human feedback

## Context-Aware Classification (I3TM Extension)

The parser extends I3TM's keyword-based detection with context vectors:
- Directory context (/tmp vs /etc/cron.d)
- User privileges (root vs www-data)
- Parent process (bash vs nginx)
- IoT/ICS keywords (modbus, plc, mqtt)

## Confidence Scoring

Confidence = (regex_match_score / total_patterns) * context_multiplier

Context multipliers are technique-specific:
- Persistence techniques: +0.3 in system dirs, +0.4 in cron/init dirs
- Ingress Tool Transfer: +0.2 for executable downloads
- Privilege Escalation: +0.25 when run as root
- ICS techniques: +0.3 for IoT keyword presence

## Synthetic Data Generation

Uses probabilistic attack chains (Paper #10):
- Transition probabilities between techniques
- Hidden Semi-Markov Model for realistic sequences
- Domain-specific context templates (ICS, IoT, Enterprise)

## Active Learning Loop

1. Classifier makes prediction with confidence score
2. If confidence < threshold OR historical accuracy < 0.8: request feedback
3. Analyst provides correction
4. Feedback stored with correction statistics
5. After N feedback entries: retrain classifier
6. Confidence calibration adjusts scores based on historical accuracy

## Report Formats

### JSON-LD (STIX 2.1)
- @context: MITRE CTI STIX context
- @type: AttackPattern / Report
- Includes Diamond Model metadata
- Includes Kill Chain phase mapping

### ATT&CK Navigator Layer
- Compatible with Navigator v4.9.1+
- Color-coded by confidence score
- Metadata includes evidence and Diamond Model

### Markdown
- Human-readable summary
- Technique tables with confidence
- Diamond Model analysis table
