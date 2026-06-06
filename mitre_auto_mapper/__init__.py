"""
MITRE ATT&CK Auto-Mapper
Automated system for parsing attacker commands and mapping to MITRE ATT&CK techniques.
"""

__version__ = "1.0.0"
__author__ = "Arnab Paul"

from .auto_mapper import AutoMapper
from .classifier import TechniqueClassifier
from .parser import CommandParser
from .report_generator import ReportGenerator
from .synthetic_generator import SyntheticScenarioGenerator
from .active_learner import ActiveLearner
from .validator import Validator

__all__ = [
    "AutoMapper",
    "TechniqueClassifier",
    "CommandParser",
    "ReportGenerator",
    "SyntheticScenarioGenerator",
    "ActiveLearner",
    "Validator",
]
