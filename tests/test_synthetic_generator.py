"""
Tests for the Synthetic Scenario Generator module.
"""

import pytest
from mitre_auto_mapper.synthetic_generator import SyntheticScenarioGenerator, AttackScenario


class TestSyntheticScenarioGenerator:
    """Test cases for SyntheticScenarioGenerator."""

    @pytest.fixture
    def generator(self):
        return SyntheticScenarioGenerator(seed=42)

    def test_generate_single_scenario(self, generator):
        """Test generating a single scenario."""
        scenarios = generator.generate_scenario(
            technique_id="T1105",
            tactic="Command and Control",
            domain="enterprise",
            num_variants=1
        )

        assert len(scenarios) == 1
        assert scenarios[0].technique_id == "T1105"
        assert scenarios[0].domain == "enterprise"
        assert len(scenarios[0].steps) > 0

    def test_generate_multiple_variants(self, generator):
        """Test generating multiple variants."""
        scenarios = generator.generate_scenario(
            technique_id="T1105",
            tactic="Command and Control",
            domain="enterprise",
            num_variants=10
        )

        assert len(scenarios) == 10
        # Each should have a unique ID
        ids = [s.scenario_id for s in scenarios]
        assert len(set(ids)) == 10

    def test_ics_scenario_generation(self, generator):
        """Test ICS-specific scenario generation."""
        scenarios = generator.generate_scenario(
            technique_id="T0830",
            tactic="Collection",
            domain="ics",
            num_variants=5
        )

        assert len(scenarios) == 5
        assert scenarios[0].domain == "ics"

        # Check for ICS-specific context
        for scenario in scenarios:
            for step in scenario.steps:
                assert "cwd" in step.context

    def test_attack_chain_building(self, generator):
        """Test probabilistic attack chain building."""
        chain = generator._build_attack_chain("T1105", max_length=5)

        assert len(chain) >= 1
        assert chain[0] == "T1105"
        assert len(chain) <= 5

    def test_step_generation(self, generator):
        """Test individual step generation."""
        step = generator._generate_step("T1105", "system_admin", "enterprise")

        assert step.technique_id == "T1105"
        assert len(step.command) > 0
        assert "cwd" in step.context
        assert "user" in step.context

    def test_export_to_training_data(self, generator, tmp_path):
        """Test exporting scenarios to training data."""
        scenarios = generator.generate_scenario(
            technique_id="T1105",
            tactic="Command and Control",
            num_variants=5
        )

        output_path = tmp_path / "training_data.json"
        generator.export_to_training_data(scenarios, str(output_path))

        assert output_path.exists()
        import json
        with open(output_path) as f:
            data = json.load(f)
        assert len(data) > 0
        assert "command" in data[0]
        assert "technique_id" in data[0]

    def test_rare_technique_dataset(self, generator):
        """Test generating dataset for rare techniques."""
        rare_techniques = [
            ("T0830", "Collection", "ics"),
            ("T0859", "Initial Access", "ics"),
        ]

        dataset = generator.generate_rare_technique_dataset(
            rare_techniques,
            variants_per_technique=10
        )

        assert "T0830" in dataset
        assert "T0859" in dataset
        assert len(dataset["T0830"]) == 10
        assert len(dataset["T0859"]) == 10
