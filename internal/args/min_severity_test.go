package args

import (
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks/naming"
)

func TestMinSeverity(t *testing.T) {
	// An empty config path so no octolint config file in the working directory affects the result
	configPath := t.TempDir()

	cfg, err := ParseArgs([]string{"-configPath", configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinSeverity != checks.Warning {
		t.Fatalf("expected the default minimum severity to be warning (%d), got %d", checks.Warning, cfg.MinSeverity)
	}

	cfg, err = ParseArgs([]string{"-configPath", configPath, "-minSeverity", "5"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinSeverity != 5 {
		t.Fatalf("expected the minimum severity to be 5, got %d", cfg.MinSeverity)
	}

	// Default step names are below the default minimum, so they are only reported with a lower -minSeverity
	if naming.DefaultStepNamesSeverity >= checks.Warning {
		t.Fatalf("expected default step names to be below the default minimum severity, got %d", naming.DefaultStepNamesSeverity)
	}
}
