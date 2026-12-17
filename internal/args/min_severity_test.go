package args

import (
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestMinSeverity(t *testing.T) {
	// An empty config path so no octolint config file in the working directory affects the result
	configPath := t.TempDir()

	cfg, err := ParseArgs([]string{"-configPath", configPath})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinSeverity != checks.Error {
		t.Fatalf("expected the default minimum severity to be error (%d), got %d", checks.Error, cfg.MinSeverity)
	}

	cfg, err = ParseArgs([]string{"-configPath", configPath, "-minSeverity", "5"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinSeverity != 5 {
		t.Fatalf("expected the minimum severity to be 5, got %d", cfg.MinSeverity)
	}
}
