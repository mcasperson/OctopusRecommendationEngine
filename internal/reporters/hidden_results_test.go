package reporters

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestPlainReporterNoIssuesAtError(t *testing.T) {
	warning := checks.NewOctopusCheckResultImpl("A warning", "OctoLintWarning", "", checks.Warning, "")
	warning2 := checks.NewOctopusCheckResultImpl("Another warning", "OctoLintWarning2", "", checks.Warning, "")
	info := checks.NewOctopusCheckResultImpl("Some info", "OctoLintInfo", "", checks.Info, "")
	ok := checks.NewOctopusCheckResultImpl("All good", "OctoLintOk", "", checks.Ok, "")

	tests := []struct {
		name     string
		results  []checks.OctopusCheckResult
		min      int
		expected string
	}{
		{
			name:     "no warnings",
			results:  []checks.OctopusCheckResult{ok, info},
			min:      checks.Error,
			expected: "No issues detected at Error severity or above. Run octolint with -minSeverity 15 to include checks that report warnings",
		},
		{
			name:     "one hidden warning",
			results:  []checks.OctopusCheckResult{ok, warning},
			min:      checks.Error,
			expected: "No issues detected at Error severity or above. 1 check reported a warning, which isn't shown. Run octolint with -minSeverity 15 to include it",
		},
		{
			name:     "several hidden warnings",
			results:  []checks.OctopusCheckResult{warning, warning2, info},
			min:      checks.High,
			expected: "No issues detected at High severity or above. 2 checks reported warnings, which aren't shown. Run octolint with -minSeverity 15 to include them",
		},
		{
			name:     "warnings already included",
			results:  []checks.OctopusCheckResult{ok, info},
			min:      checks.Warning,
			expected: "No issues detected",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report, err := OctopusPlainCheckReporter{minSeverity: test.min}.Generate(test.results)
			if err != nil {
				t.Fatal(err)
			}
			if report != test.expected {
				t.Fatalf("expected %q, got %q", test.expected, report)
			}
		})
	}
}

func TestPlainReporterDoesNotHintWhenResultsShown(t *testing.T) {
	failed := checks.NewOctopusCheckResultImpl("An error", "OctoLintError", "", checks.Error, "")
	warning := checks.NewOctopusCheckResultImpl("A warning", "OctoLintWarning", "", checks.Warning, "")

	report, err := OctopusPlainCheckReporter{minSeverity: checks.Error}.Generate([]checks.OctopusCheckResult{failed, warning})
	if err != nil {
		t.Fatal(err)
	}
	if report == "" || strings.Contains(report, "minSeverity") || strings.Contains(report, "OctoLintWarning") {
		t.Fatalf("unexpected report %q", report)
	}
}

func TestJsonReporterNoIssuesMessage(t *testing.T) {
	warning := checks.NewOctopusCheckResultImpl("A warning", "OctoLintWarning", "", checks.Warning, "")

	output, err := OctopusJsonCheckReporter{minSeverity: checks.Error}.Generate([]checks.OctopusCheckResult{warning})
	if err != nil {
		t.Fatal(err)
	}

	var report OctopusJsonCheckReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Results) != 0 {
		t.Fatalf("expected no results, got %+v", report.Results)
	}
	expected := "No issues detected at Error severity or above. 1 check reported a warning, which isn't shown. Run octolint with -minSeverity 15 to include it"
	if report.Message != expected {
		t.Fatalf("expected message %q, got %q", expected, report.Message)
	}

	// Reports with results have no message
	failed := checks.NewOctopusCheckResultImpl("An error", "OctoLintError", "", checks.Error, "")
	output, err = OctopusJsonCheckReporter{minSeverity: checks.Error}.Generate([]checks.OctopusCheckResult{failed, warning})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, `"message"`) {
		t.Fatalf("expected no message, got %s", output)
	}
}
