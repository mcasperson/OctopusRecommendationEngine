package reporters

import (
	"encoding/json"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestJsonReporterNoChecks(t *testing.T) {
	results, err := OctopusJsonCheckReporter{}.Generate(nil)

	if err != nil {
		t.Fatal("Should not have returned an error")
	}

	var report OctopusJsonCheckReport

	if err := json.Unmarshal([]byte(results), &report); err != nil {
		t.Fatal("The report should be a valid JSON document")
	}

	if len(report.Results) != 0 {
		t.Fatal("Should not have returned any results")
	}
}

func TestJsonReporterFailChecks(t *testing.T) {
	failedResult := checks.NewOctopusCheckResultImpl("This check always fails", "OctoRecAlwaysFail", "", checks.Error, "")
	results, err := OctopusJsonCheckReporter{minSeverity: checks.Error}.Generate([]checks.OctopusCheckResult{failedResult})

	if err != nil {
		t.Fatal("Should not have returned an error")
	}

	var report OctopusJsonCheckReport

	if err := json.Unmarshal([]byte(results), &report); err != nil {
		t.Fatal("The report should be a valid JSON document")
	}

	if len(report.Results) != 1 {
		t.Fatal("Should have returned 1 result")
	}

	result := report.Results[0]

	if result.Code != "OctoRecAlwaysFail" || result.Description != "This check always fails" || result.Severity != checks.Error {
		t.Fatal("The result should contain the check details")
	}
}

func TestJsonReporterFailAndPassChecks(t *testing.T) {
	failedResult := checks.NewOctopusCheckResultImpl("This check always fails", "OctoRecAlwaysFail", "", checks.Error, "")
	passResult := checks.NewOctopusCheckResultImpl("This check always passes", "OctoRecAlwaysPass", "", checks.Ok, "")
	results, err := OctopusJsonCheckReporter{minSeverity: checks.Error}.Generate([]checks.OctopusCheckResult{failedResult, passResult})

	if err != nil {
		t.Fatal("Should not have returned an error")
	}

	var report OctopusJsonCheckReport

	if err := json.Unmarshal([]byte(results), &report); err != nil {
		t.Fatal("The report should be a valid JSON document")
	}

	if len(report.Results) != 1 || report.Results[0].Code != "OctoRecAlwaysFail" {
		t.Fatal("Should have returned 1 failed result")
	}
}

func TestJsonReporterFailAndPassWithOkChecks(t *testing.T) {
	failedResult := checks.NewOctopusCheckResultImpl("This check always fails", "OctoRecAlwaysFail", "", checks.Error, "")
	passResult := checks.NewOctopusCheckResultImpl("This check always passes", "OctoRecAlwaysPass", "", checks.Ok, "")
	results, err := OctopusJsonCheckReporter{minSeverity: checks.Ok}.Generate([]checks.OctopusCheckResult{failedResult, passResult})

	if err != nil {
		t.Fatal("Should not have returned an error")
	}

	var report OctopusJsonCheckReport

	if err := json.Unmarshal([]byte(results), &report); err != nil {
		t.Fatal("The report should be a valid JSON document")
	}

	if len(report.Results) != 2 {
		t.Fatal("Should have returned 2 results")
	}

	if report.Results[0].Code != "OctoRecAlwaysFail" || report.Results[1].Code != "OctoRecAlwaysPass" {
		t.Fatal("The results should contain the failed and passed results")
	}
}

// TestJsonReporterFindings checks that a result's findings are reported in separate fields, and that the
// description only holds the summary.
func TestJsonReporterFindings(t *testing.T) {
	result := checks.NewOctopusCheckResultWithFindings(
		"The following values look like secrets stored in plain text",
		[]checks.OctopusCheckFinding{
			{SourceID: "Deployments-1", SourceDescription: "Deployment log for ServerTasks-1 (Deploy Web)", Type: "aws-access-token", Lines: []int{226}},
			{SourceDescription: `Project "Web" variable "Key"`, Type: "jwt", Value: "eyJ..."},
		},
		"OctoLintPotentialSecrets", "", checks.Warning, checks.Security)

	output, err := OctopusJsonCheckReporter{minSeverity: checks.Warning}.Generate([]checks.OctopusCheckResult{result})
	if err != nil {
		t.Fatal(err)
	}

	var report map[string][]map[string]any
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal("The report should be a valid JSON document")
	}

	got := report["results"][0]
	if got["description"] != "The following values look like secrets stored in plain text" {
		t.Fatalf("expected the description to only hold the summary, got %q", got["description"])
	}

	findings, ok := got["findings"].([]any)
	if !ok || len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %v", got["findings"])
	}

	first := findings[0].(map[string]any)
	if first["sourceId"] != "Deployments-1" || first["sourceDescription"] != "Deployment log for ServerTasks-1 (Deploy Web)" || first["type"] != "aws-access-token" {
		t.Fatalf("expected the source ID, source description and type in separate fields, got %v", first)
	}
	if _, hasOldField := first["source"]; hasOldField {
		t.Fatalf("expected the source field to be renamed to sourceDescription, got %v", first)
	}
	if _, hasValue := first["value"]; hasValue {
		t.Fatalf("expected no value field when the value isn't printed, got %v", first)
	}
	if lines, _ := first["lines"].([]any); len(lines) != 1 || lines[0] != float64(226) {
		t.Fatalf("expected the line in its own field, got %v", first["lines"])
	}

	second := findings[1].(map[string]any)
	if second["value"] != "eyJ..." {
		t.Fatalf("expected the value in its own field, got %v", second)
	}
	if _, hasLines := second["lines"]; hasLines {
		t.Fatalf("expected no lines field for a single line source, got %v", second)
	}
}

// Results without findings have no findings field.
func TestJsonReporterNoFindingsField(t *testing.T) {
	result := checks.NewOctopusCheckResultImpl("This check always fails", "OctoRecAlwaysFail", "", checks.Error, "")

	output, err := OctopusJsonCheckReporter{minSeverity: checks.Error}.Generate([]checks.OctopusCheckResult{result})
	if err != nil {
		t.Fatal(err)
	}

	var report map[string][]map[string]any
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}

	if _, ok := report["results"][0]["findings"]; ok {
		t.Fatalf("expected no findings field, got %v", report["results"][0])
	}
}
