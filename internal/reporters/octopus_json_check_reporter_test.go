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
