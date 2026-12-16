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

// Findings that describe several resources separately list their IDs in sourceIds and their descriptions in
// descriptions, without a single source ID or description.
func TestJsonReporterDescriptions(t *testing.T) {
	result := checks.NewOctopusCheckResultWithFindings(
		"The following variables are duplicated between projects",
		[]checks.OctopusCheckFinding{{
			SourceIDs:    []string{"Projects-1", "Projects-2"},
			Descriptions: []string{"Cart/MONGO_DB_HOSTNAME", "Orders/MONGO_DB_HOSTNAME"},
			Type:         "duplicated-variable",
		}},
		"OctoLintDuplicatedVariables", "", checks.Info, checks.Organization)

	output, err := OctopusJsonCheckReporter{minSeverity: checks.Info}.Generate([]checks.OctopusCheckResult{result})
	if err != nil {
		t.Fatal(err)
	}

	var report map[string][]map[string]any
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}

	finding := report["results"][0]["findings"].([]any)[0].(map[string]any)

	ids, _ := finding["sourceIds"].([]any)
	if len(ids) != 2 || ids[0] != "Projects-1" || ids[1] != "Projects-2" {
		t.Errorf("expected both project IDs in sourceIds, got %v", finding["sourceIds"])
	}

	descriptions, _ := finding["descriptions"].([]any)
	if len(descriptions) != 2 || descriptions[0] != "Cart/MONGO_DB_HOSTNAME" || descriptions[1] != "Orders/MONGO_DB_HOSTNAME" {
		t.Errorf("expected both variables in descriptions, got %v", finding["descriptions"])
	}

	for _, field := range []string{"sourceId", "sourceDescription", "destinationId", "destinationDescription", "value"} {
		if _, ok := finding[field]; ok {
			t.Errorf("expected no %s field, got %v", field, finding[field])
		}
	}
}

// Findings that cover several resources list all their IDs in sourceIds.
func TestJsonReporterSourceIDs(t *testing.T) {
	result := checks.NewOctopusCheckResultWithFindings(
		"The following groups of tenants have been directly referenced more than once",
		[]checks.OctopusCheckFinding{{
			SourceIDs:         []string{"Tenants-1", "Tenants-2"},
			SourceDescription: "Acme, Globex",
			Type:              "tenants-referenced-together",
		}},
		"OctoLintDirectTenantReferences", "", checks.Warning, checks.Organization)

	output, err := OctopusJsonCheckReporter{minSeverity: checks.Warning}.Generate([]checks.OctopusCheckResult{result})
	if err != nil {
		t.Fatal(err)
	}

	var report map[string][]map[string]any
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}

	finding := report["results"][0]["findings"].([]any)[0].(map[string]any)
	ids, ok := finding["sourceIds"].([]any)
	if !ok || len(ids) != 2 || ids[0] != "Tenants-1" || ids[1] != "Tenants-2" {
		t.Fatalf("expected both tenant IDs in sourceIds, got %v", finding["sourceIds"])
	}
	if _, hasSourceID := finding["sourceId"]; hasSourceID {
		t.Fatalf("expected no single sourceId, got %v", finding["sourceId"])
	}

	// Findings with a single source don't include the field
	single := checks.NewOctopusCheckResultWithFindings("Heading",
		[]checks.OctopusCheckFinding{{SourceID: "Projects-1", SourceDescription: "Web", Type: "empty-project"}},
		"OctoLintEmptyProject", "", checks.Warning, checks.Organization)
	output, err = OctopusJsonCheckReporter{minSeverity: checks.Warning}.Generate([]checks.OctopusCheckResult{single})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}
	if _, hasSourceIDs := report["results"][0]["findings"].([]any)[0].(map[string]any)["sourceIds"]; hasSourceIDs {
		t.Fatal("expected no sourceIds field for a single source finding")
	}
}
