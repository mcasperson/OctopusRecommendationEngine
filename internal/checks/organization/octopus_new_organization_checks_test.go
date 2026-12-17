package organization

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestOutdatedStepTemplateFinding(t *testing.T) {
	template := stepTemplate{Id: "ActionTemplates-6422", Name: "Answer General Prompt", Version: 9}

	for _, tc := range []struct {
		name     string
		usage    stepTemplateUsage
		expected checks.OctopusCheckFinding
	}{
		{
			name: "runbook in a version-controlled project",
			usage: stepTemplateUsage{
				ProjectId: "Projects-14002", ProjectName: "MCP Server", RunbookName: "Customer Prompt", StepName: "Answer General Prompt",
				Version: "0", Branch: "refs/heads/main", Release: "na",
			},
			expected: checks.OctopusCheckFinding{
				SourceID:          "Projects-14002",
				SourceDescription: `Project "MCP Server" runbook "Customer Prompt" step "Answer General Prompt"`,
				Type:              "outdated-step-template",
				Value:             "Answer General Prompt",
				// "na" is not a release, and the branch is shown without its refs/heads/ prefix
				Details: "Uses version 0; the current version is 9; branch main",
			},
		},
		{
			name: "deployment process in a version-controlled release",
			usage: stepTemplateUsage{
				ProjectId: "Projects-1", ProjectName: "Web", StepName: "Notify", Version: "7", Branch: "refs/heads/main", Release: "1.2.3",
			},
			expected: checks.OctopusCheckFinding{
				SourceID:          "Projects-1",
				SourceDescription: `Project "Web" step "Notify"`,
				Type:              "outdated-step-template",
				Value:             "Answer General Prompt",
				Details:           "Uses version 7; the current version is 9; branch main; release 1.2.3",
			},
		},
		{
			// The action name is used when the step name is missing
			name:  "deployment process stored in the database",
			usage: stepTemplateUsage{ProjectId: "Projects-2", ProjectName: "API", ActionName: "Notify", Version: "8"},
			expected: checks.OctopusCheckFinding{
				SourceID:          "Projects-2",
				SourceDescription: `Project "API" step "Notify"`,
				Type:              "outdated-step-template",
				Value:             "Answer General Prompt",
				Details:           "Uses version 8; the current version is 9",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := outdatedStepTemplateFinding(template, tc.usage); !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("expected %+v, got %+v", tc.expected, got)
			}
		})
	}
}

func TestUnincludedLibraryVariableSets(t *testing.T) {
	sets := []libraryVariableSetSummary{
		{Id: "LibraryVariableSets-1", Name: "Shared", ContentType: "Variables"},
		{Id: "LibraryVariableSets-2", Name: "Octoterra", ContentType: "Variables"},
		// Script modules are not reported
		{Id: "LibraryVariableSets-3", Name: "Helpers", ContentType: "ScriptModule"},
	}
	projects := []projectLibraryVariableSets{
		{IncludedLibraryVariableSetIds: []string{"LibraryVariableSets-1"}},
		{IncludedLibraryVariableSetIds: nil},
	}

	candidates := unincludedLibraryVariableSets(sets, projects)
	if len(candidates) != 1 || candidates[0].Id != "LibraryVariableSets-2" {
		t.Fatalf("expected only the unincluded variable set, got %+v", candidates)
	}
}

func TestLibraryVariableSetUsageIsUnused(t *testing.T) {
	if !(libraryVariableSetUsage{}).isUnused() {
		t.Fatal("expected a set with no usage to be unused")
	}

	// Usage the API key can't view counts as use
	for name, usage := range map[string]libraryVariableSetUsage{
		"visible project":         {Projects: []any{map[string]any{"ProjectId": "Projects-1"}}},
		"hidden project":          {CountOfProjectsUserCannotSee: 1},
		"hidden release":          {CountOfReleasesUserCannotSee: 1},
		"hidden runbook snapshot": {CountOfRunbookSnapshotsUserCannotSee: 1},
	} {
		if usage.isUnused() {
			t.Errorf("expected a set with a %s to be used", name)
		}
	}
}

// TestNewOrganizationChecksDecoding checks the field names against responses shaped like the Octopus Server's
// /api/{space}/actiontemplates/{id}/usage and /api/{space}/libraryvariablesets/{id}/usages responses.
func TestNewOrganizationChecksDecoding(t *testing.T) {
	usageResponse := `[{
		"ActionTemplateId": "ActionTemplates-6422",
		"ProcessType": "Runbook",
		"ProcessId": "RunbookProcess-1",
		"ActionId": "a1",
		"ActionName": "Answer General Prompt",
		"RunbookId": "Runbooks-1",
		"RunbookName": "Customer Prompt",
		"StepId": "s1",
		"StepName": "Answer General Prompt",
		"ProjectId": "Projects-14002",
		"ProjectName": "MCP Server",
		"ProjectSlug": "mcp-server",
		"Version": "0",
		"Branch": "refs/heads/main",
		"Release": "na"
	}]`

	var usages []stepTemplateUsage
	if err := json.Unmarshal([]byte(usageResponse), &usages); err != nil {
		t.Fatal(err)
	}
	expected := stepTemplateUsage{
		ProjectId: "Projects-14002", ProjectName: "MCP Server", RunbookName: "Customer Prompt", StepName: "Answer General Prompt",
		ActionName: "Answer General Prompt", Version: "0", Branch: "refs/heads/main", Release: "na",
	}
	if len(usages) != 1 || !reflect.DeepEqual(usages[0], expected) {
		t.Fatalf("expected %+v, got %+v", expected, usages)
	}

	setUsageResponse := `{
		"Projects": [],
		"CountOfProjectsUserCannotSee": 0,
		"CountOfReleasesUserCannotSee": 0,
		"CountOfRunbookSnapshotsUserCannotSee": 201
	}`

	var setUsage libraryVariableSetUsage
	if err := json.Unmarshal([]byte(setUsageResponse), &setUsage); err != nil {
		t.Fatal(err)
	}
	if setUsage.CountOfRunbookSnapshotsUserCannotSee != 201 || setUsage.isUnused() {
		t.Fatalf("expected hidden runbook snapshots to count as use, got %+v", setUsage)
	}
}
