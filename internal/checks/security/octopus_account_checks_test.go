package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestUnscopedAccountFinding(t *testing.T) {
	unscoped := accountSummary{Id: "Accounts-1", Name: "Production AWS", AccountType: "AmazonWebServicesAccount"}

	finding, ok := unscopedAccountFinding(unscoped, 4)
	expected := checks.OctopusCheckFinding{
		SourceID:          "Accounts-1",
		SourceDescription: "Production AWS",
		Type:              "unscoped-account",
		Value:             "AmazonWebServicesAccount",
		Details:           "Can be used in all 4 environments in the space",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	scoped := accountSummary{Id: "Accounts-2", Name: "Production AWS", EnvironmentIds: []string{"Environments-3"}}
	if _, ok := unscopedAccountFinding(scoped, 4); ok {
		t.Fatal("expected an account restricted to an environment not to be reported")
	}
}

func TestAccountUsageIsUnused(t *testing.T) {
	entry := []json.RawMessage{json.RawMessage(`{}`)}

	if !(accountUsage{}).isUnused() {
		t.Fatal("expected an account with no usages to be unused")
	}

	// Any single usage means the account is used, including old releases and runbook snapshots
	for name, usage := range map[string]accountUsage{
		"target":                  {Targets: entry},
		"deployment process":      {DeploymentProcesses: entry},
		"release":                 {Releases: entry},
		"project variable set":    {ProjectVariableSets: entry},
		"library variable set":    {LibraryVariableSets: entry},
		"runbook process":         {RunbookProcesses: entry},
		"runbook snapshot":        {RunbookSnapshots: entry},
		"project tenant variable": {ProjectTenantVariables: entry},
		"common tenant variable":  {CommonTenantVariables: entry},
	} {
		if usage.isUnused() {
			t.Errorf("expected an account used by a %s to be used", name)
		}
	}
}

func TestUnusedAccountFinding(t *testing.T) {
	account := accountSummary{Id: "Accounts-14223", Name: "Azure", AccountType: "AzureOidc"}

	finding, ok := unusedAccountFinding(account, accountUsage{})
	expected := checks.OctopusCheckFinding{
		SourceID:          "Accounts-14223",
		SourceDescription: "Azure",
		Type:              "unused-account",
		Value:             "AzureOidc",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	if _, ok := unusedAccountFinding(account, accountUsage{Targets: []json.RawMessage{json.RawMessage(`{}`)}}); ok {
		t.Fatal("expected a used account not to be reported")
	}
}

// TestAccountChecksDecoding checks the field names against responses shaped like the Octopus Server's
// /api/{space}/accounts/all and /api/{space}/accounts/{id}/usages responses.
func TestAccountChecksDecoding(t *testing.T) {
	accountsResponse := `[{
		"Id": "Accounts-3542",
		"Name": "AWS",
		"Slug": "aws",
		"AccountType": "AmazonWebServicesAccount",
		"AccessKey": "AKIAEXAMPLE",
		"SecretKey": {"HasValue": true, "NewValue": null},
		"EnvironmentIds": [],
		"TenantIds": [],
		"TenantTags": [],
		"SpaceId": "Spaces-3711"
	}]`

	var accounts []accountSummary
	if err := json.Unmarshal([]byte(accountsResponse), &accounts); err != nil {
		t.Fatal(err)
	}
	expected := accountSummary{Id: "Accounts-3542", Name: "AWS", AccountType: "AmazonWebServicesAccount", EnvironmentIds: []string{}}
	if len(accounts) != 1 || !reflect.DeepEqual(accounts[0], expected) {
		t.Fatalf("expected %+v, got %+v", expected, accounts)
	}

	usageResponse := `{
		"Targets": [],
		"DeploymentProcesses": [{"ProjectId": "Projects-1", "ProjectName": "Web", "StepName": "Deploy"}],
		"Releases": [],
		"ProjectVariableSets": [],
		"LibraryVariableSets": [],
		"RunbookProcesses": [],
		"RunbookSnapshots": [],
		"ProjectTenantVariables": [],
		"CommonTenantVariables": [],
		"Links": {}
	}`

	var usage accountUsage
	if err := json.Unmarshal([]byte(usageResponse), &usage); err != nil {
		t.Fatal(err)
	}
	if len(usage.DeploymentProcesses) != 1 || usage.isUnused() {
		t.Fatalf("expected the account to be used by one deployment process, got %+v", usage)
	}
}
