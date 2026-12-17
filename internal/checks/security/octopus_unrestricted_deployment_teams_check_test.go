package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestUnrestrictedDeploymentFinding(t *testing.T) {
	roles := map[string]userRole{
		"userroles-projectdeployer": {Id: "userroles-projectdeployer", Name: "Project deployer", GrantedSpacePermissions: []string{"ProjectView", "DeploymentCreate", "RunbookRunCreate"}},
		"userroles-runbookconsumer": {Id: "userroles-runbookconsumer", Name: "Runbook consumer", GrantedSpacePermissions: []string{"RunbookView", "RunbookRunCreate"}},
		"userroles-projectviewer":   {Id: "userroles-projectviewer", Name: "Project viewer", GrantedSpacePermissions: []string{"ProjectView"}},
	}

	var team octopusTeam
	if err := json.Unmarshal([]byte(`{
		"Id": "Teams-1",
		"Name": "Developers",
		"SpaceId": "Spaces-1",
		"MemberUserIds": ["Users-1", "Users-2", "Users-3"],
		"ExternalSecurityGroups": [{"Id": "S-1-5-21", "DisplayName": "Devs"}],
		"CanBeDeleted": true
	}`), &team); err != nil {
		t.Fatal(err)
	}

	finding, ok := unrestrictedDeploymentFinding(team, scopedUserRole{Id: "ScopedUserRoles-1", UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-1"}, roles, "Spaces-1")
	expected := checks.OctopusCheckFinding{
		SourceID:          "ScopedUserRoles-1",
		SourceDescription: `Team "Developers"`,
		Type:              "unrestricted-deployment-role",
		Value:             "Project deployer",
		Details:           "Members can deploy and run runbooks in every environment. Has 3 members and 1 external security group. No project or tenant restrictions",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	// Project restrictions are described, and system teams are named as such
	systemTeam := octopusTeam{Name: "Operators", MemberUserIds: []string{"Users-1"}, CanBeDeleted: true}
	finding, ok = unrestrictedDeploymentFinding(systemTeam, scopedUserRole{Id: "ScopedUserRoles-2", UserRoleId: "userroles-runbookconsumer", SpaceId: "Spaces-1", ProjectIds: []string{"Projects-1"}}, roles, "Spaces-1")
	if !ok || finding.SourceDescription != `System team "Operators"` ||
		finding.Details != "Members can run runbooks in every environment. Has 1 member. Restricted to projects Projects-1" {
		t.Fatalf("unexpected finding %+v (%v)", finding, ok)
	}

	// Roles restricted to environments, roles in other spaces, and roles without deployment permissions aren't reported
	for _, assignment := range []scopedUserRole{
		{UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-1", EnvironmentIds: []string{"Environments-1"}},
		{UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-2"},
		{UserRoleId: "userroles-projectviewer", SpaceId: "Spaces-1"},
		{UserRoleId: "userroles-unknown", SpaceId: "Spaces-1"},
	} {
		if _, ok := unrestrictedDeploymentFinding(team, assignment, roles, "Spaces-1"); ok {
			t.Errorf("expected %+v not to be reported", assignment)
		}
	}
}
