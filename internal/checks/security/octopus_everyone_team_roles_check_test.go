package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestEveryoneTeamRoleFinding(t *testing.T) {
	roles := map[string]userRole{
		"userroles-projectdeployer": {
			Id:                      "userroles-projectdeployer",
			Name:                    "Project deployer",
			GrantedSpacePermissions: []string{"DeploymentCreate", "ProjectView", "EnvironmentView"},
		},
		"userroles-systemadministrator": {
			Id:                       "userroles-systemadministrator",
			Name:                     "System administrator",
			GrantedSystemPermissions: []string{"AdministerSystem", "SpaceCreate"},
		},
	}
	spaces := map[string]string{"Spaces-1": "Default"}

	for _, tc := range []struct {
		name       string
		assignment scopedUserRole
		expected   checks.OctopusCheckFinding
	}{
		{
			name: "role in a space, restricted to an environment",
			assignment: scopedUserRole{
				Id: "ScopedUserRoles-1", UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-1",
				EnvironmentIds: []string{"Environments-1", "Environments-2"},
			},
			expected: checks.OctopusCheckFinding{
				SourceID:          "ScopedUserRoles-1",
				SourceDescription: `Everyone team in space "Default"`,
				Type:              "everyone-team-role",
				Value:             "Project deployer",
				Details:           "Restricted to environments Environments-1, Environments-2. The role grants 3 space and 0 system permissions",
			},
		},
		{
			name:       "system role",
			assignment: scopedUserRole{Id: "ScopedUserRoles-2", UserRoleId: "userroles-systemadministrator"},
			expected: checks.OctopusCheckFinding{
				SourceID:          "ScopedUserRoles-2",
				SourceDescription: "Everyone team (system)",
				Type:              "everyone-team-role",
				Value:             "System administrator",
				Details:           "Not restricted. The role grants 0 space and 2 system permissions",
			},
		},
		{
			name: "several restrictions",
			assignment: scopedUserRole{
				Id: "ScopedUserRoles-3", UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-1",
				ProjectIds: []string{"Projects-1"}, ProjectGroupIds: []string{"ProjectGroups-1"}, TenantIds: []string{"Tenants-1"},
			},
			expected: checks.OctopusCheckFinding{
				SourceID:          "ScopedUserRoles-3",
				SourceDescription: `Everyone team in space "Default"`,
				Type:              "everyone-team-role",
				Value:             "Project deployer",
				Details:           "Restricted to projects Projects-1; project groups ProjectGroups-1; tenants Tenants-1. The role grants 3 space and 0 system permissions",
			},
		},
		{
			// A role or space that can't be found is reported by its ID
			name:       "unknown role and space",
			assignment: scopedUserRole{Id: "ScopedUserRoles-4", UserRoleId: "userroles-custom", SpaceId: "Spaces-9"},
			expected: checks.OctopusCheckFinding{
				SourceID:          "ScopedUserRoles-4",
				SourceDescription: `Everyone team in space "Spaces-9"`,
				Type:              "everyone-team-role",
				Value:             "userroles-custom",
				Details:           "Not restricted",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := everyoneTeamRoleFinding(tc.assignment, roles, spaces); !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("expected %+v, got %+v", tc.expected, got)
			}
		})
	}
}

// TestEveryoneTeamRolesDecoding checks the field names against responses shaped like the Octopus Server's
// /api/teams/{id}/scopeduserroles and /api/userroles/all responses.
func TestEveryoneTeamRolesDecoding(t *testing.T) {
	scopedRolesResponse := `{
		"ItemType": "ScopedUserRole",
		"TotalResults": 1,
		"Items": [{
			"Id": "ScopedUserRoles-1",
			"UserRoleId": "userroles-projectdeployer",
			"TeamId": "teams-everyone",
			"SpaceId": "Spaces-1",
			"ProjectIds": ["Projects-1"],
			"EnvironmentIds": [],
			"TenantIds": [],
			"ProjectGroupIds": ["ProjectGroups-1"],
			"Links": {"Self": "/api/scopeduserroles/ScopedUserRoles-1"}
		}]
	}`

	var page resources.Resources[scopedUserRole]
	if err := json.Unmarshal([]byte(scopedRolesResponse), &page); err != nil {
		t.Fatal(err)
	}
	expected := scopedUserRole{
		Id: "ScopedUserRoles-1", UserRoleId: "userroles-projectdeployer", SpaceId: "Spaces-1",
		ProjectIds: []string{"Projects-1"}, ProjectGroupIds: []string{"ProjectGroups-1"},
		EnvironmentIds: []string{}, TenantIds: []string{},
	}
	if len(page.Items) != 1 || !reflect.DeepEqual(page.Items[0], expected) {
		t.Fatalf("expected %+v, got %+v", expected, page.Items)
	}

	rolesResponse := `[{
		"Id": "userroles-projectdeployer",
		"Name": "Project deployer",
		"Description": "Project contributors who can also deploy",
		"GrantedSpacePermissions": ["DeploymentCreate", "ProjectView"],
		"GrantedSystemPermissions": [],
		"CanBeDeleted": false
	}]`

	var roles []userRole
	if err := json.Unmarshal([]byte(rolesResponse), &roles); err != nil {
		t.Fatal(err)
	}
	if len(roles) != 1 || roles[0].Name != "Project deployer" || len(roles[0].GrantedSpacePermissions) != 2 {
		t.Fatalf("unexpected roles %+v", roles)
	}
}
