package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestAdministratorFindings(t *testing.T) {
	users := map[string]octopusUser{
		"Users-1": {Id: "Users-1", Username: "jane.doe", DisplayName: "Jane Doe", IsActive: true},
		"Users-2": {Id: "Users-2", Username: "octolint", DisplayName: "Octolint", IsActive: true, IsService: true},
		"Users-3": {Id: "Users-3", Username: "old.admin", DisplayName: "Old Admin", IsActive: false},
	}

	var team administratorsTeam
	if err := json.Unmarshal([]byte(`{
		"MemberUserIds": ["Users-1", "Users-2", "Users-3", "Users-9"],
		"ExternalSecurityGroups": [{"Id": "S-1-5-21-123", "DisplayName": "Octopus Admins"}, {"Id": "group-2", "DisplayName": ""}]
	}`), &team); err != nil {
		t.Fatal(err)
	}

	expected := []checks.OctopusCheckFinding{
		{SourceID: "Users-1", SourceDescription: "jane.doe", Type: "system-administrator", Value: "Jane Doe", Details: "User"},
		{SourceID: "Users-2", SourceDescription: "octolint", Type: "system-administrator", Value: "Octolint", Details: "Service account"},
		// Disabled users can't sign in, so Users-3 isn't counted. A user that can't be found is still counted, by ID.
		{SourceID: "Users-9", SourceDescription: "Users-9", Type: "system-administrator", Details: "User"},
		// Each identity provider group counts as one member
		{SourceID: "S-1-5-21-123", SourceDescription: "Octopus Admins", Type: "system-administrator-group",
			Details: "Identity provider group. Its members can't be listed through the Octopus API, so it counts as one member"},
		{SourceID: "group-2", SourceDescription: "group-2", Type: "system-administrator-group",
			Details: "Identity provider group. Its members can't be listed through the Octopus API, so it counts as one member"},
	}

	if got := administratorFindings(team, users); !reflect.DeepEqual(got, expected) {
		t.Fatalf("expected %+v, got %+v", expected, got)
	}
}

func TestMemberCount(t *testing.T) {
	for count, expected := range map[int]string{0: "0 members", 1: "1 member", 6: "6 members"} {
		if got := memberCount(count); got != expected {
			t.Errorf("expected %q, got %q", expected, got)
		}
	}
}
