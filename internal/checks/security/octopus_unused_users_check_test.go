package security

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestIsUnusedUserCandidate(t *testing.T) {
	since := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	before := since.Add(-time.Hour)
	after := since.Add(time.Hour)

	for _, tc := range []struct {
		name     string
		user     octopusUser
		expected bool
	}{
		{name: "active user created before the period", user: octopusUser{Username: "jane", IsActive: true, Created: &before}, expected: true},
		{name: "active service account created before the period", user: octopusUser{Username: "ci", IsActive: true, IsService: true, Created: &before}, expected: true},
		{name: "unknown creation date", user: octopusUser{Username: "jane", IsActive: true}, expected: true},
		// Disabled users can't be used, so there is nothing to report
		{name: "disabled user", user: octopusUser{Username: "jane", IsActive: false, Created: &before}, expected: false},
		// A new user hasn't had the whole period to be used
		{name: "user created during the period", user: octopusUser{Username: "jane", IsActive: true, Created: &after}, expected: false},
		{name: "guest user", user: octopusUser{Username: "guest", IsActive: true, Created: &before}, expected: false},
		{name: "guest user in another case", user: octopusUser{Username: "Guest", IsActive: true, Created: &before}, expected: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isUnusedUserCandidate(tc.user, since); got != tc.expected {
				t.Fatalf("expected %v, got %v", tc.expected, got)
			}
		})
	}
}

func TestUnusedUserFinding(t *testing.T) {
	last := &userEvent{Occurred: time.Date(2026, 3, 14, 23, 30, 0, 0, time.FixedZone("AEST", 10*60*60))}

	for _, tc := range []struct {
		name     string
		user     octopusUser
		last     *userEvent
		expected checks.OctopusCheckFinding
	}{
		{
			name: "user with earlier activity",
			user: octopusUser{Id: "Users-1", Username: "jane.doe", DisplayName: "Jane Doe"},
			last: last,
			expected: checks.OctopusCheckFinding{
				SourceID:          "Users-1",
				SourceDescription: "jane.doe (Jane Doe)",
				Type:              "unused-user",
				// Dates are reported in UTC
				Details: "Last activity on 2026-03-14",
			},
		},
		{
			name: "service account with no activity",
			user: octopusUser{Id: "Users-2", Username: "ci-deployer", DisplayName: "ci-deployer", IsService: true},
			expected: checks.OctopusCheckFinding{
				SourceID:          "Users-2",
				SourceDescription: "ci-deployer",
				Type:              "unused-service-account",
				Details:           "No recorded activity",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := unusedUserFinding(tc.user, tc.last); !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("expected %+v, got %+v", tc.expected, got)
			}
		})
	}
}

// TestUnusedUsersDecoding checks the field names against responses shaped like the Octopus Server's
// /api/users/all and /api/events responses.
func TestUnusedUsersDecoding(t *testing.T) {
	usersResponse := `[
		{
			"Id": "Users-1",
			"Username": "jane.doe",
			"DisplayName": "Jane Doe",
			"IsActive": true,
			"IsService": false,
			"EmailAddress": "jane.doe@example.com",
			"Created": "2025-05-18T03:33:46.588+00:00",
			"Links": {"Self": "/api/users/Users-1"}
		}
	]`

	var users []octopusUser
	if err := json.Unmarshal([]byte(usersResponse), &users); err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Id != "Users-1" || users[0].Username != "jane.doe" || !users[0].IsActive || users[0].Created == nil ||
		!users[0].Created.Equal(time.Date(2025, 5, 18, 3, 33, 46, 588000000, time.UTC)) {
		t.Fatalf("unexpected user %+v", users)
	}

	eventsResponse := `{
		"ItemType": "Event",
		"TotalResults": 1,
		"Items": [
			{"Id": "Events-1", "Category": "LoginSucceeded", "UserId": "Users-1", "Occurred": "2026-03-14T13:30:00.000+00:00"}
		]
	}`

	var events resources.Resources[userEvent]
	if err := json.Unmarshal([]byte(eventsResponse), &events); err != nil {
		t.Fatal(err)
	}
	if len(events.Items) != 1 || !events.Items[0].Occurred.Equal(time.Date(2026, 3, 14, 13, 30, 0, 0, time.UTC)) {
		t.Fatalf("unexpected events %+v", events.Items)
	}
}
