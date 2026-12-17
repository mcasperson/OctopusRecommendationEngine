package security

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func failedLogins(username string, ipAddress string, count int, start time.Time) []failedLoginEvent {
	events := []failedLoginEvent{}
	for i := 0; i < count; i++ {
		events = append(events, failedLoginEvent{Occurred: start.Add(time.Duration(i) * 5 * time.Minute), Username: username, IpAddress: ipAddress})
	}
	return events
}

func TestFailedLoginFindings(t *testing.T) {
	start := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	events := []failedLoginEvent{}
	// Password guessing against one user from two addresses
	events = append(events, failedLogins("admin", "203.0.113.5", 15, start)...)
	events = append(events, failedLogins("admin", "198.51.100.7", 10, start)...)
	// A script using a revoked API key
	events = append(events, failedLogins("API-ABC123XXXXXXXXXXXXXXX", "34.87.211.83", 21, start)...)
	// A user who mistyped their password a few times
	events = append(events, failedLogins("jane", "192.0.2.10", 3, start)...)

	findings := failedLoginFindings(events, 20)
	checks.SortFindings(findings)

	got := map[string]checks.OctopusCheckFinding{}
	for _, finding := range findings {
		got[finding.Type+" "+finding.SourceID] = finding
	}

	keys := []string{}
	for key := range got {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	expectedKeys := []string{
		"failed-logins-for-username API-ABC123XXXXXXXXXXXXXXX",
		"failed-logins-for-username admin",
		"failed-logins-from-ip-address 34.87.211.83",
	}
	if !reflect.DeepEqual(keys, expectedKeys) {
		t.Fatalf("expected findings %v, got %v", expectedKeys, keys)
	}

	admin := got["failed-logins-for-username admin"]
	expected := checks.OctopusCheckFinding{
		SourceID:          "admin",
		SourceDescription: `Username "admin"`,
		Type:              "failed-logins-for-username",
		Value:             "25",
		Details:           "25 failed sign-ins between 2026-12-10 08:00 and 2026-12-10 09:10 UTC, from IP addresses 203.0.113.5 (15), 198.51.100.7 (10)",
	}
	if !reflect.DeepEqual(admin, expected) {
		t.Fatalf("expected %+v, got %+v", expected, admin)
	}

	apiKey := got["failed-logins-for-username API-ABC123XXXXXXXXXXXXXXX"]
	if apiKey.SourceDescription != "API key API-ABC123XXXXXXXXXXXXXXX" {
		t.Fatalf("unexpected description %q", apiKey.SourceDescription)
	}

	ip := got["failed-logins-from-ip-address 34.87.211.83"]
	if ip.SourceDescription != "IP address 34.87.211.83" || ip.Value != "21" ||
		ip.Details != "21 failed sign-ins between 2026-12-10 08:00 and 2026-12-10 09:40 UTC, for username API-ABC123XXXXXXXXXXXXXXX (21)" {
		t.Fatalf("unexpected finding %+v", ip)
	}

	// Exactly the limit isn't reported
	if findings := failedLoginFindings(failedLogins("admin", "203.0.113.5", 20, start), 20); len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestFailedLoginDetailsListsTheMostFrequentFirst(t *testing.T) {
	start := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	events := []failedLoginEvent{}
	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7"} {
		events = append(events, failedLogins("admin", ip, i+1, start)...)
	}

	findings := failedLoginFindings(events, 20)
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %+v", findings)
	}
	expected := "28 failed sign-ins between 2026-12-10 08:00 and 2026-12-10 08:30 UTC, from IP addresses " +
		"192.0.2.7 (7), 192.0.2.6 (6), 192.0.2.5 (5), 192.0.2.4 (4), 192.0.2.3 (3), and 2 more"
	if findings[0].Details != expected {
		t.Fatalf("expected %q, got %q", expected, findings[0].Details)
	}
}

func TestFailedLoginEventsDecoding(t *testing.T) {
	// The shape of /api/events?eventCategories=LoginFailed
	var page resources.Resources[failedLoginEvent]
	if err := json.Unmarshal([]byte(`{
		"ItemType": "Event", "TotalResults": 1, "ItemsPerPage": 100,
		"Items": [{
			"Id": "Events-1", "Category": "LoginFailed", "Occurred": "2026-12-17T02:30:52.721+00:00",
			"Username": "system", "UserId": "users-system", "IdentityEstablishedWith": "System",
			"IpAddress": "34.87.211.83", "Message": "Login failed for system from 34.87.211.83"
		}]
	}`), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].Username != "system" || page.Items[0].IpAddress != "34.87.211.83" ||
		!page.Items[0].Occurred.Equal(time.Date(2026, 12, 17, 2, 30, 52, 721000000, time.UTC)) {
		t.Fatalf("unexpected events %+v", page.Items)
	}
}
