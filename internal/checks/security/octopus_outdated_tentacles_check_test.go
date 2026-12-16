package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func tentacleWithVersion(details *tentacleVersionDetails, disabled bool) tentacleMachine {
	machine := tentacleMachine{Id: "Workers-1", Name: "worker", IsDisabled: disabled}
	machine.Endpoint.TentacleVersionDetails = details
	return machine
}

func TestOutdatedTentacleFinding(t *testing.T) {
	for _, tc := range []struct {
		name     string
		machine  tentacleMachine
		expected *checks.OctopusCheckFinding
	}{
		{
			// The flags are cumulative, so a required upgrade is reported as required rather than suggested
			name:    "upgrade required",
			machine: tentacleWithVersion(&tentacleVersionDetails{Version: "9.1.3772", UpgradeRequired: true, UpgradeSuggested: true}, false),
			expected: &checks.OctopusCheckFinding{
				SourceID: "Workers-1", SourceDescription: `Worker "worker"`, Type: "tentacle-upgrade-required", Value: "9.1.3772",
				Details: "The Octopus Server reports that this Tentacle must be upgraded",
			},
		},
		{
			name:    "upgrade suggested",
			machine: tentacleWithVersion(&tentacleVersionDetails{Version: "9.1.3850", UpgradeSuggested: true}, false),
			expected: &checks.OctopusCheckFinding{
				SourceID: "Workers-1", SourceDescription: `Worker "worker"`, Type: "tentacle-upgrade-suggested", Value: "9.1.3850",
				Details: "The Octopus Server suggests upgrading this Tentacle",
			},
		},
		{
			name:    "upgrades locked",
			machine: tentacleWithVersion(&tentacleVersionDetails{Version: "8.3.3103", UpgradeRequired: true, UpgradeSuggested: true, UpgradeLocked: true}, false),
			expected: &checks.OctopusCheckFinding{
				SourceID: "Workers-1", SourceDescription: `Worker "worker"`, Type: "tentacle-upgrade-required", Value: "8.3.3103",
				Details: "The Octopus Server reports that this Tentacle must be upgraded. Automatic upgrades are blocked for this machine, so it must be upgraded manually or unlocked",
			},
		},
		// Only patch releases available, so nothing to report
		{name: "upgrade available", machine: tentacleWithVersion(&tentacleVersionDetails{Version: "9.2.4154"}, false)},
		{name: "up to date", machine: tentacleWithVersion(&tentacleVersionDetails{Version: "9.2.4200"}, false)},
		// SSH and cloud targets have no Tentacle
		{name: "no Tentacle", machine: tentacleWithVersion(nil, false)},
		// Disabled machines aren't health checked, so their details may be out of date
		{name: "disabled", machine: tentacleWithVersion(&tentacleVersionDetails{Version: "9.1.3850", UpgradeSuggested: true}, true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding, ok := outdatedTentacleFinding(tc.machine, `Worker "worker"`)

			if tc.expected == nil {
				if ok {
					t.Fatalf("expected no finding, got %+v", finding)
				}
				return
			}

			if !ok || !reflect.DeepEqual(finding, *tc.expected) {
				t.Fatalf("expected %+v, got %+v (%v)", *tc.expected, finding, ok)
			}
		})
	}
}

// TestOutdatedTentaclesDecoding checks the field names against a worker shaped like the Octopus Server's
// /api/{space}/workers/all response.
func TestOutdatedTentaclesDecoding(t *testing.T) {
	response := `[{
		"Id": "Workers-1621",
		"Name": "MATTHEWNUC",
		"IsDisabled": false,
		"Endpoint": {
			"CommunicationStyle": "TentacleActive",
			"Uri": "poll://abc123/",
			"TentacleVersionDetails": {
				"UpgradeLocked": false,
				"Version": "9.1.3772",
				"UpgradeSuggested": true,
				"UpgradeRequired": true,
				"UpgradeAvailable": false
			}
		}
	}]`

	var machines []tentacleMachine
	if err := json.Unmarshal([]byte(response), &machines); err != nil {
		t.Fatal(err)
	}

	if len(machines) != 1 || machines[0].Id != "Workers-1621" || machines[0].Endpoint.TentacleVersionDetails == nil {
		t.Fatalf("unexpected machines %+v", machines)
	}
	expected := tentacleVersionDetails{Version: "9.1.3772", UpgradeRequired: true, UpgradeSuggested: true}
	if *machines[0].Endpoint.TentacleVersionDetails != expected {
		t.Fatalf("expected %+v, got %+v", expected, *machines[0].Endpoint.TentacleVersionDetails)
	}
}
