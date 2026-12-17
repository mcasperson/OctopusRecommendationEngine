package security

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestDeprecatedSshAlgorithmFinding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		details string
	}{
		{"allow-deprecated-ssh-cipher-arcfour-128", "arcfour-128", "Allows the deprecated SSH cipher arcfour-128"},
		{"allow-deprecated-ssh-hmac-md5-96-etm", "md5-96-etm", "Allows the deprecated SSH HMAC md5-96-etm"},
		{"allow-deprecated-ssh-host-key-dsa", "dsa", "Allows the deprecated SSH host key algorithm dsa"},
		// A kind of algorithm added in a later version of Octopus is still reported
		{"allow-deprecated-ssh-kex-diffie-hellman-group1-sha1", "kex-diffie-hellman-group1-sha1", "Allows the deprecated SSH algorithm kex-diffie-hellman-group1-sha1"},
	} {
		finding, ok := deprecatedSshAlgorithmFinding(tc.name, true)
		expected := checks.OctopusCheckFinding{
			SourceID:          tc.name,
			SourceDescription: "Feature toggle " + tc.name,
			Type:              "deprecated-ssh-algorithm",
			Value:             tc.value,
			Details:           tc.details,
		}
		if !ok || !reflect.DeepEqual(finding, expected) {
			t.Errorf("expected %+v, got %+v (%v)", expected, finding, ok)
		}
	}

	// Disabled toggles, and toggles that aren't for deprecated SSH algorithms, aren't reported
	if _, ok := deprecatedSshAlgorithmFinding("allow-deprecated-ssh-cipher-blowfish", false); ok {
		t.Error("expected a disabled toggle not to be reported")
	}
	if _, ok := deprecatedSshAlgorithmFinding("monitor-ssh-scripts-in-memory", true); ok {
		t.Error("expected an unrelated SSH toggle not to be reported")
	}
}

// TestFeatureTogglesDecoding checks the field names against a response shaped like the Octopus Server's
// /api/configuration/feature-toggles response.
func TestFeatureTogglesDecoding(t *testing.T) {
	var toggles featureToggles
	if err := json.Unmarshal([]byte(`{"FeatureToggles": [
		{"Name": "allow-deprecated-ssh-cipher-arcfour", "IsEnabled": true},
		{"Name": "non-blocking-ssh-command-output-reading", "IsEnabled": false}
	]}`), &toggles); err != nil {
		t.Fatal(err)
	}

	if len(toggles.FeatureToggles) != 2 || toggles.FeatureToggles[0].Name != "allow-deprecated-ssh-cipher-arcfour" ||
		!toggles.FeatureToggles[0].IsEnabled || toggles.FeatureToggles[1].IsEnabled {
		t.Fatalf("unexpected toggles %+v", toggles)
	}
}
