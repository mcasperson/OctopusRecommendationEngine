package security

import (
	"encoding/json"
	"testing"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestBuiltInWorkerFinding(t *testing.T) {
	tests := []struct {
		name             string
		usage            defaultPoolUsage
		expectedSeverity int
		expectedDetails  string
	}{
		{
			name:             "static default pool with no enabled workers",
			usage:            defaultPoolUsage{Name: "Default Worker Pool"},
			expectedSeverity: checks.High,
			expectedDetails:  `The default worker pool "Default Worker Pool" has no enabled workers, so steps in this space that use it run on the Octopus Server`,
		},
		{
			name:             "static default pool with enabled workers",
			usage:            defaultPoolUsage{Name: "Default Worker Pool", HasEnabledWorkers: true},
			expectedSeverity: checks.Warning,
			expectedDetails:  `The default worker pool "Default Worker Pool" has enabled workers, so steps in this space don't currently run on the built-in worker, but they will if those workers are removed or disabled`,
		},
		{
			name:             "dynamic default pool",
			usage:            defaultPoolUsage{Name: "Hosted Ubuntu", Dynamic: true},
			expectedSeverity: checks.Warning,
			expectedDetails:  `The default worker pool "Hosted Ubuntu" is a dynamic worker pool, so steps in this space don't run on the built-in worker, but other spaces may`,
		},
		{
			name:             "no default pool",
			usage:            defaultPoolUsage{},
			expectedSeverity: checks.Warning,
			expectedDetails:  "This space has no default worker pool",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			finding, severity := builtInWorkerFinding(test.usage)
			if severity != test.expectedSeverity {
				t.Errorf("expected severity %d, got %d", test.expectedSeverity, severity)
			}
			if finding.Details != test.expectedDetails {
				t.Errorf("expected details %q, got %q", test.expectedDetails, finding.Details)
			}
			if finding.SourceID != "featuresconfiguration" || finding.Type != "built-in-worker-enabled" {
				t.Errorf("unexpected finding %+v", finding)
			}
		})
	}
}

func TestFeaturesConfigurationDecoding(t *testing.T) {
	var features featuresConfiguration
	if err := json.Unmarshal([]byte(`{"Id": "features", "IsBuiltInWorkerEnabled": true, "IsCommunityActionTemplatesEnabled": true}`), &features); err != nil {
		t.Fatal(err)
	}
	if features.IsBuiltInWorkerEnabled == nil || !*features.IsBuiltInWorkerEnabled {
		t.Fatalf("unexpected features %+v", features)
	}

	// The setting is nullable in the resource
	features = featuresConfiguration{}
	if err := json.Unmarshal([]byte(`{"Id": "features", "IsBuiltInWorkerEnabled": null}`), &features); err != nil {
		t.Fatal(err)
	}
	if features.IsBuiltInWorkerEnabled != nil {
		t.Fatalf("expected a null setting, got %v", *features.IsBuiltInWorkerEnabled)
	}
}

func TestPoolWorkersDecoding(t *testing.T) {
	var page poolWorkers
	if err := json.Unmarshal([]byte(`{
		"ItemType": "Worker",
		"TotalResults": 2,
		"Items": [{"Id": "Workers-1", "Name": "worker-1", "IsDisabled": true}, {"Id": "Workers-2", "Name": "worker-2", "IsDisabled": false}]
	}`), &page); err != nil {
		t.Fatal(err)
	}
	if page.TotalResults != 2 || len(page.Items) != 2 || !page.Items[0].IsDisabled || page.Items[1].IsDisabled {
		t.Fatalf("unexpected page %+v", page)
	}
}
