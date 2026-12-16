package security

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

func TestMachineFromSection(t *testing.T) {
	for name, expected := range map[string]*machineKey{
		"Check worker: MATTHEWNUC":         {isWorker: true, name: "MATTHEWNUC"},
		"Check deployment target: Web 01":  {isWorker: false, name: "Web 01"},
		"Check deployment target: a: b":    {isWorker: false, name: "a: b"},
		"Summary":                          nil,
		"Check MATTHEWNUC health":          nil,
		"check worker: lowercase isn't it": nil,
	} {
		key, ok := machineFromSection(name)
		if expected == nil {
			if ok {
				t.Errorf("expected %q not to be a machine section, got %+v", name, key)
			}
			continue
		}
		if !ok || key != *expected {
			t.Errorf("expected %q to be %+v, got %+v (%v)", name, *expected, key, ok)
		}
	}
}

// TestRunningAsResults uses log text shaped like the health check of ServerTasks-3674503, where a worker's section
// is nested inside the task's top level section.
func TestRunningAsResults(t *testing.T) {
	started := time.Date(2026, 12, 16, 21, 14, 36, 0, time.UTC)
	taskStart := time.Date(2026, 12, 16, 21, 0, 0, 0, time.UTC)

	detailsJSON := `{
		"ActivityLogs": [{
			"Name": "Check target health for Default Machine Policy",
			"Children": [
				{
					"Name": "Check worker: MATTHEWNUC",
					"Started": "2026-12-16T21:14:36.000+00:00",
					"LogElements": [
						{"MessageText": "Host Name: MATTHEWNUC"},
						{"MessageText": "Running As: WORKGROUP\\SYSTEM (Local Administrator: True)"},
						{"MessageText": "Running Tentacle version 9.1.3772"}
					]
				},
				{
					"Name": "Check deployment target: Web 01",
					"LogElements": [{"MessageText": "Running As: CONTOSO\\svc-octopus (Local Administrator: False)"}]
				},
				{
					"Name": "Check deployment target: Linux 01",
					"LogElements": [{"MessageText": "Hostname: linux01"}]
				},
				{"Name": "Summary", "LogElements": [{"MessageText": "Running As: ignored (Local Administrator: True)"}]}
			]
		}]
	}`

	var details healthCheckTaskDetails
	if err := json.Unmarshal([]byte(detailsJSON), &details); err != nil {
		t.Fatal(err)
	}

	results := runningAsResults(healthCheckTask{Id: "ServerTasks-1", StartTime: &taskStart}, details.ActivityLogs)

	expected := map[machineKey]runningAsResult{
		{isWorker: true, name: "MATTHEWNUC"}: {account: `WORKGROUP\SYSTEM`, localAdmin: true, taskID: "ServerTasks-1", checkedAt: started},
		// Sections without a start time use the task's
		{isWorker: false, name: "Web 01"}: {account: `CONTOSO\svc-octopus`, localAdmin: false, taskID: "ServerTasks-1", checkedAt: taskStart},
	}
	if len(results) != len(expected) {
		t.Fatalf("expected %d results, got %+v", len(expected), results)
	}
	for key, want := range expected {
		got, ok := results[key]
		if !ok || got.account != want.account || got.localAdmin != want.localAdmin || got.taskID != want.taskID || !got.checkedAt.Equal(want.checkedAt) {
			t.Errorf("expected %+v for %+v, got %+v", want, key, got)
		}
	}
}

func TestMergeLatestResults(t *testing.T) {
	key := machineKey{isWorker: true, name: "MATTHEWNUC"}
	older := runningAsResult{account: `WORKGROUP\SYSTEM`, localAdmin: true, taskID: "ServerTasks-1", checkedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	newer := runningAsResult{account: `CONTOSO\svc-octopus`, localAdmin: false, taskID: "ServerTasks-2", checkedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}

	// The newest result wins, whichever order the tasks are read in
	for _, order := range [][]runningAsResult{{older, newer}, {newer, older}} {
		latest := map[machineKey]runningAsResult{}
		for _, result := range order {
			mergeLatestResults(latest, map[machineKey]runningAsResult{key: result})
		}
		if latest[key].taskID != "ServerTasks-2" {
			t.Fatalf("expected the newest result to win, got %+v", latest[key])
		}
	}
}

func TestLocalAdminFinding(t *testing.T) {
	checkedAt := time.Date(2026, 12, 16, 21, 14, 36, 0, time.UTC)

	finding, ok := localAdminFinding("Workers-1621", `Worker "MATTHEWNUC"`,
		runningAsResult{account: `WORKGROUP\SYSTEM`, localAdmin: true, taskID: "ServerTasks-3674503", checkedAt: checkedAt})
	expected := checks.OctopusCheckFinding{
		SourceID:          "Workers-1621",
		SourceDescription: `Worker "MATTHEWNUC"`,
		Type:              "tentacle-running-as-local-admin",
		Value:             `WORKGROUP\SYSTEM`,
		Details:           "Reported by health check ServerTasks-3674503 on 2026-12-16",
	}
	if !ok || !reflect.DeepEqual(finding, expected) {
		t.Fatalf("expected %+v, got %+v (%v)", expected, finding, ok)
	}

	// Not reported: an account that isn't a local administrator, or a machine with no result
	if _, ok := localAdminFinding("Machines-1", `Target "Web 01"`, runningAsResult{account: `CONTOSO\svc-octopus`, localAdmin: false}); ok {
		t.Fatal("expected no finding for an account that isn't a local administrator")
	}
	if _, ok := localAdminFinding("Machines-2", `Target "Linux 01"`, runningAsResult{}); ok {
		t.Fatal("expected no finding for a machine without a result")
	}
}
