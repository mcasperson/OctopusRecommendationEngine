package security

import (
	"testing"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/tasks"
)

func TestDeploymentID(t *testing.T) {
	task := &tasks.Task{
		Arguments: map[string]interface{}{"DeploymentId": "Deployments-2064329"},
		Resource:  resources.Resource{ID: "ServerTasks-2064329"},
	}
	if id := deploymentID(task); id != "Deployments-2064329" {
		t.Fatalf("expected the deployment ID from the task arguments, got %q", id)
	}

	// Without the argument, the task ID is the best available identifier
	for _, arguments := range []map[string]interface{}{nil, {}, {"DeploymentId": ""}, {"DeploymentId": 123}} {
		task := &tasks.Task{Arguments: arguments, Resource: resources.Resource{ID: "ServerTasks-1"}}
		if id := deploymentID(task); id != "ServerTasks-1" {
			t.Fatalf("expected the task ID when the arguments are %v, got %q", arguments, id)
		}
	}
}
