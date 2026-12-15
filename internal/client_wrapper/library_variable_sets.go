package client_wrapper

import (
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/libraryvariablesets"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/variables"
)

const libraryVariableSetPageSize = 100

// GetVariableLibraryVariableSets returns every library variable set in the space that holds variables. Script
// modules are also library variable sets, but are excluded.
func GetVariableLibraryVariableSets(client newclient.Client, spaceID string) ([]*variables.LibraryVariableSet, error) {
	result := []*variables.LibraryVariableSet{}

	for skip := 0; ; skip += libraryVariableSetPageSize {
		page, err := libraryvariablesets.Get(client, spaceID, variables.LibraryVariablesQuery{
			ContentType: "Variables",
			Skip:        skip,
			Take:        libraryVariableSetPageSize,
		})

		if err != nil {
			return nil, err
		}

		result = append(result, page.Items...)

		if len(page.Items) < libraryVariableSetPageSize {
			return result, nil
		}
	}
}
