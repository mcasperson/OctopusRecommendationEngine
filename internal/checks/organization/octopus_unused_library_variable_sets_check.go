package organization

import (
	"context"
	"errors"
	"net/url"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintUnusedLibraryVariableSets = "OctoLintUnusedLibraryVariableSets"

// libraryVariableSetSummary is the subset of a library variable set that this check reads.
type libraryVariableSetSummary struct {
	Id          string `json:"Id"`
	Name        string `json:"Name"`
	ContentType string `json:"ContentType"`
}

// projectLibraryVariableSets is the subset of a project that this check reads. A project's included library variable
// sets are stored on the project itself, not in Git, so version-controlled projects are covered too.
type projectLibraryVariableSets struct {
	IncludedLibraryVariableSetIds []string `json:"IncludedLibraryVariableSetIds"`
}

// libraryVariableSetUsage is the response of /api/{space}/libraryvariablesets/{id}/usages. It lists the projects that
// use the set, and counts the projects, releases and runbook snapshots the API key can't view.
type libraryVariableSetUsage struct {
	Projects                             []any `json:"Projects"`
	CountOfProjectsUserCannotSee         int   `json:"CountOfProjectsUserCannotSee"`
	CountOfReleasesUserCannotSee         int   `json:"CountOfReleasesUserCannotSee"`
	CountOfRunbookSnapshotsUserCannotSee int   `json:"CountOfRunbookSnapshotsUserCannotSee"`
}

// isUnused reports whether nothing uses the library variable set. Usage the API key can't view is treated as use,
// because the set can't be shown to be unused.
func (u libraryVariableSetUsage) isUnused() bool {
	return len(u.Projects) == 0 &&
		u.CountOfProjectsUserCannotSee == 0 &&
		u.CountOfReleasesUserCannotSee == 0 &&
		u.CountOfRunbookSnapshotsUserCannotSee == 0
}

// OctopusUnusedLibraryVariableSetsCheck reports library variable sets that no project includes. Library variable sets
// often hold credentials and connection details, so an unused set keeps that information around, visible to anyone
// who can view it, for no purpose.
type OctopusUnusedLibraryVariableSetsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnusedLibraryVariableSetsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnusedLibraryVariableSetsCheck {
	return OctopusUnusedLibraryVariableSetsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnusedLibraryVariableSetsCheck) Id() string {
	return OctoLintUnusedLibraryVariableSets
}

func (o OctopusUnusedLibraryVariableSetsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	spaceURL := o.client.HttpSession().BaseURL.String() + "/api/" + o.client.GetSpaceID()

	projects, err := newclient.Get[[]projectLibraryVariableSets](o.client.HttpSession(), spaceURL+"/projects/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Organization, err)
	}

	libraryVariableSets, err := newclient.Get[[]libraryVariableSetSummary](o.client.HttpSession(), spaceURL+"/libraryvariablesets/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Organization, err)
	}

	candidates := unincludedLibraryVariableSets(*libraryVariableSets, *projects)

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, set := range candidates {
		// Confirm the set isn't used in some other way, for example by a release of a project that has since
		// removed it
		g.Go(func() error {
			usage, err := newclient.Get[libraryVariableSetUsage](
				o.client.HttpSession(),
				spaceURL+"/libraryvariablesets/"+url.PathEscape(set.Id)+"/usages")
			if err != nil {
				logging.VerboseError("Failed to get the usage of library variable set "+set.Name+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			if usage.isUnused() {
				findings.Append(checks.OctopusCheckFinding{
					SourceID:          set.Id,
					SourceDescription: set.Name,
					Type:              "unused-library-variable-set",
				})
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.Id(), checks.Organization, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following library variable sets are not used by any project. Delete library variable sets that are no longer needed",
			allFindings,
			o.Id(),
			"",
			checks.Warning,
			checks.Organization), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All library variable sets are used",
		o.Id(),
		"",
		checks.Ok,
		checks.Organization), nil
}

// unincludedLibraryVariableSets returns the library variable sets that hold variables and that no project includes.
// Script modules are also library variable sets, but are not reported.
func unincludedLibraryVariableSets(sets []libraryVariableSetSummary, projects []projectLibraryVariableSets) []libraryVariableSetSummary {
	included := map[string]bool{}
	for _, p := range projects {
		for _, id := range p.IncludedLibraryVariableSetIds {
			included[id] = true
		}
	}

	candidates := []libraryVariableSetSummary{}
	for _, set := range sets {
		if set.ContentType == "Variables" && !included[set.Id] {
			candidates = append(candidates, set)
		}
	}
	return candidates
}
