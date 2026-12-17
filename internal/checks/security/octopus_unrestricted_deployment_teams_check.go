package security

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"github.com/samber/lo"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintUnrestrictedDeploymentTeams = "OctoLintUnrestrictedDeploymentTeams"

// deploymentPermissions are the space permissions that let a user deploy to, or run runbooks in, an environment.
var deploymentPermissions = []string{"DeploymentCreate", "RunbookRunCreate"}

// octopusTeam is the subset of a team that this check reads.
type octopusTeam struct {
	Id                     string            `json:"Id"`
	Name                   string            `json:"Name"`
	SpaceId                string            `json:"SpaceId"`
	MemberUserIds          []string          `json:"MemberUserIds"`
	ExternalSecurityGroups []json.RawMessage `json:"ExternalSecurityGroups"`
	CanBeDeleted           bool              `json:"CanBeDeleted"`
}

// OctopusUnrestrictedDeploymentTeamsCheck reports team roles in the space that let members deploy, or run runbooks, in
// every environment, including production. Most organizations mean to limit production deployments to a smaller group
// than the people who deploy to test environments. The built-in teams, such as Octopus Administrators and Space
// Managers, are skipped, as are teams with no members.
type OctopusUnrestrictedDeploymentTeamsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnrestrictedDeploymentTeamsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnrestrictedDeploymentTeamsCheck {
	return OctopusUnrestrictedDeploymentTeamsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnrestrictedDeploymentTeamsCheck) Id() string {
	return OctoLintUnrestrictedDeploymentTeams
}

func (o OctopusUnrestrictedDeploymentTeamsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	baseURL := o.client.HttpSession().BaseURL.String()
	spaceID := o.client.GetSpaceID()

	allRoles, err := newclient.Get[[]userRole](o.client.HttpSession(), baseURL+"/api/userroles/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}
	roles := map[string]userRole{}
	for _, r := range *allRoles {
		roles[r.Id] = r
	}

	teams, err := o.teams(spaceID)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, team := range teams {
		// Built-in teams can't be deleted, and are covered by other checks. A team with no members grants nothing.
		if !team.CanBeDeleted || len(team.MemberUserIds)+len(team.ExternalSecurityGroups) == 0 {
			continue
		}

		g.Go(func() error {
			assignments, err := o.scopedUserRoles(team.Id)
			if err != nil {
				logging.VerboseError("Failed to get the roles of team "+team.Name+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			for _, assignment := range assignments {
				if finding, ok := unrestrictedDeploymentFinding(team, assignment, roles, spaceID); ok {
					findings.Append(finding)
				}
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.Id(), checks.Security, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following team roles let members deploy, or run runbooks, in every environment, including production. "+
				"Restrict each role to the environments the team needs, and grant production access to a separate team",
			allFindings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No team roles let members deploy or run runbooks in every environment",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// teams returns the teams in the space, and the system teams, which can also have roles in the space.
func (o OctopusUnrestrictedDeploymentTeamsCheck) teams(spaceID string) ([]octopusTeam, error) {
	teams := []octopusTeam{}

	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[resources.Resources[octopusTeam]](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/teams?spaces="+url.QueryEscape(spaceID)+"&includeSystem=true&skip="+
				strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, err
		}

		teams = append(teams, page.Items...)

		if len(page.Items) < pageSize {
			return teams, nil
		}
	}
}

// scopedUserRoles returns the roles of a team, in all spaces.
func (o OctopusUnrestrictedDeploymentTeamsCheck) scopedUserRoles(teamID string) ([]scopedUserRole, error) {
	assignments := []scopedUserRole{}

	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[resources.Resources[scopedUserRole]](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/teams/"+url.PathEscape(teamID)+"/scopeduserroles?skip="+
				strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, err
		}

		assignments = append(assignments, page.Items...)

		if len(page.Items) < pageSize {
			return assignments, nil
		}
	}
}

// unrestrictedDeploymentFinding returns a finding if a team role in the space grants a deployment permission without
// restricting environments.
func unrestrictedDeploymentFinding(team octopusTeam, assignment scopedUserRole, roles map[string]userRole, spaceID string) (checks.OctopusCheckFinding, bool) {
	if assignment.SpaceId != spaceID || len(assignment.EnvironmentIds) != 0 {
		return checks.OctopusCheckFinding{}, false
	}

	role, found := roles[assignment.UserRoleId]
	if !found {
		return checks.OctopusCheckFinding{}, false
	}

	granted := lo.Intersect(deploymentPermissions, role.GrantedSpacePermissions)
	if len(granted) == 0 {
		return checks.OctopusCheckFinding{}, false
	}

	can := []string{}
	if lo.Contains(granted, "DeploymentCreate") {
		can = append(can, "deploy")
	}
	if lo.Contains(granted, "RunbookRunCreate") {
		can = append(can, "run runbooks")
	}

	description := `Team "` + team.Name + `"`
	if team.SpaceId == "" {
		description = `System team "` + team.Name + `"`
	}

	return checks.OctopusCheckFinding{
		SourceID:          assignment.Id,
		SourceDescription: description,
		Type:              "unrestricted-deployment-role",
		Value:             role.Name,
		Details: "Members can " + strings.Join(can, " and ") + " in every environment. " + teamMembership(team) + ". " +
			strings.Replace(everyoneTeamRoleScope(assignment), "Not restricted", "No project or tenant restrictions", 1),
	}, true
}

// teamMembership describes how many members a team has.
func teamMembership(team octopusTeam) string {
	parts := []string{}
	if n := len(team.MemberUserIds); n > 0 {
		parts = append(parts, plural(n, "member", "members"))
	}
	if n := len(team.ExternalSecurityGroups); n > 0 {
		parts = append(parts, plural(n, "external security group", "external security groups"))
	}
	return "Has " + strings.Join(parts, " and ")
}

func plural(n int, singular string, pluralForm string) string {
	if n == 1 {
		return "1 " + singular
	}
	return strconv.Itoa(n) + " " + pluralForm
}
