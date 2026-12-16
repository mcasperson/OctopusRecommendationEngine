package security

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintEveryoneTeamRoles = "OctoLintEveryoneTeamRoles"

// everyoneTeamID is the ID of the built-in Everyone team (see Team.EveryoneTeamId in the Octopus Server source).
const everyoneTeamID = "teams-everyone"

// scopedUserRole is the subset of a role granted to a team that this check reads.
type scopedUserRole struct {
	Id              string   `json:"Id"`
	UserRoleId      string   `json:"UserRoleId"`
	SpaceId         string   `json:"SpaceId"`
	ProjectIds      []string `json:"ProjectIds"`
	ProjectGroupIds []string `json:"ProjectGroupIds"`
	EnvironmentIds  []string `json:"EnvironmentIds"`
	TenantIds       []string `json:"TenantIds"`
}

// userRole is the subset of a user role that this check reads.
type userRole struct {
	Id                       string   `json:"Id"`
	Name                     string   `json:"Name"`
	GrantedSpacePermissions  []string `json:"GrantedSpacePermissions"`
	GrantedSystemPermissions []string `json:"GrantedSystemPermissions"`
}

// octopusSpace is the subset of a space that this check reads.
type octopusSpace struct {
	Id   string `json:"Id"`
	Name string `json:"Name"`
}

// OctopusEveryoneTeamRolesCheck reports roles granted to the built-in Everyone team. Every user is a member of the
// Everyone team, and its members can't be changed (see EveryoneTeam in the Octopus Server source), so its roles
// apply to every user, including the guest user and users created automatically by single sign on. Octopus creates
// the team with no roles, so any role it has was added.
type OctopusEveryoneTeamRolesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusEveryoneTeamRolesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusEveryoneTeamRolesCheck {
	return OctopusEveryoneTeamRolesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusEveryoneTeamRolesCheck) Id() string {
	return OctoLintEveryoneTeamRoles
}

func (o OctopusEveryoneTeamRolesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	assignments, err := o.everyoneTeamRoles()
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	if len(assignments) == 0 {
		return checks.NewOctopusCheckResultImpl(
			"The Everyone team has no roles",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	baseURL := o.client.HttpSession().BaseURL.String()

	allRoles, err := newclient.Get[[]userRole](o.client.HttpSession(), baseURL+"/api/userroles/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}
	roles := map[string]userRole{}
	for _, r := range *allRoles {
		roles[r.Id] = r
	}

	allSpaces, err := newclient.Get[[]octopusSpace](o.client.HttpSession(), baseURL+"/api/spaces/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}
	spaces := map[string]string{}
	for _, s := range *allSpaces {
		spaces[s.Id] = s.Name
	}

	findings := []checks.OctopusCheckFinding{}
	for _, assignment := range assignments {
		findings = append(findings, everyoneTeamRoleFinding(assignment, roles, spaces))
	}
	checks.SortFindings(findings)

	return checks.NewOctopusCheckResultWithFindings(
		"The Everyone team has the following roles. Every user is a member of the Everyone team, including the guest user "+
			"and users created automatically by single sign on, so these roles apply to all of them. Grant roles to teams with "+
			"specific members instead",
		findings,
		o.Id(),
		"",
		checks.Error,
		checks.Security), nil
}

// everyoneTeamRoles returns every role granted to the Everyone team, in every space and at the system level. The team
// isn't in a space, so the team's roles endpoint returns its roles from all spaces.
func (o OctopusEveryoneTeamRolesCheck) everyoneTeamRoles() ([]scopedUserRole, error) {
	assignments := []scopedUserRole{}

	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[resources.Resources[scopedUserRole]](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/teams/"+everyoneTeamID+"/scopeduserroles?skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, err
		}

		assignments = append(assignments, page.Items...)

		if len(page.Items) < pageSize {
			return assignments, nil
		}
	}
}

// everyoneTeamRoleFinding returns the finding for one role granted to the Everyone team.
func everyoneTeamRoleFinding(assignment scopedUserRole, roles map[string]userRole, spaces map[string]string) checks.OctopusCheckFinding {
	description := "Everyone team (system)"
	if assignment.SpaceId != "" {
		spaceName := spaces[assignment.SpaceId]
		if spaceName == "" {
			spaceName = assignment.SpaceId
		}
		description = `Everyone team in space "` + spaceName + `"`
	}

	role, found := roles[assignment.UserRoleId]
	roleName := assignment.UserRoleId
	if found && role.Name != "" {
		roleName = role.Name
	}

	details := everyoneTeamRoleScope(assignment)
	if found {
		details += fmt.Sprintf(". The role grants %d space and %d system permissions",
			len(role.GrantedSpacePermissions), len(role.GrantedSystemPermissions))
	}

	return checks.OctopusCheckFinding{
		SourceID:          assignment.Id,
		SourceDescription: description,
		Type:              "everyone-team-role",
		Value:             roleName,
		Details:           details,
	}
}

// everyoneTeamRoleScope describes what a role granted to a team is restricted to.
func everyoneTeamRoleScope(assignment scopedUserRole) string {
	restrictions := []string{}
	for _, scope := range []struct {
		label string
		ids   []string
	}{
		{"projects", assignment.ProjectIds},
		{"project groups", assignment.ProjectGroupIds},
		{"environments", assignment.EnvironmentIds},
		{"tenants", assignment.TenantIds},
	} {
		if len(scope.ids) != 0 {
			restrictions = append(restrictions, scope.label+" "+strings.Join(scope.ids, ", "))
		}
	}

	if len(restrictions) == 0 {
		return "Not restricted"
	}

	return "Restricted to " + strings.Join(restrictions, "; ")
}
